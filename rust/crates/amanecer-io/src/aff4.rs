// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only AFF4 ImageStream and Map media in ZIP volumes.
use crate::{invalid, kernels, ByteSource, Image, Raw};
use blake2::Blake2b512;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use md5::digest::DynDigest;
use oxrdf::{Subject, Term};
use oxttl::TurtleParser;
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::Path,
};
use zip::{CompressionMethod, ZipArchive};

const NS: &str = "http://aff4.org/Schema#";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const MAX_MEMBER: u64 = 128 << 20;
const MAX_CHUNK: u64 = 64 << 20;
const MAX_INDEX: u64 = 16 << 20;
type Properties = BTreeMap<String, Vec<String>>;
type Triples = BTreeMap<String, Properties>;
type ChunkIndex = Vec<(u64, u64)>;

fn archive(path: &Path) -> io::Result<ZipArchive<File>> {
    ZipArchive::new(File::open(path)?).map_err(io::Error::other)
}

pub fn detect(path: &Path) -> bool {
    archive(path).is_ok_and(|volume| {
        volume
            .file_names()
            .any(|name| name.is_ok_and(|name| name == "information.turtle"))
    })
}

/// The statements that parse; a damaged statement is passed over, not refused.
fn turtle(bytes: &[u8]) -> io::Result<(Vec<String>, Triples)> {
    let mut triples = Triples::new();
    let mut subjects = Vec::new();
    for triple in TurtleParser::new().for_slice(bytes) {
        let Ok(triple) = triple else {
            continue;
        };
        let Subject::NamedNode(subject) = triple.subject else {
            continue;
        };
        let value = match triple.object {
            Term::Literal(value) => value.value().to_owned(),
            Term::NamedNode(value) => value.into_string(),
            _ => continue,
        };
        let subject = subject.into_string();
        let properties = triples.entry(subject.clone()).or_insert_with(|| {
            subjects.push(subject);
            Properties::new()
        });
        properties
            .entry(triple.predicate.into_string())
            .or_default()
            .push(value);
    }
    Ok((subjects, triples))
}

fn first<'a>(properties: &'a Properties, key: &str) -> Option<&'a str> {
    properties
        .get(&format!("{NS}{key}"))
        .and_then(|values| values.first())
        .map(String::as_str)
}

fn number(properties: &Properties, key: &str, default: u64) -> io::Result<u64> {
    first(properties, key).map_or(Ok(default), |value| value.parse().map_err(io::Error::other))
}

fn kind(properties: &Properties, name: &str) -> bool {
    properties
        .get(TYPE)
        .is_some_and(|types| types.iter().any(|t| t == &format!("{NS}{name}")))
}

#[derive(Clone, Copy)]
struct Region {
    logical: u64,
    length: u64,
    offset: u64,
    target: usize,
}

enum Node {
    Stream {
        urn: String,
        len: u64,
        chunk_size: u64,
        per_bevy: u64,
        codec: String,
        index: Option<(u64, ChunkIndex)>,
        cached: Option<(u64, Vec<u8>)>,
    },
    Map {
        len: u64,
        ranges: Vec<Region>,
        targets: Vec<String>,
    },
}

impl Node {
    fn len(&self) -> u64 {
        match self {
            Self::Stream { len, .. } | Self::Map { len, .. } => *len,
        }
    }
}

struct Aff4 {
    zip: ZipArchive<File>,
    raw: Raw,
    aliases: BTreeMap<String, String>,
    volume: String,
    triples: Triples,
    nodes: BTreeMap<String, Node>,
    target: String,
    len: u64,
    bad_chunks: BTreeMap<String, String>,
    hashes: BTreeMap<String, String>,
}

pub fn open(path: &Path) -> io::Result<Image> {
    let zip = archive(path)?;
    let aliases = zip
        .file_names()
        .filter_map(Result::ok)
        .map(|name| {
            (
                percent_decode_str(&name).decode_utf8_lossy().into_owned(),
                name.into_owned(),
            )
        })
        .collect();
    let mut media = Aff4 {
        volume: String::from_utf8_lossy(zip.comment()).trim().to_owned(),
        zip,
        raw: Raw::open(path)?,
        aliases,
        triples: Triples::new(),
        nodes: BTreeMap::new(),
        target: String::new(),
        len: 0,
        bad_chunks: BTreeMap::new(),
        hashes: BTreeMap::new(),
    };
    if media.aliases.contains_key("container.description") {
        let data = media.member("container.description", 1 << 20)?;
        let name = String::from_utf8_lossy(&data);
        if !name.trim().is_empty() {
            media.volume = name.trim().to_owned();
        }
    }
    let (subjects, triples) = turtle(&media.member("information.turtle", 16 << 20)?)?;
    media.triples = triples;
    let (image_urn, target) = choose_target(&subjects, &media.triples)?;
    let main = media.load(&target)?;
    let kind = match &main {
        Node::Map { .. } => "aff4 (map)",
        Node::Stream { .. } => "aff4 (image stream)",
    };
    media.len = main.len();
    media.target = target.clone();
    media.nodes.insert(target.clone(), main);
    for urn in [&image_urn, &target] {
        if let Some(properties) = media.triples.get(urn) {
            for (predicate, values) in properties {
                let name = predicate
                    .rsplit('#')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                for value in values {
                    let algorithm = match name.as_str() {
                        name @ ("md5" | "sha1" | "sha256" | "blake2b") => name,
                        "hash" => match value.len() {
                            32 => "md5",
                            40 => "sha1",
                            64 => "sha256",
                            128 => "blake2b",
                            _ => continue,
                        },
                        _ => continue,
                    };
                    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        media
                            .hashes
                            .insert(algorithm.into(), value.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    let info = json!({"volume": media.volume, "image": image_urn, "data_stream": target,
        "stored_hashes": media.hashes, "notes": []});
    let mut image = Image::from_source(path, kind, media);
    if let Value::Object(fields) = info {
        image.extra_info = fields;
    }
    Ok(image)
}

fn choose_target(subjects: &[String], triples: &Triples) -> io::Result<(String, String)> {
    let mut first_map = None;
    let mut largest = None;
    for urn in subjects {
        let props = &triples[urn];
        if ["Image", "DiskImage", "ContiguousImage"]
            .iter()
            .any(|name| kind(props, name))
        {
            if let Some(stream) = first(props, "dataStream") {
                return Ok((urn.clone(), stream.to_owned()));
            }
        }
        if first_map.is_none() && kind(props, "Map") {
            first_map = Some(urn);
        }
        if kind(props, "ImageStream") {
            // A size that is no number counts as none; it matters only if this stream is read.
            let len = number(props, "size", 0).unwrap_or(0);
            if largest.is_none_or(|(_, prior)| len > prior) {
                largest = Some((urn, len));
            }
        }
    }
    first_map
        .or_else(|| largest.map(|(urn, _)| urn))
        .map(|urn| (urn.clone(), urn.clone()))
        .ok_or_else(|| invalid("AFF4: no image or map in information.turtle"))
}

impl Aff4 {
    fn name(&self, urn: &str) -> io::Result<String> {
        self.aliases
            .get(urn)
            .or_else(|| {
                if self.volume.is_empty() {
                    return None;
                }
                self.aliases
                    .get(urn.strip_prefix(&self.volume)?.trim_start_matches('/'))
            })
            .cloned()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("AFF4: no ZIP member for {urn}"),
                )
            })
    }

    fn member(&mut self, urn: &str, limit: u64) -> io::Result<Vec<u8>> {
        let name = self.name(urn)?;
        let mut member = self.zip.by_name(&name).map_err(io::Error::other)?;
        if member.size() > limit {
            return Err(invalid("AFF4: member exceeds its read budget"));
        }
        let mut data = Vec::new();
        (&mut member).take(limit + 1).read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err(invalid("AFF4: member expands past its read budget"));
        }
        Ok(data)
    }

    fn member_range(&mut self, urn: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        let name = self.name(urn)?;
        let member = self.zip.by_name(&name).map_err(io::Error::other)?;
        let available = member.size().saturating_sub(offset).min(length);
        if available > MAX_CHUNK + 4096 {
            return Err(invalid("AFF4: compressed chunk exceeds its read budget"));
        }
        if member.compression() == CompressionMethod::Stored {
            let start = member
                .data_start()
                .and_then(|start| start.checked_add(offset))
                .ok_or_else(|| invalid("AFF4: member offset overflows"))?;
            if start
                .checked_add(available)
                .is_none_or(|end| end > self.raw.len())
            {
                return Err(invalid("AFF4: member crosses end of volume"));
            }
            let mut data = vec![0; available as usize];
            self.raw.read_at(start, &mut data)?;
            return Ok(data);
        }
        drop(member);
        let bytes = self.member(urn, MAX_MEMBER)?;
        let start = offset.min(bytes.len() as u64) as usize;
        let count = (bytes.len() - start).min(available as usize);
        Ok(bytes[start..start + count].to_vec())
    }

    fn load(&mut self, urn: &str) -> io::Result<Node> {
        let props = self
            .triples
            .get(urn)
            .ok_or_else(|| invalid("AFF4: stream has no metadata"))?;
        let mut len = number(props, "size", 0)?;
        if kind(props, "Map") {
            let data = self.member(&format!("{urn}/map"), MAX_INDEX)?;
            let index = self.member(&format!("{urn}/idx"), MAX_INDEX)?;
            let mut ranges = Vec::new();
            for item in data.as_chunks::<28>().0 {
                let region = Region {
                    logical: le64(item, 0),
                    length: le64(item, 8),
                    offset: le64(item, 16),
                    target: le32(item, 24) as usize,
                };
                region
                    .logical
                    .checked_add(region.length)
                    .ok_or_else(|| invalid("AFF4: map range overflows"))?;
                ranges.push(region);
            }
            ranges.sort_by_key(|region| {
                (region.logical, region.length, region.offset, region.target)
            });
            if len == 0 {
                len = ranges
                    .iter()
                    .map(|region| region.logical + region.length)
                    .max()
                    .unwrap_or(0);
            }
            let targets = String::from_utf8_lossy(&index)
                .lines()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            Ok(Node::Map {
                len,
                ranges,
                targets,
            })
        } else if kind(props, "ImageStream") || first(props, "chunkSize").is_some() {
            let chunk_size = number(props, "chunkSize", 32768)?;
            let per_bevy = number(props, "chunksInSegment", 1024)?;
            if !(1..=MAX_CHUNK).contains(&chunk_size) || per_bevy == 0 || per_bevy > MAX_INDEX / 12
            {
                return Err(invalid("AFF4: implausible stream geometry"));
            }
            Ok(Node::Stream {
                urn: urn.into(),
                len,
                chunk_size,
                per_bevy,
                codec: first(props, "compressionMethod")
                    .unwrap_or("")
                    .to_ascii_lowercase(),
                index: None,
                cached: None,
            })
        } else {
            Err(invalid("AFF4: unsupported stream type"))
        }
    }

    fn read_node(
        &mut self,
        urn: &str,
        offset: u64,
        output: &mut [u8],
        depth: usize,
    ) -> io::Result<()> {
        if depth == 32 {
            return Err(invalid("AFF4: map nesting exceeds read budget"));
        }
        let mut node = match self.nodes.remove(urn) {
            Some(node) => node,
            None => self.load(urn)?,
        };
        let result = self.read_inner(&mut node, offset, output, depth);
        self.nodes.insert(urn.to_owned(), node);
        result
    }

    fn read_inner(
        &mut self,
        node: &mut Node,
        mut offset: u64,
        out: &mut [u8],
        depth: usize,
    ) -> io::Result<()> {
        let count = node.len().saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut data, beyond) = out.split_at_mut(count);
        beyond.fill(0);
        while !data.is_empty() {
            let n = match node {
                Node::Map {
                    ranges, targets, ..
                } => {
                    let next = ranges.partition_point(|r| r.logical <= offset);
                    let region = next
                        .checked_sub(1)
                        .map(|i| ranges[i])
                        .filter(|r| offset < r.logical + r.length);
                    if let Some(region) = region {
                        let n = (region.logical + region.length - offset).min(data.len() as u64)
                            as usize;
                        if let Some(target) = targets.get(region.target) {
                            if let Some(byte) = symbolic(target) {
                                data[..n].fill(byte);
                            } else {
                                let target_offset = region
                                    .offset
                                    .checked_add(offset - region.logical)
                                    .ok_or_else(|| invalid("AFF4: target offset overflows"))?;
                                self.read_node(target, target_offset, &mut data[..n], depth + 1)?;
                            }
                        } else {
                            data[..n].fill(0);
                        }
                        n
                    } else {
                        let n = ranges
                            .get(next)
                            .map_or(data.len() as u64, |r| r.logical - offset)
                            .min(data.len() as u64) as usize;
                        data[..n].fill(0);
                        n
                    }
                }
                Node::Stream {
                    urn,
                    len,
                    chunk_size,
                    per_bevy,
                    codec,
                    index,
                    cached,
                } => {
                    let chunk = offset / *chunk_size;
                    let start = (offset % *chunk_size) as usize;
                    let expected = (*len - chunk * *chunk_size).min(*chunk_size);
                    if cached.as_ref().is_none_or(|(i, _)| *i != chunk) {
                        let bevy = chunk / *per_bevy;
                        let key = format!("{urn}/{bevy:08}");
                        let expect_index = len
                            .div_ceil(*chunk_size)
                            .saturating_sub(bevy * *per_bevy)
                            .min(*per_bevy);
                        let decoded = (|| {
                            if index.as_ref().is_none_or(|(b, _)| *b != bevy) {
                                *index = Some((bevy, self.read_index(&key, expect_index)?));
                            }
                            let record = index
                                .as_ref()
                                .and_then(|(_, items)| items.get((chunk % *per_bevy) as usize));
                            let &(pos, size) = record
                                .ok_or_else(|| invalid("AFF4: chunk is missing from its index"))?;
                            let raw = self.member_range(&key, pos, size)?;
                            decode(&raw, codec, *chunk_size, expected)
                        })();
                        let mut bytes = match decoded {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                self.bad_chunks.insert(chunk.to_string(), error.to_string());
                                Vec::new()
                            }
                        };
                        if (bytes.len() as u64) < expected {
                            self.bad_chunks.entry(chunk.to_string()).or_insert_with(|| {
                                format!("short chunk ({} of {expected} bytes)", bytes.len())
                            });
                        }
                        bytes.resize(expected as usize, 0);
                        *cached = Some((chunk, bytes));
                    }
                    let n = (expected as usize - start).min(data.len());
                    let bytes = &cached.as_ref().expect("chunk was just read").1;
                    data[..n].copy_from_slice(&bytes[start..start + n]);
                    n
                }
            };
            offset += n as u64;
            data = &mut data[n..];
        }
        Ok(())
    }

    fn read_index(&mut self, key: &str, expected: u64) -> io::Result<ChunkIndex> {
        let data = self.member(&format!("{key}.index"), MAX_INDEX)?;
        if data.len() as u64 >= 12 * expected
            && (data.len().is_multiple_of(12) || data.len() as u64 != 4 * expected)
        {
            return Ok(data
                .as_chunks::<12>()
                .0
                .iter()
                .map(|item| (le64(item, 0), u64::from(le32(item, 8))))
                .collect());
        }
        let name = self.name(key)?;
        let last = self.zip.by_name(&name).map_err(io::Error::other)?.size();
        let offsets: Vec<_> = data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| u64::from(le32(v, 0)))
            .collect();
        offsets
            .iter()
            .enumerate()
            .map(|(i, &start)| {
                let end = offsets.get(i + 1).copied().unwrap_or(last);
                Ok((
                    start,
                    end.checked_sub(start)
                        .ok_or_else(|| invalid("AFF4: reversed bevy offsets"))?,
                ))
            })
            .collect()
    }
}

impl ByteSource for Aff4 {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_node(&self.target.clone(), offset, out, 0)
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<Value>> {
        if self.hashes.is_empty() {
            return Ok(Some(
                json!({"verified":null,"reason":"no hash recorded in information.turtle"}),
            ));
        }
        let mut hashers: BTreeMap<_, Box<dyn DynDigest>> = self
            .hashes
            .keys()
            .map(|id| {
                let digest: Box<dyn DynDigest> = match id.as_str() {
                    "md5" => Box::new(md5::Md5::default()),
                    "sha1" => Box::new(sha1::Sha1::default()),
                    "sha256" => Box::new(sha2::Sha256::default()),
                    _ => Box::new(Blake2b512::default()),
                };
                (id.clone(), digest)
            })
            .collect();
        let mut block = vec![0; 1 << 20];
        let mut offset = 0;
        while offset < self.len {
            let length = (self.len - offset).min(block.len() as u64) as usize;
            self.read_at(offset, &mut block[..length])?;
            for hasher in hashers.values_mut() {
                hasher.update(&block[..length]);
            }
            offset += length as u64;
        }
        let got: BTreeMap<_, _> = hashers
            .into_iter()
            .map(|(id, digest)| {
                (
                    id,
                    digest
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                )
            })
            .collect();
        let checks: BTreeMap<_, _> = got
            .iter()
            .map(|(id, value)| (id, self.hashes.get(id) == Some(value)))
            .collect();
        let bad = if matches!(self.nodes.get(&self.target), Some(Node::Map { .. })) {
            BTreeMap::new()
        } else {
            self.bad_chunks.clone()
        };
        Ok(Some(
            json!({"stored":self.hashes,"computed":got,"checks":checks,
            "verified":checks.values().all(|ok| *ok),"bad_chunks":bad}),
        ))
    }
}

fn symbolic(target: &str) -> Option<u8> {
    if ["Zero", "UnknownData", "UnreadableData"]
        .iter()
        .any(|suffix| target.ends_with(suffix))
    {
        return Some(0);
    }
    let (_, value) = target.rsplit_once("SymbolicStream")?;
    if value.len() != 2 {
        return None;
    }
    u8::from_str_radix(value, 16).ok()
}

fn decode(raw: &[u8], codec: &str, size: u64, expected: u64) -> io::Result<Vec<u8>> {
    if raw.len() as u64 == size
        || codec.is_empty()
        || codec.contains("null")
        || codec.contains("stored")
    {
        return Ok(raw.to_vec());
    }
    if codec.contains("snappy") {
        return kernels::snappy_decompress(raw).map_err(io::Error::other);
    }
    if codec.contains("lz4") {
        if raw.len() >= 4 && [size, expected].contains(&u64::from(le32(raw, 0))) {
            if let Ok(data) = kernels::lz4_block_decompress(&raw[4..], size as usize) {
                return Ok(data);
            }
        }
        return kernels::lz4_block_decompress(raw, size as usize).map_err(io::Error::other);
    }
    let inflate = |reader: &mut dyn Read| {
        let mut bytes = Vec::new();
        reader.take(size + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > size {
            return Err(invalid("AFF4: chunk expands past its size"));
        }
        Ok(bytes)
    };
    if codec.contains("1950") || codec.contains("zlib") {
        return inflate(&mut ZlibDecoder::new(raw));
    }
    if codec.contains("1951") || codec.contains("deflate") {
        return inflate(&mut DeflateDecoder::new(raw))
            .or_else(|_| inflate(&mut ZlibDecoder::new(raw)));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("unsupported AFF4 compression {codec}"),
    ))
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated field"),
    )
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated field"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turtle_passes_over_a_damaged_statement() {
        let text = b"@prefix aff4: <http://aff4.org/Schema#> .\n\
            <aff4://a/image> a aff4:ImageStream ;\n    aff4:size 5 .\n\
            <aff4://damaged/statement> aff4:size \"12 ;\n";
        let (subjects, triples) = turtle(text).unwrap();
        assert_eq!(subjects, ["aff4://a/image"]);
        assert_eq!(first(&triples["aff4://a/image"], "size"), Some("5"));
        // A size that is no number does not stop another target from being chosen.
        let text = b"@prefix aff4: <http://aff4.org/Schema#> .\n\
            <aff4://a/odd> a aff4:ImageStream ;\n    aff4:size \"many\" .\n\
            <aff4://a/image> a aff4:ImageStream ;\n    aff4:size 5 .\n";
        let (subjects, triples) = turtle(text).unwrap();
        assert_eq!(subjects.len(), 2);
        assert!(number(&triples["aff4://a/odd"], "size", 0).is_err());
    }
}
