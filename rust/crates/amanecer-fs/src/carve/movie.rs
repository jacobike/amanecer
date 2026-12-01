// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Join, Signature, Stream, Verdict, MIB};
use crate::recovered::length::media::mpeg_frame;
use std::io;

pub(super) fn join(
    stream: &mut Stream<'_>,
    start: u64,
    verdict: &Verdict,
    signature: Signature,
    candidates: &[(u64, usize)],
) -> io::Result<Option<Join>> {
    let media_end = verdict.fail;
    if media_end <= 16 {
        return Ok(None);
    }
    let Some(base) = start.checked_add(media_end) else {
        return Ok(None);
    };
    let Some((gap, movie_size)) = find_movie(stream, base)? else {
        return Ok(None);
    };
    let mut movie = vec![0; movie_size as usize - 8];
    if stream.read(base + gap + 8, &mut movie)? != movie.len() {
        return Ok(None);
    }
    let mut length = media_end + movie_size;
    let mut header = [0; 8];
    while length <= signature.limit {
        let Some(offset) = start
            .checked_add(length)
            .and_then(|end| end.checked_add(gap))
        else {
            return Ok(None);
        };
        if stream.read(offset, &mut header)? < 8
            || !matches!(&header[4..], b"free" | b"skip" | b"uuid" | b"wide")
        {
            break;
        }
        let n = u64::from(be32(&header, 0));
        if n < 8 {
            break;
        }
        length += n;
    }
    if length > signature.limit {
        return Ok(None);
    }
    let (mut lower, mut upper, mut checked) = (8, media_end, false);
    let mut tracks = Vec::new();
    read_tracks(&movie, 0, movie.len(), None, &mut tracks, 0);
    for track in tracks {
        let Some(format) = track
            .format
            .filter(|format| sample(*format, &[0; 8]).is_some())
        else {
            continue;
        };
        for offset in track
            .offsets
            .into_iter()
            .filter(|offset| (8..media_end).contains(offset))
        {
            let source = start + offset;
            let before =
                stream.read(source, &mut header)? == 8 && sample(format, &header) == Some(true);
            let after = stream.read(source + gap, &mut header)? == 8
                && sample(format, &header) == Some(true);
            checked = true;
            if !after {
                lower = lower.max(offset);
            }
            if !before {
                upper = upper.min(offset);
            }
        }
    }
    if !checked || lower >= upper {
        return Ok(None);
    }
    let first = (start + lower + 1).div_ceil(512) * 512;
    let last = (start + upper) / 512 * 512;
    if first > last {
        return Ok(None);
    }
    let known = candidates.partition_point(|&(offset, _)| offset < first);
    let preferred = candidates[known..]
        .iter()
        .take_while(|&&(offset, _)| offset <= last)
        .copied()
        .find(|(offset, _)| offset.is_multiple_of(512))
        .map(|(offset, _)| offset);
    let split = preferred.unwrap_or(last) - start;
    let mut metadata = Vec::new();
    if preferred.is_none() && last > first {
        metadata.push((
            "split",
            format!(
                "uncertain: any sector boundary in +{}..+{split}",
                first - start
            )
            .into(),
        ));
    }
    metadata.push((
        "fragments",
        format!("split at +{split}, gap {gap} bytes").into(),
    ));
    let source = start + split + gap;
    Ok(Some(Join {
        verdict: Verdict::structure(length, verdict.kind).meta(metadata),
        pieces: vec![(0, start), (split, source)],
    }))
}

fn find_movie(stream: &mut Stream<'_>, base: u64) -> io::Result<Option<(u64, u64)>> {
    let end = stream.size.min(base.saturating_add(256 * MIB));
    let mut pos = base;
    let mut window = vec![0; MIB as usize];
    while pos < end {
        let n = stream.read(pos, &mut window)?;
        if n <= 8 {
            break;
        }
        let first = (512 - (pos - base) % 512) % 512;
        for at in (first as usize..=n - 8).step_by(512) {
            let source = pos + at as u64;
            if source == base || &window[at + 4..at + 8] != b"moov" {
                continue;
            }
            let length = u64::from(be32(&window, at));
            if (16..=64 * MIB).contains(&length) {
                return Ok(Some((source - base, length)));
            }
        }
        pos += (n - 8) as u64;
    }
    Ok(None)
}

#[derive(Default)]
struct Track {
    format: Option<[u8; 4]>,
    offsets: Vec<u64>,
}

fn read_tracks(
    movie: &[u8],
    mut pos: usize,
    end: usize,
    current: Option<usize>,
    tracks: &mut Vec<Track>,
    depth: usize,
) {
    if depth == 64 {
        return;
    }
    while pos + 8 <= end {
        let mut length = u64::from(be32(movie, pos));
        let atom = &movie[pos + 4..pos + 8];
        let mut header = 8;
        if length == 1 {
            if pos + 16 > end {
                return;
            }
            length = be64(movie, pos + 8);
            header = 16;
        } else if length == 0 {
            length = (end - pos) as u64;
        }
        if length < header as u64 || length > (end - pos) as u64 {
            return;
        }
        let begin = pos + header;
        let stop = pos + length as usize;
        match atom {
            b"trak" => {
                let index = tracks.len();
                tracks.push(Track::default());
                read_tracks(movie, begin, stop, Some(index), tracks, depth + 1);
                // Return nested tracks before their immediate container, matching the reference.
                tracks[index..].rotate_left(1);
            }
            b"moov" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => {
                read_tracks(movie, begin, stop, current, tracks, depth + 1)
            }
            b"stsd" if stop - begin >= 16 => {
                if let Some(index) = current {
                    tracks[index].format = movie[begin + 12..begin + 16].try_into().ok();
                }
            }
            b"stco" | b"co64" if stop - begin >= 8 => {
                if let Some(index) = current {
                    let width = if atom == b"stco" { 4 } else { 8 };
                    let count = (be32(movie, begin + 4) as usize).min((stop - begin - 8) / width);
                    tracks[index].offsets = (0..count)
                        .map(|i| {
                            let offset = begin + 8 + i * width;
                            if width == 4 {
                                u64::from(be32(movie, offset))
                            } else {
                                be64(movie, offset)
                            }
                        })
                        .collect();
                }
            }
            _ => {}
        }
        pos = stop;
    }
}

fn sample(format: [u8; 4], bytes: &[u8; 8]) -> Option<bool> {
    Some(match &format {
        b"mp4v" | b"MP4V" => {
            bytes[..3] == [0, 0, 1]
                && (matches!(bytes[3], 0xb0 | 0xb3 | 0xb5 | 0xb6) || bytes[3] <= 0x2f)
        }
        b"avc1" | b"avc3" => {
            (1..=1 << 24).contains(&be32(bytes, 0))
                && bytes[4] & 0x80 == 0
                && (1..=23).contains(&(bytes[4] & 0x1f))
        }
        b"s263" | b"h263" | b"H263" => bytes[..2] == [0, 0] && bytes[2] & 0xfc == 0x80,
        b"jpeg" | b"mjpa" | b"mjpb" => bytes[..3] == [0xff, 0xd8, 0xff],
        b".mp3" | b"ms\0\x55" => {
            mpeg_frame(bytes[..4].try_into().expect("four frame bytes")).is_some()
        }
        _ => return None,
    })
}

fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(data[at..at + 4].try_into().expect("four atom bytes"))
}

fn be64(data: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(data[at..at + 8].try_into().expect("eight atom bytes"))
}

const MAX_MOVIE: u64 = 64 * MIB;

/// For a movie whose top-level boxes give a consistent end: (good, bad) when a chunk offset
/// (stco / co64) inside the file does not hold a sample start of its track's format, bad being
/// the smallest such offset and good the largest offset before it that does (0 if none).
pub(super) fn unplaced(
    stream: &mut Stream<'_>,
    start: u64,
    length: u64,
) -> io::Result<Option<(u64, u64)>> {
    let (mut p, mut movie) = (0u64, None);
    let mut head = [0; 16];
    while p + 8 <= length {
        let got = stream.read(start + p, &mut head)?;
        if got < 8 {
            break;
        }
        let (mut size, mut header) = (u64::from(be32(&head, 0)), 8);
        if size == 1 {
            if got < 16 {
                break;
            }
            (size, header) = (be64(&head, 8), 16);
        } else if size == 0 {
            size = length - p;
        }
        if size < header || p.checked_add(size).is_none_or(|end| end > length) {
            break;
        }
        if &head[4..8] == b"moov" {
            if size - header <= MAX_MOVIE {
                let mut body = vec![0; (size - header) as usize];
                let n = stream.read(start + p + header, &mut body)?;
                body.truncate(n);
                movie = Some(body);
            }
            break;
        }
        p += size;
    }
    let Some(movie) = movie.filter(|m| !m.is_empty()) else {
        return Ok(None);
    };
    let mut tracks = Vec::new();
    read_tracks(&movie, 0, movie.len(), None, &mut tracks, 0);
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    let mut bytes = [0; 8];
    for track in tracks {
        let Some(format) = track.format.filter(|f| sample(*f, &[0; 8]).is_some()) else {
            continue;
        };
        for offset in track.offsets {
            if !(8..length).contains(&offset) {
                continue;
            }
            let n = stream.read(start + offset, &mut bytes)?;
            if n == 8 && sample(format, &bytes) == Some(true) {
                ok.push(offset);
            } else {
                bad.push(offset);
            }
        }
    }
    let Some(&b) = bad.iter().min() else {
        return Ok(None);
    };
    Ok(Some((
        ok.into_iter().filter(|&o| o < b).max().unwrap_or(0),
        b,
    )))
}
