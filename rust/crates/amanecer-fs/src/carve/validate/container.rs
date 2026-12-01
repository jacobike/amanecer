// SPDX-License-Identifier: GPL-3.0-or-later
//! Structure walks for Sun/NeXT audio, ASF, MPEG program streams, WIM archives and PCX images.
//!
//! None of these formats carries a checksum over its content that is verified here, so no
//! verdict is above `Structure`. Every size and count read from the data is bounded before use.
use super::{be16, be32, le16, le32, le64, Reader, Verdict};
use std::io;

const BLOCK: usize = 1 << 16;

// Sun audio(4): magic, data offset, data size, encoding, sample rate, channels.
const AU_HEADER: u64 = 24;
const AU_MAX_OFFSET: u64 = 1 << 20;
const AU_UNKNOWN: u64 = 0xFFFF_FFFF;

/// Sun/NeXT audio: the file ends at data offset + data size. A data size of 0xFFFFFFFF states
/// no length and is partial.
pub(super) fn au(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "au";
    let h = r.bytes(0, AU_HEADER as usize)?;
    if h.len() < AU_HEADER as usize || !h.starts_with(b".snd") {
        return Ok(None);
    }
    let word = |i: usize| u64::from(be32(&h, 4 + 4 * i));
    let (offset, size, encoding, rate, channels) = (word(0), word(1), word(2), word(3), word(4));
    if !(AU_HEADER..=AU_MAX_OFFSET).contains(&offset)
        || !matches!(encoding, 1..=7 | 23..=27)
        || !(1000..=768_000).contains(&rate)
        || !(1..=256).contains(&channels)
        || size == 0
    {
        return Ok(None);
    }
    if size == AU_UNKNOWN || offset + size > r.limit() {
        return Ok(Some(Verdict::partial(offset, r.limit(), KIND)));
    }
    Ok(Some(Verdict::structure(offset + size, KIND)))
}

// ASF specification 01.20.03: GUIDs as stored, the first three fields little-endian.
const ASF_HEADER: &[u8; 16] = b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c";
const ASF_FILE_PROPERTIES: &[u8; 16] =
    b"\xa1\xdc\xab\x8c\x47\xa9\xcf\x11\x8e\xe4\x00\xc0\x0c\x20\x53\x65";
const ASF_STREAM_PROPERTIES: &[u8; 16] =
    b"\x91\x07\xdc\xb7\xb7\xa9\xcf\x11\x8e\xe6\x00\xc0\x0c\x20\x53\x65";
const ASF_AUDIO: &[u8; 16] = b"\x40\x9e\x69\xf8\x4d\x5b\xcf\x11\xa8\xfd\x00\x80\x5f\x5c\x44\x2b";
const ASF_VIDEO: &[u8; 16] = b"\xc0\xef\x19\xbc\x4d\x5b\xcf\x11\xa8\xfd\x00\x80\x5f\x5c\x44\x2b";
const ASF_DATA: &[u8; 16] = b"\x36\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c";
// Simple Index, Index, Media Object Index and Timecode Index Objects (section 6).
const ASF_INDEXES: [&[u8; 16]; 4] = [
    b"\x90\x08\x00\x33\xb1\xe5\xcf\x11\x89\xf4\x00\xa0\xc9\x03\x49\xcb",
    b"\xd3\x29\xe2\xd6\xda\x35\xd1\x11\x90\x34\x00\xa0\xc9\x03\x49\xbe",
    b"\xf8\x03\xb1\xfe\xad\x12\x64\x4c\x84\x0f\x2a\x1d\x2f\x7a\xd4\x8c",
    b"\xd0\x3f\xb7\x3c\x4a\x0c\x03\x48\x95\x3d\xed\xf7\xb6\x22\x8f\x0c",
];
const ASF_OBJECT: u64 = 24;
const ASF_TOP: u64 = 30;
const ASF_DATA_HEAD: u64 = 50;
const ASF_FILE_PROPERTIES_SIZE: u64 = 104;
const ASF_MAX_HEADER: u64 = 16 << 20;
const ASF_MAX_INDEXES: usize = 64;
// Error Correction Flags: present, data length 2, length type 00, no opaque data.
const ASF_ECC: u8 = 0x82;

/// A data packet starts with Error Correction Flags of 0x82 and two bytes of error correction
/// data, or with no error correction data (top bit clear); then the Length Type Flags and the
/// Property Flags, whose Stream Number Length Type is 01.
fn asf_packet(b: &[u8]) -> bool {
    let at = match b.first() {
        Some(&ASF_ECC) => 3,
        Some(&flags) if flags & 0x80 == 0 => 0,
        _ => return false,
    };
    b.get(at + 1)
        .is_some_and(|&property| property & 0xC0 == 0x40)
}

/// ASF (WMA, WMV): a Header Object whose header objects fill it exactly, a Data Object that is
/// a whole number of packets that each start correctly (`asf_packet`), then index objects. A
/// file with a video stream is `wmv`, one with audio streams only is `wma`. A broadcast file
/// states no sizes, and a file whose packets differ in size cannot be walked packet by packet;
/// both are partial with `good` 0. Otherwise `good` is the end of the last packet that starts
/// correctly, then of the last whole top-level object.
pub(super) fn asf(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, ASF_TOP as usize)?;
    if h.len() < ASF_TOP as usize || &h[..16] != ASF_HEADER || h[28..30] != [1, 2] {
        return Ok(None);
    }
    let (header, count) = (le64(&h, 16), le32(&h, 24));
    if !(ASF_TOP..=ASF_MAX_HEADER).contains(&header) {
        return Ok(None);
    }
    if header > r.limit() {
        return Ok(Some(Verdict::partial(0, r.limit(), "asf")));
    }
    let head = r.bytes(0, header as usize)?;
    if (head.len() as u64) < header {
        return Ok(Some(Verdict::partial(0, head.len() as u64, "asf")));
    }
    let mut p = ASF_TOP as usize;
    let mut properties = None;
    let (mut audio, mut video) = (false, false);
    for _ in 0..count {
        if p + ASF_OBJECT as usize > head.len() {
            return Ok(None);
        }
        let size = le64(&head, p + 16);
        if size < ASF_OBJECT || size > (head.len() - p) as u64 {
            return Ok(None);
        }
        let guid = &head[p..p + 16];
        if guid == ASF_FILE_PROPERTIES && size >= ASF_FILE_PROPERTIES_SIZE {
            properties = Some((
                le32(&head, p + 88),
                le32(&head, p + 92),
                le32(&head, p + 96),
            ));
        } else if guid == ASF_STREAM_PROPERTIES && size >= ASF_OBJECT + 16 {
            audio |= &head[p + 24..p + 40] == ASF_AUDIO;
            video |= &head[p + 24..p + 40] == ASF_VIDEO;
        }
        p += size as usize;
    }
    let Some((flags, low, high)) = properties.filter(|_| p == head.len()) else {
        return Ok(None);
    };
    let kind = if video {
        "wmv"
    } else if audio {
        "wma"
    } else {
        "asf"
    };
    let d = r.bytes(header, ASF_DATA_HEAD as usize)?;
    if d.len() < ASF_DATA_HEAD as usize || &d[..16] != ASF_DATA {
        return Ok(Some(Verdict::partial(0, header, kind)));
    }
    let (size, packets) = (le64(&d, 16), le64(&d, 40));
    if flags & 1 != 0 || size < ASF_DATA_HEAD || low != high || low == 0 {
        return Ok(Some(Verdict::partial(0, r.limit(), kind)));
    }
    let body = size - ASF_DATA_HEAD;
    let low = u64::from(low);
    if !body.is_multiple_of(low) || packets != 0 && body / low != packets {
        return Ok(Some(Verdict::partial(0, header + ASF_DATA_HEAD, kind)));
    }
    let data_end = header.saturating_add(size);
    let mut q = header + ASF_DATA_HEAD;
    while q < data_end && q + low <= r.limit() {
        if !asf_packet(&r.bytes(q, 5)?) {
            return Ok(Some(Verdict::partial(q, q, kind)));
        }
        q += low;
    }
    if data_end > r.limit() {
        return Ok(Some(Verdict::partial(q, r.limit(), kind)));
    }
    let mut end = data_end;
    for _ in 0..ASF_MAX_INDEXES {
        let o = r.bytes(end, ASF_OBJECT as usize)?;
        if o.len() < ASF_OBJECT as usize || !ASF_INDEXES.iter().any(|guid| &o[..16] == *guid) {
            break;
        }
        let size = le64(&o, 16);
        if size < ASF_OBJECT {
            break;
        }
        if size > r.limit() - end {
            return Ok(Some(Verdict::partial(end, r.limit(), kind)));
        }
        end += size;
    }
    Ok(Some(Verdict::structure(end, kind)))
}

// ISO/IEC 13818-1 2.5.3 and ISO/IEC 11172-1 2.4.3: start code values.
const PS_PACK: u8 = 0xBA;
const PS_SYSTEM: u8 = 0xBB;
const PS_END: u8 = 0xB9;
const PS_FIRST_STREAM: u8 = 0xBC;
const PS_MAX_UNITS: u64 = 1 << 26;

/// Length of the pack header at the start of `h`. MPEG-2 packs start '01' and end with a
/// stuffing length; MPEG-1 packs start '0010' and are 12 bytes. The marker bits are tested for
/// the pack that starts a file (`strict`).
fn ps_pack(h: &[u8], strict: bool) -> Option<u64> {
    if h.len() >= 14 && h[4] & 0xC4 == 0x44 {
        let marked = h[6] & 4 != 0 && h[8] & 4 != 0 && h[9] & 1 != 0 && h[12] & 3 == 3;
        return (!strict || marked).then(|| 14 + u64::from(h[13] & 7));
    }
    if h.len() >= 12 && h[4] & 0xF1 == 0x21 {
        let marked = h[6] & 1 != 0 && h[8] & 1 != 0 && h[9] & 0x80 != 0 && h[11] & 1 != 0;
        return (!strict || marked).then_some(12);
    }
    None
}

/// MPEG program stream or MPEG-1 system stream: a chain of pack headers, system headers and PES
/// packets. The first pack is followed by a system header. The file ends after the program end
/// code, or where the chain stops at something that is not such a unit. A unit that runs past
/// the readable bytes, or a PES packet of length zero, is partial; `good` is its start.
pub(super) fn mpeg_ps(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "mpg";
    let h = r.bytes(0, 14)?;
    let Some(first) = Some(&h)
        .filter(|h| h.starts_with(b"\0\0\x01\xba"))
        .and_then(|h| ps_pack(h, true))
    else {
        return Ok(None);
    };
    if r.bytes(first, 4)? != b"\0\0\x01\xbb" {
        return Ok(None);
    }
    let (mut p, mut packets, mut units) = (first, 0u64, 1u64);
    let (mut buf, mut base) = (Vec::new(), 0u64);
    while units < PS_MAX_UNITS {
        if p - base + 14 > buf.len() as u64 {
            base = p;
            buf = r.bytes(p, BLOCK)?;
        }
        let at = (p - base) as usize;
        let h = &buf[at..buf.len().min(at + 14)];
        if h.len() < 4 || !h.starts_with(b"\0\0\x01") {
            break;
        }
        let id = h[3];
        if id == PS_END {
            p += 4;
            break;
        }
        let n = if id == PS_PACK {
            match ps_pack(h, false) {
                Some(n) => n,
                None if h.len() < 14 => return Ok(Some(Verdict::partial(p, r.limit(), KIND))),
                None => break,
            }
        } else if id >= PS_SYSTEM {
            if h.len() < 6 {
                return Ok(Some(Verdict::partial(p, r.limit(), KIND)));
            }
            let length = u64::from(be16(h, 4));
            if length == 0 {
                return Ok(Some(Verdict::partial(p, p, KIND)));
            }
            packets += u64::from(id >= PS_FIRST_STREAM);
            6 + length
        } else {
            break;
        };
        if n > r.limit() - p {
            return Ok(Some(Verdict::partial(p, r.limit(), KIND)));
        }
        p += n;
        units += 1;
    }
    Ok((packets != 0).then(|| Verdict::structure(p, KIND)))
}

// Windows Imaging File Format: header, resource headers and lookup table entries.
const WIM_HEADER: u64 = 208;
const WIM_RESOURCE: usize = 24;
const WIM_ENTRY: u64 = 50;
const WIM_COMPRESSED: u8 = 0x04;
const WIM_MAX_ENTRIES: u64 = 1 << 24;
const WIM_MAX_END: u64 = 1 << 62;

/// (size in the file, flags, offset) of the resource header at `at`.
fn wim_resource(bytes: &[u8], at: usize) -> (u64, u8, u64) {
    let packed = le64(bytes, at);
    (
        packed & ((1 << 56) - 1),
        (packed >> 56) as u8,
        le64(bytes, at + 8),
    )
}

/// Windows Imaging archive: the header names the lookup table, the XML data, the boot metadata
/// and the integrity table; the lookup table names every stored resource. The file ends at the
/// largest end among them. A compressed lookup table is not read; its range still counts. The
/// SHA-1 digests of the entries are not verified.
pub(super) fn wim(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "wim";
    let h = r.bytes(0, WIM_HEADER as usize)?;
    if h.len() < WIM_HEADER as usize
        || !h.starts_with(b"MSWIM\0\0\0")
        || u64::from(le32(&h, 8)) != WIM_HEADER
    {
        return Ok(None);
    }
    let (part, parts) = (le16(&h, 40), le16(&h, 42));
    if part < 1 || part > parts {
        return Ok(None);
    }
    let (table, xml) = (wim_resource(&h, 48), wim_resource(&h, 72));
    let mut end = WIM_HEADER;
    for (size, _, offset) in [table, xml, wim_resource(&h, 96), wim_resource(&h, 124)] {
        if size != 0 {
            if !(WIM_HEADER..=WIM_MAX_END).contains(&offset) {
                return Ok(None);
            }
            end = end.max(offset + size);
        }
    }
    if xml.0 == 0 {
        return Ok(None);
    }
    if xml.1 & WIM_COMPRESSED == 0 {
        if xml.2 + 2 > r.limit() {
            return Ok(Some(Verdict::partial(WIM_HEADER, r.limit(), KIND)));
        }
        if r.bytes(xml.2, 2)? != b"\xff\xfe" {
            return Ok(None);
        }
    }
    let (size, flags, offset) = table;
    if size != 0 && flags & WIM_COMPRESSED == 0 {
        if size % WIM_ENTRY != 0 || size / WIM_ENTRY > WIM_MAX_ENTRIES {
            return Ok(None);
        }
        if offset + size > r.limit() {
            return Ok(Some(Verdict::partial(WIM_HEADER, r.limit(), KIND)));
        }
        let mut p = offset;
        while p < offset + size {
            let want = (offset + size - p).min(WIM_ENTRY << 12) as usize;
            let b = r.bytes(p, want)?;
            if b.len() < want {
                return Ok(Some(Verdict::partial(WIM_HEADER, p, KIND)));
            }
            for entry in b.as_chunks::<{ WIM_ENTRY as usize }>().0 {
                let (size, _, offset) = wim_resource(entry, 0);
                if le16(entry, WIM_RESOURCE) != part || size == 0 {
                    continue;
                }
                if !(WIM_HEADER..=WIM_MAX_END).contains(&offset) {
                    return Ok(None);
                }
                end = end.max(offset + size);
            }
            p += want as u64;
        }
    }
    if end > r.limit() {
        return Ok(Some(Verdict::partial(WIM_HEADER, r.limit(), KIND)));
    }
    Ok(Some(Verdict::structure(end, KIND)))
}

// ZSoft PCX technical reference: header size and the palette of a 256-colour file.
const PCX_HEADER: u64 = 128;
const PCX_PALETTE: usize = 769;

/// ZSoft PCX with run-length encoding. The header gives no length: the image is planes *
/// bytes-per-line bytes for each row, and an encoding run never continues past the end of a
/// scan line, so decoding every row finds the end. A run that crosses the end of its row, or a
/// run of length zero, is where the walk breaks (`good` is the start of that row). A version 5
/// file with one 8-bit plane ends with a 769-byte palette when the byte after the image is 0x0C.
pub(super) fn pcx(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "pcx";
    let h = r.bytes(0, PCX_HEADER as usize)?;
    if h.len() < PCX_HEADER as usize
        || h[0] != 10
        || !matches!(h[1], 0 | 2 | 3 | 4 | 5)
        || h[2] != 1
        || !matches!(h[3], 1 | 2 | 4 | 8)
    {
        return Ok(None);
    }
    let (x0, y0, x1, y1) = (le16(&h, 4), le16(&h, 6), le16(&h, 8), le16(&h, 10));
    let (planes, line) = (h[65], le16(&h, 66));
    if x1 < x0
        || y1 < y0
        || h[64] != 0
        || !(1..=4).contains(&planes)
        || line & 1 != 0
        || h[74..].iter().any(|&byte| byte != 0)
        || u64::from(line) * 8 < (u64::from(x1 - x0) + 1) * u64::from(h[3])
    {
        return Ok(None);
    }
    let row = u64::from(planes) * u64::from(line);
    let (mut p, mut base, mut buf) = (PCX_HEADER, PCX_HEADER, Vec::new());
    for _ in y0..=y1 {
        let start = p;
        let mut left = row;
        while left != 0 {
            let mut i = (p - base) as usize;
            if i + 2 > buf.len() {
                base = p;
                buf = r.bytes(p, BLOCK)?;
                i = 0;
                if buf.is_empty() {
                    return Ok(Some(Verdict::partial(start, r.limit(), KIND)));
                }
            }
            let mut count = u64::from(buf[i]);
            if count >= 0xC0 {
                if i + 2 > buf.len() {
                    return Ok(Some(Verdict::partial(start, r.limit(), KIND)));
                }
                count &= 0x3F;
                p += 2;
            } else {
                count = 1;
                p += 1;
            }
            if count == 0 || count > left {
                return Ok(Some(Verdict::partial(start, p, KIND)));
            }
            left -= count;
        }
    }
    if h[1] == 5 && h[3] == 8 && planes == 1 {
        let palette = r.bytes(p, PCX_PALETTE)?;
        if palette.len() == PCX_PALETTE && palette[0] == 0x0C {
            p += PCX_PALETTE as u64;
        }
    }
    Ok(Some(Verdict::structure(p, KIND)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carve::Level;

    struct Bytes(Vec<u8>);
    impl Reader for Bytes {
        fn limit(&self) -> u64 {
            self.0.len() as u64
        }
        fn read(&mut self, at: u64, output: &mut [u8]) -> io::Result<usize> {
            let rest = self.0.get(at as usize..).unwrap_or_default();
            let count = rest.len().min(output.len());
            output[..count].copy_from_slice(&rest[..count]);
            Ok(count)
        }
    }

    type Walk = fn(&mut Bytes) -> io::Result<Option<Verdict>>;

    fn walk(f: Walk, data: &[u8]) -> Option<(Level, &'static str, u64, u64, u64)> {
        f(&mut Bytes(data.to_vec()))
            .unwrap()
            .map(|v| (v.level, v.kind, v.length, v.good, v.fail))
    }

    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (state >> 16) as u8
            })
            .collect()
    }

    fn followed(data: &[u8]) -> Vec<u8> {
        [data, &[0xB9; 700]].concat()
    }

    fn au_file(size: u32, body: usize) -> Vec<u8> {
        let mut out = b".snd".to_vec();
        for word in [32u32, size, 3, 8000, 1] {
            out.extend(word.to_be_bytes());
        }
        out.extend(b"alpha\0\0\0");
        out.extend(noise(body, 3));
        out
    }

    #[test]
    fn au_cases() {
        let file = au_file(600, 600);
        assert_eq!(walk(au, &file), Some((Level::Structure, "au", 632, 0, 0)));
        assert_eq!(
            walk(au, &followed(&file)),
            Some((Level::Structure, "au", 632, 0, 0))
        );
        // cut short, and a stream that states no length
        assert_eq!(
            walk(au, &file[..400]),
            Some((Level::Partial, "au", 0, 32, 400))
        );
        assert_eq!(
            walk(au, &au_file(0xFFFF_FFFF, 600)),
            Some((Level::Partial, "au", 0, 32, 632))
        );
        // an encoding and a channel count outside the format
        let mut wrong = file.clone();
        wrong[15] = 9;
        assert_eq!(walk(au, &wrong), None);
        let mut wrong = file.clone();
        wrong[20..24].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(walk(au, &wrong), None);
        assert_eq!(walk(au, b".snd"), None);
    }

    fn object(guid: &[u8; 16], body: &[u8]) -> Vec<u8> {
        let mut out = guid.to_vec();
        out.extend((24 + body.len() as u64).to_le_bytes());
        out.extend(body);
        out
    }

    fn asf_file(streams: &[&[u8; 16]], packets: u64, packet: u32, flags: u32) -> Vec<u8> {
        let mut properties = vec![0; 64];
        properties.extend(flags.to_le_bytes());
        properties.extend(packet.to_le_bytes());
        properties.extend(packet.to_le_bytes());
        properties.extend(64_000u32.to_le_bytes());
        let mut children = vec![object(ASF_FILE_PROPERTIES, &properties)];
        for kind in streams {
            children.push(object(
                ASF_STREAM_PROPERTIES,
                &[&kind[..], &[0; 62]].concat(),
            ));
        }
        let mut body = (children.len() as u32).to_le_bytes().to_vec();
        body.extend([1, 2]);
        body.extend(children.concat());
        let mut out = object(ASF_HEADER, &body);
        let mut data = vec![7; 16];
        data.extend(packets.to_le_bytes());
        data.extend([1, 1]);
        for i in 0..packets {
            data.extend([ASF_ECC, 0, 0, 0x08, 0x5D]);
            data.extend(noise(packet as usize - 5, 5 + i as u32));
        }
        out.extend(object(ASF_DATA, &data));
        out
    }

    #[test]
    fn asf_cases() {
        let audio = asf_file(&[ASF_AUDIO], 6, 100, 2);
        let header = 30 + 104 + 102;
        assert_eq!(audio.len(), header + 50 + 600);
        let whole = Some((Level::Structure, "wma", audio.len() as u64, 0, 0));
        assert_eq!(walk(asf, &audio), whole);
        assert_eq!(walk(asf, &followed(&audio)), whole);
        // a video stream names the file, and index objects after the data belong to it
        let mut video = asf_file(&[ASF_AUDIO, ASF_VIDEO], 4, 80, 2);
        video.extend(object(ASF_INDEXES[0], &[9; 40]));
        video.extend(object(ASF_INDEXES[1], &[9; 12]));
        let whole = Some((Level::Structure, "wmv", video.len() as u64, 0, 0));
        assert_eq!(walk(asf, &followed(&video)), whole);
        assert_eq!(
            walk(asf, &asf_file(&[], 2, 64, 2)).map(|v| v.1),
            Some("asf")
        );
        // an index object cut short keeps the end of the data as the last good offset
        let data_end = video.len() as u64 - 64 - 36;
        assert_eq!(
            walk(asf, &video[..video.len() - 5]),
            Some((
                Level::Partial,
                "wmv",
                0,
                data_end + 64,
                video.len() as u64 - 5
            ))
        );
        // data cut short: the last good offset is the end of the last whole packet
        assert_eq!(
            walk(asf, &audio[..audio.len() - 1]),
            Some((
                Level::Partial,
                "wma",
                0,
                audio.len() as u64 - 100,
                audio.len() as u64 - 1
            ))
        );
        // a packet that does not start like one, with and without error correction data
        for (at, value) in [(0, 0x81), (4, 0x9D), (0, 0x08)] {
            let mut wrong = audio.clone();
            wrong[header + 50 + 200 + at] = value;
            let bad = header as u64 + 250;
            assert_eq!(
                walk(asf, &wrong),
                Some((Level::Partial, "wma", 0, bad, bad)),
                "{at}"
            );
        }
        let mut plain = audio.clone();
        plain[header + 250..header + 252].copy_from_slice(&[0x08, 0x5D]);
        assert_eq!(
            walk(asf, &plain),
            Some((Level::Structure, "wma", audio.len() as u64, 0, 0))
        );
        // a broadcast file, and a data object that is not whole packets
        assert_eq!(
            walk(asf, &asf_file(&[ASF_AUDIO], 6, 100, 3)),
            Some((Level::Partial, "wma", 0, 0, audio.len() as u64))
        );
        let mut uneven = audio.clone();
        uneven[header + 16] ^= 1;
        assert_eq!(
            walk(asf, &uneven),
            Some((Level::Partial, "wma", 0, 0, header as u64 + 50))
        );
        let mut miscounted = audio.clone();
        miscounted[header + 40] = 5;
        assert_eq!(
            walk(asf, &miscounted),
            Some((Level::Partial, "wma", 0, 0, header as u64 + 50))
        );
        // no data object after the header
        assert_eq!(
            walk(asf, &followed(&audio[..header])),
            Some((Level::Partial, "wma", 0, 0, header as u64))
        );
        // reserved bytes, a header object that overruns the header, a missing File Properties Object
        let mut wrong = audio.clone();
        wrong[29] = 3;
        assert_eq!(walk(asf, &wrong), None);
        let mut wrong = audio.clone();
        wrong[30 + 16] = 0xF0;
        assert_eq!(walk(asf, &wrong), None);
        let mut wrong = audio.clone();
        wrong[30] ^= 1;
        assert_eq!(walk(asf, &wrong), None);
    }

    fn pack() -> Vec<u8> {
        b"\0\0\x01\xba\x44\x00\x04\x00\x04\x01\x01\x89\xc3\xf8".to_vec()
    }

    fn unit(id: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, id];
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    fn program(packs: usize) -> Vec<u8> {
        let mut out = [pack(), unit(0xBB, &[0x80; 9])].concat();
        for i in 0..packs {
            if i != 0 {
                out.extend(pack());
            }
            out.extend(unit(0xE0, &noise(300 + i, 7)));
            out.extend(unit(0xC0, &noise(90, 9)));
        }
        out
    }

    #[test]
    fn mpeg_ps_cases() {
        let file = program(5);
        let whole = Some((Level::Structure, "mpg", file.len() as u64, 0, 0));
        assert_eq!(walk(mpeg_ps, &file), whole);
        assert_eq!(walk(mpeg_ps, &followed(&file)), whole);
        assert_eq!(walk(mpeg_ps, &[&file[..], &[0; 600]].concat()), whole);
        // the program end code belongs to the file; a padding packet does too
        let ended = [&file[..], b"\0\0\x01\xb9"].concat();
        assert_eq!(
            walk(mpeg_ps, &followed(&ended)),
            Some((Level::Structure, "mpg", ended.len() as u64, 0, 0))
        );
        let padded = [&file[..], &unit(0xBE, &[0xFF; 50])].concat();
        assert_eq!(
            walk(mpeg_ps, &followed(&padded)),
            Some((Level::Structure, "mpg", padded.len() as u64, 0, 0))
        );
        // an MPEG-1 pack header is 12 bytes
        let old = [
            b"\0\0\x01\xba\x21\x00\x01\x00\x01\x80\x00\x01".to_vec(),
            unit(0xBB, &[0x80; 6]),
            unit(0xE0, &noise(40, 1)),
        ]
        .concat();
        assert_eq!(
            walk(mpeg_ps, &followed(&old)),
            Some((Level::Structure, "mpg", old.len() as u64, 0, 0))
        );
        // a packet cut short: the last good offset is its start
        let last = file.len() as u64 - 96;
        assert_eq!(
            walk(mpeg_ps, &file[..file.len() - 10]),
            Some((Level::Partial, "mpg", 0, last, file.len() as u64 - 10))
        );
        // a packet of length zero has no end
        let open = [&file[..], &unit(0xE0, &[])].concat();
        assert_eq!(
            walk(mpeg_ps, &followed(&open)),
            Some((
                Level::Partial,
                "mpg",
                0,
                file.len() as u64,
                file.len() as u64
            ))
        );
        // a pack that is not followed by a system header is not the start of a file
        assert_eq!(walk(mpeg_ps, &file[14 + 15..]), None);
        assert_eq!(
            walk(mpeg_ps, &[pack(), unit(0xE0, &[1; 40])].concat()),
            None
        );
        // marker bits of the first pack, and a stream with no packet
        let mut wrong = file.clone();
        wrong[6] = 0;
        assert_eq!(walk(mpeg_ps, &wrong), None);
        assert_eq!(walk(mpeg_ps, &followed(&file[..14 + 15])), None);
    }

    fn resource(size: u64, flags: u8, offset: u64) -> Vec<u8> {
        let mut out = (size | u64::from(flags) << 56).to_le_bytes().to_vec();
        out.extend(offset.to_le_bytes());
        out.extend(size.to_le_bytes());
        out
    }

    fn wim_file(sizes: &[u64], integrity: bool) -> Vec<u8> {
        let mut body = Vec::new();
        let mut table = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            table.extend(resource(size, 0, 208 + body.len() as u64));
            table.extend(1u16.to_le_bytes());
            table.extend(1u32.to_le_bytes());
            table.extend([i as u8; 20]);
            body.extend(noise(size as usize, 11 + i as u32));
        }
        let table_at = 208 + body.len() as u64;
        let xml: Vec<u8> = "\u{feff}<WIM></WIM>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let xml_at = table_at + table.len() as u64;
        let mut out = b"MSWIM\0\0\0".to_vec();
        out.extend(208u32.to_le_bytes());
        out.extend(0x10d00u32.to_le_bytes());
        out.extend([0; 8]);
        out.extend([0x5A; 16]);
        out.extend(1u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(resource(table.len() as u64, 2, table_at));
        out.extend(resource(xml.len() as u64, 2, xml_at));
        out.extend(resource(0, 0, 0));
        out.extend(0u32.to_le_bytes());
        let check = noise(60, 2);
        if integrity {
            out.extend(resource(check.len() as u64, 0, xml_at + xml.len() as u64));
        } else {
            out.extend(resource(0, 0, 0));
        }
        out.extend([0; 60]);
        assert_eq!(out.len(), 208);
        out.extend(body);
        out.extend(table);
        out.extend(xml);
        if integrity {
            out.extend(check);
        }
        out
    }

    #[test]
    fn wim_cases() {
        let file = wim_file(&[700, 0, 300], false);
        let whole = Some((Level::Structure, "wim", file.len() as u64, 0, 0));
        assert_eq!(walk(wim, &file), whole);
        assert_eq!(walk(wim, &followed(&file)), whole);
        // an integrity table after the XML data is the end
        let checked = wim_file(&[400], true);
        assert_eq!(
            walk(wim, &followed(&checked)),
            Some((Level::Structure, "wim", checked.len() as u64, 0, 0))
        );
        // a lookup entry that reaches past everything else moves the end
        let mut far = file.clone();
        let entry = 208 + 1000 + 100;
        far[entry + 8..entry + 16].copy_from_slice(&5000u64.to_le_bytes());
        assert_eq!(
            walk(wim, &[&far[..], &[0; 5000]].concat()),
            Some((Level::Structure, "wim", 5300, 0, 0))
        );
        assert_eq!(
            walk(wim, &far),
            Some((Level::Partial, "wim", 0, 208, far.len() as u64))
        );
        // an entry of another part is not in this file
        far[entry + 24] = 2;
        assert_eq!(walk(wim, &far), whole);
        // cut inside the lookup table and inside the XML data
        assert_eq!(
            walk(wim, &file[..1250]),
            Some((Level::Partial, "wim", 0, 208, 1250))
        );
        assert_eq!(
            walk(wim, &file[..file.len() - 3]),
            Some((Level::Partial, "wim", 0, 208, file.len() as u64 - 3))
        );
        // header size, part number, XML that is not UTF-16, a lookup table of odd size, a
        // resource inside the header
        for (at, value) in [
            (8, 0xD1),
            (40, 2),
            (208 + 1000 + 150, b'<'),
            (48, 149),
            (57, 0),
        ] {
            let mut wrong = file.clone();
            wrong[at] = value;
            assert_eq!(walk(wim, &wrong), None, "{at}");
        }
    }

    fn pcx_file(width: u16, height: u16, planes: u8, palette: bool) -> Vec<u8> {
        let line = width + (width & 1);
        let mut out = vec![10, 5, 1, 8];
        for word in [0, 0, width - 1, height - 1, 72, 72] {
            out.extend(word.to_le_bytes());
        }
        out.extend([0; 48]);
        out.extend([0, planes]);
        out.extend(line.to_le_bytes());
        out.extend([1, 0]);
        out.resize(128, 0);
        let pixels = noise(
            usize::from(line) * usize::from(planes) * usize::from(height),
            13,
        );
        for row in pixels.chunks(usize::from(line) * usize::from(planes)) {
            let mut i = 0;
            while i < row.len() {
                let value = row[i] & 0xF0;
                let mut run = 1;
                while i + run < row.len() && row[i + run] & 0xF0 == value && run < 63 {
                    run += 1;
                }
                if run > 1 || value >= 0xC0 {
                    out.extend([0xC0 | run as u8, value]);
                } else {
                    out.push(value);
                }
                i += run;
            }
        }
        if palette {
            out.push(0x0C);
            out.extend(noise(768, 17));
        }
        out
    }

    #[test]
    fn pcx_cases() {
        let file = pcx_file(41, 30, 3, false);
        let whole = Some((Level::Structure, "pcx", file.len() as u64, 0, 0));
        assert_eq!(walk(pcx, &file), whole);
        assert_eq!(walk(pcx, &followed(&file)), whole);
        assert_eq!(walk(pcx, &[&file[..], &[0; 900]].concat()), whole);
        // a 256-colour file ends with its palette
        let indexed = pcx_file(64, 20, 1, true);
        assert_eq!(
            walk(pcx, &followed(&indexed)),
            Some((Level::Structure, "pcx", indexed.len() as u64, 0, 0))
        );
        assert_eq!(
            walk(pcx, &followed(&indexed[..indexed.len() - 769])),
            Some((Level::Structure, "pcx", indexed.len() as u64 - 769, 0, 0))
        );
        // cut short: partial, never a shorter complete file
        let cut = walk(pcx, &file[..file.len() - 40]).unwrap();
        assert_eq!((cut.0, cut.4), (Level::Partial, file.len() as u64 - 40));
        // a run that crosses the end of its row breaks the walk at that row
        let mut crossing = pcx_file(40, 4, 1, false);
        crossing.truncate(128);
        crossing.extend([0xC0 | 40, 1, 0xC0 | 39, 2, 0xC0 | 2, 3, 0xC0 | 39, 4]);
        assert_eq!(
            walk(pcx, &crossing),
            Some((Level::Partial, "pcx", 0, 130, 134))
        );
        // a run of length zero
        crossing.truncate(130);
        crossing.extend([0xC0, 9]);
        assert_eq!(
            walk(pcx, &crossing),
            Some((Level::Partial, "pcx", 0, 130, 132))
        );
        // encoding, depth, reserved byte, planes, odd bytes per line, a line too short for the
        // window, a filler that is not zero
        for (at, value) in [
            (2, 0),
            (3, 3),
            (64, 1),
            (65, 5),
            (66, 43),
            (66, 40),
            (100, 1),
        ] {
            let mut wrong = file.clone();
            wrong[at] = value;
            assert_eq!(walk(pcx, &wrong), None, "{at}");
        }
    }
}
