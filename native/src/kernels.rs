//! The kernels themselves, free of Python so the fuzz targets can call them directly.
//! Each one mirrors a pure-Python function in the `amanecer` package exactly; the Python tests
//! (tests/test_native.py) compare the two on random and adversarial inputs.

/// CRC-32C, chainable like `amanecer.core.crc.crc32c(data, crc)`.
pub fn crc32c(data: &[u8], crc: u32) -> u32 {
    crc32c::crc32c_append(crc, data)
}

/// MS-PST CRC-32: zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF.
pub fn pst_crc(data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new_with_initial(0xFFFF_FFFF);
    h.update(data);
    h.finalize() ^ 0xFFFF_FFFF
}

#[inline]
fn pst_sig(ib: u64, bid: u64) -> u16 {
    let x = ib ^ bid;
    (((x >> 16) ^ x) & 0xFFFF) as u16
}

#[derive(Clone, Copy, Debug)]
pub struct PstLayout {
    pub page: usize,
    pub trailer: usize,
    pub align: usize,
    pub block_trailer: usize,
    pub max_cb: usize,
}

#[derive(Default, Debug)]
pub struct PstScan {
    /// page offsets whose trailer ptype pair looks like a page (the caller verifies them)
    pub pages: Vec<u64>,
    /// (start, cb, bid) of data blocks whose signature and CRC check out, in file order
    pub blocks: Vec<(u64, u32, u64)>,
    pub bad_crc: u64,
}

/// The pure-Python loop of `amanecer.mail.pst.rebuild.scan` without numpy: page candidates at
/// every page boundary, data-block trailers at every `align` boundary.
pub fn pst_scan(mm: &[u8], l: &PstLayout) -> PstScan {
    pst_scan_window(mm, l, 0, 0)
}

/// Scan an aligned window with a prefix from the previous window. Page starts
/// and block ends in the overlap were checked by the previous window.
pub fn pst_scan_window(mm: &[u8], l: &PstLayout, base: u64, skip: usize) -> PstScan {
    let mut r = PstScan::default();
    let size = mm.len();
    if l.page == 0
        || l.align == 0
        || l.block_trailer < 16
        || l.trailer >= l.page - 1
        || l.block_trailer > l.align
        || skip > size
        || skip % l.page != 0
        || skip % l.align != 0
        || base.checked_add(size as u64).is_none()
    {
        return r;
    }
    if size >= l.page {
        let mut ib = skip;
        while ib + l.page <= size {
            let t = ib + l.trailer;
            let p = mm[t];
            if p == mm[t + 1] && (0x80..=0x86).contains(&p) {
                r.pages.push(base + ib as u64);
            }
            ib += l.page;
        }
    }
    let mut end = skip.saturating_add(l.align);
    while end <= size {
        let t = &mm[end - l.block_trailer..end - l.block_trailer + 16];
        let cb = u16::from_le_bytes([t[0], t[1]]) as usize;
        let ws = u16::from_le_bytes([t[2], t[3]]);
        let dcrc = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
        let b = u64::from_le_bytes([t[8], t[9], t[10], t[11], t[12], t[13], t[14], t[15]]);
        if cb > 0 && cb <= l.max_cb && b != 0 {
            let tot = (cb + l.block_trailer + l.align - 1) / l.align * l.align;
            if tot <= end {
                let s = end - tot;
                if pst_sig(base + s as u64, b) == ws {
                    if pst_crc(&mm[s..s + cb]) == dcrc {
                        r.blocks.push((base + s as u64, cb as u32, b));
                    } else {
                        r.bad_crc += 1;
                    }
                }
            }
        }
        end += l.align;
    }
    r
}

#[inline]
fn is_text_byte(c: u8) -> bool {
    c == 9 || c == 10 || c == 13 || (32..127).contains(&c)
}

#[inline]
fn is_cont(c: u8) -> bool {
    (0x80..=0xBF).contains(&c)
}

/// Per `gran`-byte window of `data`, `amanecer.salvage.regions._text_at`: 1 text, 0 not text,
/// 2 undecided (valid UTF-8 with non-ASCII characters, whose printability the caller checks
/// with Python's own Unicode tables).
pub fn text_flags(data: &[u8], gran: usize) -> Vec<u8> {
    let n = data.len();
    if gran == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n / gran + 1);
    let mut i = 0usize;
    while i < n {
        let we = (i + gran).min(n);
        if data[i..we].iter().all(|&c| is_text_byte(c)) {
            out.push(1);
            i += gran;
            continue;
        }
        let mut lo = i;
        let floor = i.saturating_sub(3);
        while lo > floor && is_cont(data[lo]) {
            lo -= 1;
        }
        if is_cont(data[lo]) {
            out.push(0);
            i += gran;
            continue;
        }
        let mut hi = we;
        let cap = (i + gran + 3).min(n);
        while hi < cap && is_cont(data[hi]) {
            hi += 1;
        }
        let v = match std::str::from_utf8(&data[lo..hi]) {
            Err(_) => 0,
            Ok(s) => {
                let mut nonascii = false;
                let mut bad = false;
                for ch in s.chars() {
                    let c = ch as u32;
                    if c < 0x80 {
                        if !is_text_byte(c as u8) {
                            bad = true;
                            break;
                        }
                    } else {
                        nonascii = true;
                    }
                }
                if bad {
                    0
                } else if nonascii {
                    2
                } else {
                    1
                }
            }
        };
        out.push(v);
        i += gran;
    }
    out
}

/// Shannon entropy in bits per byte, summed over byte values in order of first appearance
/// (the order of Python's Counter).
fn entropy_and_distinct(w: &[u8]) -> (f64, usize) {
    let mut cnt = [0u32; 256];
    let mut order = [0u8; 256];
    let mut k = 0usize;
    for &c in w {
        if cnt[c as usize] == 0 {
            order[k] = c;
            k += 1;
        }
        cnt[c as usize] += 1;
    }
    let n = w.len() as f64;
    let mut h = 0.0f64;
    for &c in &order[..k] {
        let p = cnt[c as usize] as f64 / n;
        h += p * p.log2();
    }
    (-h, k)
}

/// Per window, `amanecer.salvage.regions.looks_random`: 1 / 0, or 2 when the entropy lies
/// within 1e-9 of its threshold (float summation order could differ; the caller decides).
/// Thresholds come from the caller, computed in Python: (dmin, emin) for full windows and for
/// the short last window.
pub fn random_flags(data: &[u8], gran: usize, full: (f64, f64), last: (f64, f64)) -> Vec<u8> {
    let n = data.len();
    if gran == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n / gran + 1);
    let mut i = 0usize;
    while i < n {
        let w = &data[i..(i + gran).min(n)];
        let (dmin, emin) = if w.len() == gran { full } else { last };
        let v = if w.len() < 16 {
            0
        } else {
            let (h, d) = entropy_and_distinct(w);
            if (d as f64) < dmin {
                0
            } else if (h - emin).abs() < 1e-9 {
                2
            } else if h >= emin {
                1
            } else {
                0
            }
        };
        out.push(v);
        i += gran;
    }
    out
}

#[inline]
fn is_weird(c: u8) -> bool {
    c <= 8 || c == 0x0b || c == 0x0c || (0x0e..=0x1f).contains(&c) || c >= 0x7f
}

#[inline]
fn nonprint(w: &[u8]) -> usize {
    w.iter().filter(|&&c| !is_text_byte(c)).count()
}

/// The tests of `amanecer.core.entropy.ciphertext_like` after the deflate test: text with a
/// run of control/high bytes, or a random-looking 256-byte window beside text or zeros.
pub fn cipher_mixed(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let len = b.len() as f64;
    let ascii_share = 1.0 - nonprint(b) as f64 / len;
    if ascii_share >= 0.9 {
        let mut run = 0;
        for &c in b {
            if is_weird(c) {
                run += 1;
                if run >= 3 {
                    return true;
                }
            } else {
                run = 0;
            }
        }
    }
    let (mut random, mut text, mut zero) = (false, false, false);
    let mut k = 0usize;
    while k < b.len() {
        let w = &b[k..(k + 256).min(b.len())];
        k += 256;
        if w.len() < 64 {
            continue;
        }
        if w.iter().all(|&c| c == 0) {
            zero = true;
            continue;
        }
        let mut seen = [false; 256];
        let mut d = 0usize;
        for &c in w {
            if !seen[c as usize] {
                seen[c as usize] = true;
                d += 1;
            }
        }
        if d >= 120.min(w.len() * 15 / 32) {
            random = true;
        } else if 1.0 - nonprint(w) as f64 / w.len() as f64 >= 0.95 {
            text = true;
        }
    }
    random && (text || zero)
}

/// Offsets h in [start, end) with needle at h, h + len(needle) <= end and h % align == 0, in
/// order: `RawImage.find_all` over a buffer. Aligned needles are compared only at aligned
/// offsets (one probe per `align` bytes); unaligned ones use memchr's SIMD memmem.
pub fn find_all(hay: &[u8], needle: &[u8], align: usize, start: usize, end: usize) -> Vec<u64> {
    let end = end.min(hay.len());
    let mut out = Vec::new();
    let k = needle.len();
    if start > end || align == 0 || k == 0 || end - start < k {
        return out;
    }
    if align >= 64 {
        let mut i = start.div_ceil(align) * align;
        while i + k <= end {
            if hay[i] == needle[0] && &hay[i..i + k] == needle {
                out.push(i as u64);
            }
            i += align;
        }
    } else {
        let f = memchr::memmem::Finder::new(needle);
        let mut pos = start;
        while pos + k <= end {
            match f.find(&hay[pos..end]) {
                None => break,
                Some(j) => {
                    let h = pos + j;
                    if h % align == 0 {
                        out.push(h as u64);
                    }
                    pos = h + 1;
                }
            }
        }
    }
    out
}

/// `amanecer.containers.repair._find_bat`'s inner loop over one candidate MiB at file offset `o`:
/// (valid payload entries with distinct present offsets other than `o`, invalid entries in the
/// first 4 KiB).
pub fn vhdx_bat_score(raw: &[u8], fsize: u64, o: u64) -> (u64, u64) {
    const MIB: u64 = 1 << 20;
    let mut seen = std::collections::HashSet::new();
    let (mut good, mut bad) = (0u64, 0u64);
    let mut k = 0usize;
    while k + 8 <= raw.len() {
        let v = u64::from_le_bytes(raw[k..k + 8].try_into().unwrap());
        let state = v & 7;
        let off = (v >> 20) << 20;
        let ok = if (v >> 3) & ((1 << 17) - 1) != 0 {
            false
        } else if !matches!(state, 0 | 1 | 2 | 3 | 6 | 7) {
            false
        } else if state == 6 || state == 7 {
            MIB <= off && off < fsize
        } else {
            off == 0 || state == 3
        };
        if k < 4096 && !ok {
            bad += 1;
        }
        if ok && (state == 6 || state == 7) && off != o && seen.insert(off) {
            good += 1;
        }
        k += 8;
    }
    (good, bad)
}

/// Same refusal as the Python decoder: a block stating more than 256 MiB (snap would allocate the
/// stated length up front, up to 4 GiB, before finding the input short).
pub const SNAPPY_MAX: usize = 1 << 28;

pub fn snappy_decompress(src: &[u8]) -> Result<Vec<u8>, String> {
    match snap::raw::decompress_len(src) {
        Ok(n) if n > SNAPPY_MAX => return Err("snappy: stated length too large".into()),
        Err(e) => return Err(format!("snappy: {e}")),
        _ => {}
    }
    snap::raw::Decoder::new()
        .decompress_vec(src)
        .map_err(|e| format!("snappy: {e}"))
}

pub fn lz4_block_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    lz4_flex::block::decompress(src, max_out).map_err(|e| format!("lz4: {e}"))
}

pub fn snappy_compress(src: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new()
        .compress_vec(src)
        .unwrap_or_default()
}

pub fn lz4_compress(src: &[u8]) -> Vec<u8> {
    lz4_flex::block::compress(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known() {
        assert_eq!(crc32c(b"123456789", 0), 0xE306_9283);
        assert_eq!(crc32c(b"6789", crc32c(b"12345", 0)), 0xE306_9283);
    }

    #[test]
    fn pst_crc_known() {
        // zlib.crc32(b"123456789", 0xFFFFFFFF) ^ 0xFFFFFFFF
        let mut h = crc32fast::Hasher::new_with_initial(0xFFFF_FFFF);
        h.update(b"123456789");
        assert_eq!(pst_crc(b"123456789"), h.finalize() ^ 0xFFFF_FFFF);
    }

    #[test]
    fn text_basic() {
        assert_eq!(text_flags(b"hello wo\x01\x02rld ", 8), vec![1, 0]);
        assert_eq!(text_flags("caf\u{e9} ok!".as_bytes(), 8), vec![2, 1]);
    }
}
