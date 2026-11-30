#![no_main]
//! Aligned and unaligned search against a naive reference.
use amanecer_native::kernels::find_all;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let k = (data[0] as usize % 6) + 1;
    let align = [1usize, 2, 3, 64, 128, 512][data[1] as usize % 6];
    let start = data[2] as usize % 32;
    let hay = &data[3..];
    if hay.len() < k {
        return;
    }
    let needle = hay[..k].to_vec();
    let end = hay.len() - (data[2] as usize >> 5).min(hay.len());
    let got = find_all(hay, &needle, align, start, end);
    let mut want = Vec::new();
    let mut h = start;
    while h + k <= end {
        if h % align == 0 && hay[h..h + k] == needle[..] {
            want.push(h as u64);
        }
        h += 1;
    }
    assert_eq!(got, want);
});
