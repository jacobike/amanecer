#![no_main]
//! The window classifiers and CRCs: no panics, one flag per window, flags in range, CRC chaining.
use amanecer_native::kernels::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let gran = (data[0] as usize % 70) + 1;
    let body = &data[1..];
    let n = body.len().div_ceil(gran);
    let t = text_flags(body, gran);
    assert_eq!(t.len(), n);
    assert!(t.iter().all(|&v| v <= 2));
    let r = random_flags(body, gran, (10.0, 3.0), (5.0, 2.0));
    assert_eq!(r.len(), n);
    let _ = cipher_mixed(body);
    let a = crc32c(body, 0);
    let (x, y) = body.split_at(body.len() / 2);
    assert_eq!(crc32c(y, crc32c(x, 0)), a);
    let _ = pst_crc(body);
    let _ = vhdx_bat_score(body, (data[0] as u64) << 24, 1 << 20);
});
