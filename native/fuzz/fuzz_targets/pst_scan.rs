#![no_main]
//! The PST trailer scan on arbitrary bytes, with both real layouts and a fuzzed one.
use amanecer_native::kernels::{pst_scan, PstLayout};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let (cfg, body) = data.split_at(8);
    for l in [
        PstLayout { page: 512, trailer: 496, align: 64, block_trailer: 16, max_cb: 8176 },
        PstLayout { page: 4096, trailer: 4072, align: 512, block_trailer: 24, max_cb: 65512 },
        PstLayout {
            page: cfg[0] as usize * 8,
            trailer: cfg[1] as usize * 4,
            align: cfg[2] as usize,
            block_trailer: cfg[3] as usize,
            max_cb: u16::from_le_bytes([cfg[4], cfg[5]]) as usize,
        },
    ] {
        let r = pst_scan(body, &l);
        for &(s, cb, _bid) in &r.blocks {
            assert!(s as usize + cb as usize <= body.len());
        }
        for &p in &r.pages {
            assert!(p as usize + l.page <= body.len());
        }
    }
});
