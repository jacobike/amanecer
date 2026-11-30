#![no_main]
//! Snappy and LZ4 block decoding of hostile input: errors are fine, panics and overruns are not;
//! valid data round-trips.
use amanecer_native::kernels::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = lz4_block_decompress(data, 1 << 16) {
        assert!(v.len() <= 1 << 16);
    }
    let _ = snappy_decompress(data);
    assert_eq!(snappy_decompress(&snappy_compress(data)).unwrap(), data);
    assert_eq!(lz4_block_decompress(&lz4_compress(data), data.len()).unwrap(), data);
});
