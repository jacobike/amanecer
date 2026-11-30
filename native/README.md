# amanecer-native

Optional compiled kernels for amanecer: installs the `amanecer_native` module (CRC-32C, PST/OST
trailer scan, signature search, VHDX BAT scoring, entropy window tests, Snappy/LZ4 block
decoding). amanecer gives identical results without it. Install with `pip install ./native` from
a checkout (needs a Rust toolchain), or from a built wheel. Set `AMANECER_NATIVE=0` to force the
pure-Python kernels.
