# Third-party crates in amanecer-native

The optional extension (`native/`, GPL-3.0-or-later) links these crates from crates.io. All licences are
compatible with GPL-3.0-or-later; where a crate is dual-licensed, it is used under its permissive
(MIT or Apache-2.0) option. The pure-Python package uses none of them.

Linked into the extension:

| Crate | Version | Licence | Used for |
|---|---|---|---|
| crc32c | 0.6.9 | MIT OR Apache-2.0 | CRC-32C (SSE4.2 / ARMv8 CRC instructions where present) |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | the MS-PST CRC-32 (SIMD / PCLMULQDQ where present) |
| memchr | 2.8.3 | Unlicense OR MIT | SIMD substring search (`memmem`) |
| snap | 1.1.2 | BSD-3-Clause | Snappy raw-format blocks (AFF4) |
| lz4_flex | 0.11.7 | MIT | LZ4 block format (AFF4), safe-decode mode |
| pyo3, pyo3-ffi, pyo3-macros, pyo3-macros-backend, pyo3-build-config | 0.27.2 | MIT OR Apache-2.0 | the Python bindings |
| libc | 0.2.191 | MIT OR Apache-2.0 | (pyo3) |
| cfg-if, once_cell, memoffset, portable-atomic, unindent, indoc | various | MIT OR Apache-2.0 / MIT | (pyo3 and its macros) |
| libz-sys | 1.1.33 | MIT OR Apache-2.0 | zlib bindings; only with the `salvage-zlib` feature, which the wheel does not enable |

Build-time only (proc macros and build scripts, not shipped in the wheel): proc-macro2, quote,
syn, heck, autocfg, rustversion, rustc_version, semver (MIT OR Apache-2.0), unicode-ident
((MIT OR Apache-2.0) AND Unicode-3.0), target-lexicon (Apache-2.0 WITH LLVM-exception); with the
`salvage-zlib` feature also cc, pkg-config, vcpkg, find-msvc-tools and shlex (MIT OR Apache-2.0).

Fuzzing only (`native/fuzz/`, never shipped): libfuzzer-sys (MIT OR Apache-2.0, bundles LLVM's
libFuzzer under Apache-2.0 WITH LLVM-exception).

Considered and not used: `ntfs` (Colin Finck, MIT OR Apache-2.0) and `mft`/`evtx` (omerbenamram,
MIT OR Apache-2.0) are good parsers of intact NTFS volumes, but amanecer's NTFS code works on
partial, damaged volumes and on single records out of context (anchors, verdicts per file), and the
profile showed no NTFS hot spot worth a second implementation. zlib-rs / flate2 were not adopted:
every zlib use in the Python package goes through CPython's zlib module, which is already C, and the
ciphertext test depends on deflate's exact output size, which only the same zlib reproduces.
