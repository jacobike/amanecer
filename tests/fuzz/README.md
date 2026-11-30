# Fuzzing

Two fuzzers: a mutation fuzzer for the Python parsers that read hostile input, and cargo-fuzz
targets for the optional Rust kernels (`native/`). Both use synthetic seeds only.

## Python parsers (`fuzz_parsers.py`)

Pure Python, no extra packages. Targets (list them with `--list`):

| Target | Entry point | Seed |
|---|---|---|
| `fs:ntfs`, `fs:ext4`, `fs:ext4-nocsum`, `fs:ext2`, `fs:xfs`, `fs:fat32`, `fs:exfat` | `fs.guest.open_volume`, `files()`, `anchors()` | `corpus/*.raw.seed` |
| `container:c.qcow2`, `c-v2c.qcow2`, `c.vmdk`, `c-stream.vmdk`, `c.vdi`, `c.vhd`, `c.vhdx` | each plugin's `file_layout()` and `find()` | `corpus/c.*.seed` |
| `container:c-snap.qcow2`, `c-aes.qcow2`, `c-luks.qcow2` | qcow2 `file_layout()` with `snapshot=` and `secrets=`, the decryptors, `locate_snapshot_table()` | `corpus/c-snap.qcow2.seed`; the encrypted ones are built from `c.qcow2` at run time (legacy AES clusters, a one-slot LUKS1 header) |
| `vmdk:descriptor`, `vmdk:set` | `vmdk.descriptor.parse()`, `find()`, `extentset.make_layout()` | a descriptor text; a descriptor with `c.vmdk` as its sparse extent |
| `vhdx:rebuild` | `repair.examine_vhdx()` and `vhdx.rebuild.plan()` | `corpus/c.vhdx.seed` |
| `pst:512`, `pst:4k`, `pst:4k-z` | `pst.rebuild.detect`, `pst.reader.Pst`, folders and messages | made by `tests/gen/pstgen.py` |
| `image:fx.E01`, `fx2.Ex01`, `py_*.aff4` | `core.image.Image`, reads, `verify()` | `tests/fixtures/` |
| `vss` | `fs.vss.VSSVolume` and snapshot reads | made by `tests/forensic/vsswriter.py` |
| `fs:refs` | `fs.refs.RefsVolume`: checkpoint, container table, allocators, directory tables, older page copies; `core.host` hooks; `fs.deleted.refs` | made by `tests/gen/refs_gen.py` |
| `salvage:zip`, `odt`, `png`, `jpeg`, `pdf`, `sqlite`, `txt` | `salvage.core.salvage_file` | made by `tests/salvage_gen.py` |
| `decompress:snappy`, `decompress:lz4` | the AFF4 block decoders | small hand-made blocks |
| `undelete:ntfs` ... `undelete:exfat` | `fs.deleted.scan`, verdicts, free ranges (`fuzz_carve.py`) | `corpus/*.raw.seed` |
| `carve:<sample>` (44) | every carving validator, then `carve.carver.carve` with fragment search | made by `tests/gen/carve_samples.py` |

A finding is an exception other than the parser's declared "not valid" errors (`ValueError`;
`PstError` for PST; `BadZipFile` for AFF4), a run over `--timeout` seconds, or a `MemoryError` under
the address-space limit (`--mem-gb`, Linux only). Findings are written to `findings/` as gzipped
pickles of (target, input).

```sh
python3 tests/fuzz/fuzz_parsers.py --target fs:ext4 --seconds 120      # one target
python3 tests/fuzz/fuzz_parsers.py --replay tests/fuzz/findings/*.gz   # with tracebacks
sh tests/fuzz/run_all.sh 300                                           # all, in parallel (Linux)
```

On macOS there is no address-space limit, so a runaway allocation shows up as swapping, not as a
finding; run it in a Linux container, for example
`docker run --rm -v "$PWD":/src -w /src python:3.12 sh tests/fuzz/run_all.sh 300`.

`regressions/` holds inputs that the parsers must handle: each must end in a parsed result or the
module's own error, within the time and memory limits. `tests/test_fuzz_regressions.py` replays
them with the unit tests. When you fix a finding, copy its file there.

### Seeds

`corpus/` holds small file-system and container images as sparse seeds (`sparse.py`: the non-zero
sectors only, gzipped; the 300 MiB XFS image is 6 KiB). They are rebuilt with mkfs/qemu-img in
the `tests/gen` Docker image, without mounting anything:

```sh
docker build -t amanecer-test tests/gen
docker run --rm -v "$PWD":/src -w /src amanecer-test sh tests/fuzz/make_seeds.sh
```

## Interface layer (`fuzz_interfaces.py`)

Targets `jsonrpc` (the MCP message parser `interface.mcp.parse_message` and the dispatcher, with
mutated and structurally altered messages; no step is executed) and `plan` (free-text and
structured goals: no undeclared exception, deterministic output, step ids and approvals as the
runner computes them).

```sh
python3 tests/fuzz/fuzz_interfaces.py --seconds 120
```

## Rust kernels (`native/fuzz/`, cargo-fuzz)

Targets: `pst_scan` (both PST layouts and fuzzed ones; reported blocks stay inside the buffer),
`windows` (text/random window flags, ciphertext test, CRC-32C chaining, VHDX BAT scoring),
`find_all` (against a naive search), `decompress` (Snappy/LZ4 on hostile input; round trips).
cargo-fuzz needs a nightly toolchain:

```sh
cd native/fuzz
cargo +nightly fuzz run decompress -- -max_total_time=300 -rss_limit_mb=2048
```

The Python side additionally compares every kernel with its pure-Python version on random and
adversarial inputs (`tests/test_native.py`), so a kernel that disagrees with Python fails the tests
even where it does not crash.

## Encrypted-volume targets

`fuzz_crypto.py` has the same driver and options for the BitLocker volume header / FVE metadata / .BEK
parsers and the LUKS1/LUKS2 headers (needs `cryptography`): `python3 tests/fuzz/fuzz_crypto.py --seconds 60`.
KDF cost limits are lowered during the run so a mutated iteration count is not reported as a hang.
