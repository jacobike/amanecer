# Python reference and Rust benchmarks

Measured on 2026-11-28 on an Apple M5 Pro running macOS 27.2.1. The baseline was
the Python reference, installed from a wheel on CPython 3.12.13 with its native extension
enabled. The second implementation was the standalone Rust 0.2.0-alpha.0
workspace built with rustc 1.100.1 using `--release --locked`.

| Workload | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Image info, raw | 76.19 ms | 3.43 ms | 22.22× |
| Image info, sparse VHDX | 64.82 ms | 3.72 ms | 17.42× |
| Stored hash verification, Ex01 fixture | 47.68 ms | 3.94 ms | 12.10× |
| Quick probe, sparse VHDX | 65.81 ms | 3.44 ms | 19.12× |
| Output manifest verification, 64 MiB | 70.68 ms | 25.93 ms | 2.73× |
| Full tool index, 873 entries | 250.80 ms | 4.65 ms | 53.94× |
| Sequential read and SHA-256, 64 MiB raw | 47.01 ms | 26.34 ms | 1.78× |
| Sequential read and SHA-256, 64 MiB sparse VHDX | 55.91 ms | 25.00 ms | 2.24× |
| Convert 64 MiB sparse VHDX to raw and write a manifest | 133.56 ms | 79.91 ms | 1.67× |

Times are medians of 11 warm-cache runs, with one unmeasured warm-up per
implementation and alternating process order. Each run includes process startup.
The sequential reader reads 64 KiB at a time and emits only the digest. The raw
and VHDX contain identical logical bytes, with every second 1 MiB block zero.
The conversion includes input and output SHA-256 and manifest creation. The
harness compares command results, excluding version and implementation-specific
manifest hashes, and checks media digests against the generated source bytes.

Startup and fixed overhead explain much of the difference in short metadata
commands. The full index comparison includes the Python wheel's catalogue-loading
cost. The sequential and conversion rows characterize the tested read and write
paths on this machine. PST, salvage, MCP, UTCP and Hyper-V captures are outside
these measurements.

### Installed Rust command

On November 29, the same nine workloads were run against the executable installed
from the wheel. The Python baseline was the installed Python reference
with its native extension enabled. The harness checked both distribution and
module versions, and recorded SHA-256 for the Rust CLI and reader. A Windows VM
was running on the host during these measurements.

| Workload | Python median | Rust median | Speedup |
| --- | ---: | ---: | ---: |
| Full tool index | 268.65 ms | 5.53 ms | 48.56× |
| Verify output manifest, 64 MiB | 77.99 ms | 28.54 ms | 2.73× |
| Read and hash 64 MiB sparse VHDX | 58.20 ms | 26.92 ms | 2.16× |
| Convert 64 MiB sparse VHDX to raw with manifest | 150.13 ms | 91.32 ms | 1.64× |

All nine workloads passed the output comparisons across 11 paired runs.
The sequential read rows use the release reader example. To reproduce with
the installed command, pass `--rust "$(command -v amanecer)"` to the benchmark
harness. [All samples and executable hashes](data/bench-rust-installed-wheel.json)

### Intel macOS binaries running under Rosetta 2

The x86-64 Python interpreter, packaged Rust CLI and release reader each ran
under Rosetta 2 on an Apple M5 Pro. The baseline was the
pure-Python reference wheel on CPython 3.12.13. Its optional
macOS native extension is built for arm64 only. The Rust CLI and reader came from the
same verified source snapshot. A Windows VM and container jobs shared the
host during measurement. Native Intel hardware timings remain unmeasured.

| Workload | Python median | Rust median | Speedup |
| --- | ---: | ---: | ---: |
| Image info, raw | 280.82 ms | 16.87 ms | 16.65× |
| Image info, sparse VHDX | 238.78 ms | 19.07 ms | 12.53× |
| Stored hash verification, Ex01 | 140.95 ms | 19.13 ms | 7.37× |
| Quick probe, sparse VHDX | 250.69 ms | 18.09 ms | 13.86× |
| Output manifest verification, 64 MiB | 264.11 ms | 244.13 ms | 1.08× |
| Full tool index | 503.69 ms | 18.47 ms | 27.27× |
| Sequential read and SHA-256, 64 MiB raw | 209.80 ms | 213.83 ms | 0.98× |
| Sequential read and SHA-256, 64 MiB sparse VHDX | 228.65 ms | 211.91 ms | 1.08× |
| Convert 64 MiB sparse VHDX to raw and write a manifest | 562.39 ms | 448.68 ms | 1.25× |

Each pair checked equivalent results across 11 alternating runs after warm-up.
Raw read and hashing took about 2% longer in Rust. Full VHDX conversion
took about 20% less time and produced the same guest bytes and normalized
manifest. The sequential workloads use the standalone reader example.

To reproduce, install the archived pure-Python wheel into an x86-64 CPython
environment, extract the x86-64 release CLI, and build the reader from the
matching source using `cargo build --locked --release --target x86_64-apple-darwin
-p amanecer-io --example read_media` in the Rust workspace. Run the following
with paths to those x86-64 executables.

```sh
"$PYTHON_X64" tests/bench/compare_rust.py --python "$PYTHON_X64" --rust "$CLI_X64" \
  --reader "$READER_X64" --repeats 11 --mib 64 --output rosetta-samples.json
```

[Raw samples, image sizes, architecture and artifact hashes](data/bench-rust-macos-x86_64-rosetta.json)

## NTFS recovery with the Rust engine

The same host ran the Python CLI with the Python and Rust NTFS paths,
using 11 alternating runs after each path passed an unmeasured comparison.
The 4 MiB MFT batch has 4,096 records. The 8 MiB NTFS fixture contains live and
deleted files, including a compressed live file, a stale parent reference,
index-slack names, a runlist gap and an MFT bitmap stored in an extension
record. For `recover`, the harness
wraps the same NTFS volume in a synthetic VHDX. Both paths produced identical
file bytes, verdicts, reports and deterministic manifest records after excluding
the software field from the manifest comparison.

| Workload | Python NTFS | Rust NTFS | Speedup |
| --- | ---: | ---: | ---: |
| Parse the MFT batch and create Python records | 14.64 ms | 10.26 ms | 1.43× |
| Run the full NTFS undelete CLI on the 8 MiB image | 102.70 ms | 103.97 ms | 0.99× |
| Recover VHDX containing the 8 MiB NTFS image | 171.36 ms | 171.08 ms | 1.00× |

The Rust parser was faster on the 4 MiB batch. Both small end-to-end workloads
took about the same time. The Rust engine runs NTFS discovery, content checks,
verdict selection, path sanitization, sparse copying and CSV and inventory JSON
encoding. Python runs the CLI, VHDX container reconstruction and manifests.

The parity harness also checked the existing `real-1` NTFS host image and its
record-wiped variant. Python and Rust agreed on the allocation maps and all 165
live file entries in each image, with 246 and 245 deleted candidates,
respectively. [Real-case comparison](comparison.md)

Build and install the engine wheel, then run `python oracle/ntfs_mft.py --repeats 11`.
Pass `--volume-image` to compare metadata on an existing NTFS image with its
volume at byte offset zero. [NTFS benchmark samples](data/bench-rust-ntfs.json)

## Recovered content

The same host ran 11 warm iterations with each implementation, alternating
timed order. Each comparison checked the result against the reference or
against independently generated bytes. These are operation timings inside
one Python process, with an optimized Rust wheel for the native runs.

| Workload | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| PNG chunk checksums and coverage, 16 MiB | 2.3144 ms | 0.7949 ms | 2.91× |
| ZIP member checksums and coverage, 16 MiB deflated | 3.5949 ms | 1.8665 ms | 1.93× |
| LZNT1 decode, 4 MiB of repeated-byte data | 101.7254 ms | 0.3668 ms | 277× |
| Deleted-file coverage against a bitmap, 256 MiB logical | 11.5906 ms | 0.0032 ms | 3,622× |
| Sparse output write, 16 MiB mapped and 3 MiB of holes | 1.6500 ms | 1.7212 ms | 0.96× |
| Deleted-file CSV, 10,000 records | 6.7788 ms | 4.3717 ms | 1.55× |
| Deleted-file JSON, 10,000 records | 45.2465 ms | 5.7347 ms | 7.89× |

The LZNT1 input favors a single-byte fill in each chunk. The allocation test
measures bitmap accounting with no bulk media I/O. The sparse writer uses
the same Python file object in both cases. Its independent output hash is
checked after timing. Both report workloads include writing to disk and verify
the resulting bytes after timing. The CSV workload uses five fields per record,
and the JSON workload uses the full inventory record.
[Recovered-content benchmark samples](data/bench-rust-content.json)

Build and install the engine wheel, then run
`python oracle/recovered_content.py --repeats 11`.

## Reproduce

Install the Python reference and the matching `amanecer-native` wheel in a separate
environment. Pass that environment's Python to the harness.

```sh
cargo build --manifest-path rust/Cargo.toml --release --locked --workspace --bins --examples
python tests/bench/compare_rust.py --python /path/to/python-environment/bin/python --repeats 11 --mib 64
```

[Raw samples](data/bench-rust-preview.json) · [Benchmark harness](../tests/bench/compare_rust.py) · [Rust migration status](../rust/README.md)

## Case-logged CLI calls

The native and Python CLIs both ran `call image.info` on the same seven-byte
raw fixture, using a fresh case each run. Input hashing was disabled in both.
Timing includes process startup, reading the image, writing the run manifest
and summary, and appending the step log. The same host ran 11 warm alternating
trials with the current Python reference on CPython 3.14.6 and the optimized Rust
binary. Median wall time was **164.94 ms in Python** and **15.52 ms in Rust**
(**10.62×**). This measures the command invoked by the UTCP manual, excluding
the UTCP client's own startup and message handling.

With the dependencies in the Rust CI workflow installed, run
`python oracle/check_utcp.py --rust rust/target/release/amanecer --repeats 11`.
[Case-call benchmark samples](data/bench-rust-call.json)

## MCP calls

The Python and Rust stdio servers stayed open while taking the same modern
`tools/call` request for `image.info` on a seven-byte raw image. The workload
includes each server's deadline worker, image inspection, manifest and summary
writes, and the case-log append. Input hashing was disabled. The median of 11
alternating warm runs on the same host was **93.00 ms in Python** and **14.91 ms
in Rust** (**6.24×**). The harness checks each reply and verifies the completed
case-log chains.

With the MCP dependency in the Rust CI workflow installed, run
`python oracle/check_mcp.py --rust rust/target/release/amanecer --repeats 11`.
[MCP benchmark samples](data/bench-rust-mcp.json)

## Tool and capability catalogue

Each command returned the same records, including adapter availability for the
tools checked. Medians include CLI startup and local binary version checks over
11 alternating runs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Tool check for two catalogue entries | 80.44 ms | 14.84 ms |
| Full capability catalogue | 82.32 ms | 15.54 ms |
| Capabilities for an E01 fixture | 84.14 ms | 15.64 ms |

`python oracle/check_adapters.py --rust rust/target/release/amanecer --catalogue-repeats 11 --catalogue-output catalogue-samples.json`.
[Catalogue benchmark samples](data/bench-rust-catalogue.json)

Offline `tools refresh --run` regenerated all 873 tool entries and the
enrichment file byte-for-byte against Python. On 11 paired runs against a
temporary copy of the local catalogue sources and cache, median latency was
**156.76 ms** for Python and **59.97 ms** for standalone Rust.

`python oracle/tools_catalogue.py --rust rust/target/release/amanecer --repeats 11 --output catalogue-upkeep-samples.json`.
[Catalogue maintenance benchmark samples](data/bench-rust-catalogue-upkeep.json)

## QEMU adapter conversion

Both CLIs used the same pinned QEMU 11.1.3 binary on the same QCOW2 fixture and
verified the recovered raw bytes and `complete (unchecked)` verdict on each run.
Timing includes binary hash and version checks, conversion, output hashes, and
report and manifest writing. Over 11 warm alternating runs, median wall time
was **111.84 ms in Python** and **36.16 ms in Rust** (**3.09×**). The benchmark
used direct execution with the explicit `--unsandboxed` flag.

With an installed QEMU binary that passes the adapter's pin check, run
`python oracle/check_adapters.py --rust rust/target/release/amanecer --real-qemu --repeats 11`.
[Adapter benchmark samples](data/bench-rust-adapters.json)

The Docker oracle verified nine executable pins across QEMU, libewf, The
Sleuth Kit, libvshadow, libpff, and PhotoRec, then compared ten operations over
11 paired runs each. Timings include verifying the executable in an immutable
image and running the operation in its sandbox.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| QEMU conversion | 747.96 ms | 658.83 ms |
| The Sleuth Kit extraction | 763.32 ms | 676.77 ms |
| libpff export | 834.71 ms | 720.86 ms |
| PhotoRec carving | 758.51 ms | 681.81 ms |

Build `tests/forensic/Dockerfile.pinned-adapters` with a Linux ARM64 Docker
engine and tag the image `amanecer-pinned-adapters:noble`. Run
`python oracle/check_pinned_adapters.py --rust rust/target/release/amanecer --image amanecer-pinned-adapters:noble --repeats 11 --output pinned-adapters-samples.json`.
[Pinned adapter benchmark samples](data/bench-rust-pinned-adapters.json)

## Standalone NTFS undelete

Both CLIs ran `undelete` on the same 8 MiB NTFS fixture and wrote recovered
files, CSV and JSON reports, output hashes and a v1 manifest. The harness
compared those outputs and the deterministic manifest after excluding the
software field. Median wall time over 11 alternating runs was **100.93 ms
in Python** and **15.68 ms in Rust** (**6.44×**), including startup and
input and output hashing. The other NTFS benchmarks measure the Python CLI
with either its Python or Rust engine, which has a different startup cost.

Install the engine wheel to build the fixture, then run
`python oracle/undelete.py --rust rust/target/release/amanecer --repeats 11`.
The same oracle checked MBR, GPT, and explicit-offset runs, plus report-only
runs on the two cached 2.6 GB NTFS images.
[Standalone undelete benchmark samples](data/bench-rust-undelete.json)

## Standalone FAT32 and exFAT undelete

Both CLIs ran the same workflow on two 4 MiB fixtures. The FAT32 fixture
contains deleted short and long names, live and deleted subdirectories, and
a backup FAT. The exFAT fixture was created with `mkfs.exfat` and populated
using the kernel driver. Every timed run checked recovered bytes, verdicts,
reports, stdout, and deterministic manifest fields other than software metadata.
The timings include startup, extraction, and hashing. Each median uses 11
alternating runs.

| Fixture | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| FAT32 | 110.82 ms | 14.02 ms | 7.90× |
| exFAT | 101.87 ms | 13.03 ms | 7.82× |

Install the engine wheel to build the fixtures, then run
`python oracle/undelete.py --rust rust/target/release/amanecer --repeats 11 --fat-output fat-samples.json`.
[FAT32 and exFAT benchmark samples](data/bench-rust-fat-undelete.json)

## Standalone ext2, ext3, and ext4 undelete

Both CLIs processed the same 4 MiB images from `tests/fixtures/deleted` and
wrote recovered files, reports, and a v1 manifest. The comparison checks
known-answer payload hashes, verdicts, stdout, and deterministic manifest
fields outside software metadata. The medians include startup and hashing
and use 11 alternating runs.

| Fixture | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| ext2, orphaned indirect block | 93.00 ms | 11.94 ms | 7.79× |
| ext2, surviving inode maps | 87.83 ms | 12.23 ms | 7.18× |
| ext3, journal recovery | 85.17 ms | 12.23 ms | 6.96× |
| ext4, journal recovery | 82.44 ms | 12.10 ms | 6.82× |

Install the engine wheel to build the NTFS fixture used by the same oracle,
then run `python oracle/undelete.py --rust rust/target/release/amanecer --repeats 11 --ext-output ext-samples.json`.
[ext benchmark samples](data/bench-rust-ext-undelete.json)

## Standalone XFS undelete

Both CLIs processed 8 MiB synthetic XFS v4 and v5 images containing
deleted names in directory free space, stale inode extents, reallocated
blocks, and named files in the log. Known-answer payload hashes, verdicts,
reports, stdout and deterministic manifest fields outside software metadata
matched on every run. Each median uses 11 alternating runs and includes
startup and hashing. The oracle also checked the partition offset and a
report-only run over the repository's `mkfs.xfs` image.

| Fixture | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| XFS v4 | 96.60 ms | 15.82 ms | 6.11× |
| XFS v5 | 100.08 ms | 16.17 ms | 6.19× |

Install the engine wheel, then run
`python oracle/undelete.py --rust rust/target/release/amanecer --repeats 11 --xfs-output xfs-samples.json`.
[XFS benchmark samples](data/bench-rust-xfs-undelete.json)

Further fixtures include deleted inodes with cleared file sizes. They
check exact recovery of XML and other validated file types, including the
whole-block fallback when XML is malformed. The 11-pair medians were
186.67 to 40.81 ms for XFS v4 and 172.60 to 41.53 ms for XFS v5. Use the same
command to reproduce these workloads.
[Cleared-length benchmark samples](data/bench-rust-xfs-cleared-lengths.json)

## Standalone ReFS undelete

Both CLIs recovered the same fragmented deleted file from older directory
pages on synthetic ReFS 3.14 volumes. Each run matched the known payload
SHA-256, verdicts, reports, stdout and deterministic manifest fields outside
software metadata. Each median uses 11 alternating subprocess runs.

| Fixture | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| 4 KiB clusters, 32 MiB raw, with input hashing | 98.23 ms | 23.12 ms | 4.25× |
| 64 KiB clusters, 512 MiB sparse raw, without input hashing | 87.73 ms | 12.49 ms | 7.02× |

The oracle also verifies GPT discovery, allocation bitmap damage, reallocated
file blocks and missing checkpoints. Windows-made volumes remain a release
validation gate.

Install the engine wheel for the oracle's NTFS fixture and install the Python
reference in a separate Python environment. From the checkout, run

```sh
python oracle/undelete.py --rust rust/target/release/amanecer \
  --python-baseline /path/to/python-venv/bin/python \
  --repeats 11 --refs-output refs-samples.json
```

[ReFS benchmark samples](data/bench-rust-refs-undelete.json)

## ReFS host metadata in recover

The Python `recover` CLI reconstructed a fragmented fixed VHD on a synthetic
32 MiB ReFS host with each metadata engine. The VHD held a 128 KiB guest disk.
Both engines found the older runlist from the VHD footer and produced identical
VHD and guest bytes, reports, stdout and deterministic manifest fields outside
software metadata. The oracle also compared free-space maps and live-file checks.

Across 11 alternating runs, `recover` took **122.31 ms** with the Python ReFS
parser and **121.56 ms** with the Rust ReFS parser. The runs include process
startup and output writes and use `--no-hash-inputs`. Container assembly ran
through the Python CLI in both cases. Median end-to-end performance was similar
on this fixture.

Install the engine wheel and run
`python oracle/refs_host.py --repeats 11 --output refs-host-samples.json`.
[ReFS host benchmark samples](data/bench-rust-refs-host.json)

The standalone oracle checks whole-volume, MBR and GPT hosts, live-file
exclusion, and fallback when allocator or volume metadata is damaged. On
the same 32 MiB workload, medians across 11 runs were **117.85 ms** for
Python, **121.63 ms** for Python with the wheel, and **15.59 ms** for
standalone Rust. All three matched recovered VHD and guest bytes.
`python oracle/refs_host.py --rust rust/target/release/amanecer --repeats 11 --output refs-standalone-samples.json`.
[Standalone ReFS benchmark samples](data/bench-rust-refs-host-standalone.json)

## Zstandard-compressed qcow2

QEMU 11.1.3 wrote a 64 MiB logical disk with 768 compressed 64 KiB
clusters. Every fourth cluster was a hole. The Python reference used
the optional `zstandard` 0.25.0 wheel. Both implementations matched the
original raw disk's SHA-256 on each run. The conversion also matched the
deterministic manifest outside software metadata.

| Workload | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Sequential read and SHA-256 | 65.24 ms | 25.72 ms | 2.54× |
| Convert to raw and write a manifest | 134.75 ms | 66.92 ms | 2.01× |

Medians are over 11 alternating runs and include process startup. Install
`zstandard==0.25.0` in the Python baseline environment and build Rust with
`--release --locked --workspace --bins --examples`, then run

```sh
python tests/bench/compare_rust.py --python /path/to/python-venv/bin/python \
  --qcow2-zstd qemu-img --output qcow2-zstd-samples.json
```

[qcow2 Zstandard benchmark samples](data/bench-rust-qcow2-zstd.json)

Switching the optimized CLI from C Zstandard to the Rust decoder changed the
64 MiB sequential read and SHA-256 median from 27.57 ms to 30.35 ms over
11 runs. The Python CLI took 74.69 ms. All three matched the same hash.
`python tests/bench/compare_zstd_backends.py --before /path/to/c-zstd/amanecer --after rust/target/release/amanecer --output zstd-backend-samples.json`.
[Zstandard backend benchmark samples](data/bench-rust-qcow2-zstd-backends.json)

## qcow2 backing layers and saved snapshots

The Python reference and Rust I/O reader opened QEMU 11.1.3 fixtures, read
each 8 MiB guest disk in 64 KiB chunks and computed SHA-256. Every timed run
matched the digest of QEMU's raw export. The chain includes a raw base and
two qcow2 layers. Both readers received explicit parent paths. The snapshot
workload selected a saved state that differs from the active disk.

| Workload | Python reference | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Three-layer qcow2 chain | 39.73 ms | 5.78 ms | 6.87× |
| Internal snapshot by name | 39.25 ms | 5.82 ms | 6.74× |

The medians include process startup over 11 alternating runs. These are
intact-image reads through the I/O layer. Container reconstruction and
writing recovery reports are outside the timed workload.

```sh
python oracle/qcow2_views.py --rust rust/target/release/amanecer \
  --reader rust/target/release/examples/read_media \
  --qemu-img qemu-img --qemu-io qemu-io --repeats 11 \
  --output qcow2-views-samples.json
```

[qcow2 chain and snapshot benchmark samples](data/bench-rust-qcow2-views.json)

## VHD, VHDX and VDI differencing chains

The Python reference and Rust I/O reader read three layers supplied by the
caller. Each synthetic guest disk was 4 MiB. The VHD and VHDX fixtures
included partially present blocks, and all three formats overrode parent
bytes with zeros. Both reads matched the expected raw bytes, and Rust
rejected a deliberately mismatched parent for each format.

| Sequential read and SHA-256 | Python reference | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Three-layer VHD | 77.53 ms | 5.13 ms | 15.12× |
| Three-layer VHDX | 53.95 ms | 5.93 ms | 9.09× |
| Three-layer VDI | 40.83 ms | 4.85 ms | 8.42× |

The medians include process startup over 11 alternating runs. The workloads
use intact layers and exclude container discovery, reconstruction and report
writing. Windows-made Hyper-V chains are a separate release validation gate.

```sh
python oracle/differencing_views.py --reader rust/target/release/examples/read_media \
  --repeats 11 --output differencing-views-samples.json
```

[Differencing-chain benchmark samples](data/bench-rust-differencing-views.json)

## VMDK differencing chains

Both readers opened explicit three-layer chains created with QEMU 11.1.3.
The 8 MiB guest disks had inherited, stored and explicit-zero grains.
Both implementations read in 64 KiB chunks and returned the SHA-256 of the
QEMU raw export on every run. A separate synthetic test checked parent CID
rejection and inheriting at the guest offset of a second sparse extent.

| Sequential read and SHA-256 | Python reference | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Monolithic sparse child | 46.16 ms | 6.57 ms | 7.02× |
| Split sparse descriptor child | 43.62 ms | 6.92 ms | 6.31× |

Medians include process startup over 11 alternating runs. These timings
cover intact image reads through the I/O layer.

```sh
python oracle/vmdk_views.py --rust rust/target/release/amanecer \
  --reader rust/target/release/examples/read_media \
  --qemu-img qemu-img --qemu-io qemu-io --repeats 11 \
  --output vmdk-views-samples.json
```

[VMDK chain benchmark samples](data/bench-rust-vmdk-views.json)

## Mapped guest reads in recover

Both runs used the existing Python CLI with the Python or Rust guest map
and decoder.
The parent workload recovered a three-layer synthetic VHDX guest with
partially present blocks and explicit zeros. The snapshot workload opened a
saved qcow2 state from a host image. The compressed workloads recovered
8 MiB guest disks stored in deflate or Zstandard clusters. All workloads matched the known guest bytes,
reports, stdout and deterministic manifest fields apart from software
metadata. An instrumented parity run confirmed Rust supplied the guest reads
and decoded the compressed blocks.

| Workload | Python path | Rust path |
| --- | ---: | ---: |
| `recover --parent`, 4 MiB guest | 199.13 ms | 201.32 ms |
| `recover --snapshot`, 48 KiB saved guest | 82.21 ms | 83.22 ms |
| `recover`, deflate qcow2, 8 MiB guest | 98.57 ms | 93.49 ms |
| `recover`, Zstandard qcow2, 8 MiB guest | 105.73 ms | 104.75 ms |

The medians include process startup, container assembly and output writes
over 11 alternating runs with input hashing disabled. End-to-end timings
were similar on these fixtures.

Install the engine wheel and a Python Zstandard decoder (`zstandard==0.25.0`
or the Python 3.14 standard library support), then run
`python oracle/recover_views.py --repeats 11 --output recover-views-samples.json`.
[Mapped recovery benchmark samples](data/bench-rust-recover-views.json)

## Encrypted qcow2 recovery

QEMU 11.1.3 generated legacy AES and LUKS1 qcow2 files, each holding an
8 MiB guest. The Python CLI recovered each guest with the reference or
Rust sector implementation. Every run matched the known plaintext and
deterministic recovery records. Separate checks covered wrong keys,
absent keys and the ciphertext read path.

| End-to-end recovery | Python | Rust | Speedup |
| --- | ---: | ---: | ---: |
| Legacy AES | 168.99 ms | 137.60 ms | 1.23× |
| LUKS1 | 201.52 ms | 156.30 ms | 1.29× |

The medians include startup, assembly and output writes across 11
alternating runs. Use the engine wheel and the Python crypto extra
to run the comparison.

```sh
python oracle/qcow2_crypto.py --qemu-img qemu-img \
  --repeats 11 --output qcow2-crypto-samples.json
```

[Encrypted recovery benchmark samples](data/bench-rust-qcow2-crypto.json)

## Standalone container anchor scans

Both CLIs found the expected anchors and produced matching text and manifests
for a 128 MiB synthetic host image. The median over 11 alternating subprocess
runs scanning all five formats was **262.33 ms** in pure Python, **98.43 ms**
in Python with the `amanecer-native` scan kernel, and **60.12 ms** in standalone Rust.

`python oracle/scan.py --rust rust/target/release/amanecer --repeats 11 --output scan-samples.json`.
[Standalone scan benchmark samples](data/bench-rust-scan-standalone.json)

## Standalone VDI recovery

An 8 MiB guest was split across two locations on the host image. The oracle
verified reconstructed container and guest bytes, fragment placements, file
verdicts and run manifests against Python. Rust and Python also agreed on
selected NTFS host metadata and a surviving runlist. The timed workload
includes CLI startup, extraction and manifest writes. Median over 11 runs was
**235.99 ms** for Python, **201.78 ms** for Python with the Rust engine, and
**46.96 ms** for standalone Rust. The latest standalone run includes hashing
the executable into manifest provenance. All three ran on the same host.
Other verification jobs were active during the paired runs.

`python oracle/recover_placement.py --rust rust/target/release/amanecer --repeats 11 --output recover-standalone-samples.json`.
[Standalone VDI recovery benchmark samples](data/bench-rust-recover-standalone.json)

Standalone headerless recovery rebuilt NTFS files without container metadata
on the contiguous and fragmented fixtures. The oracle also checked a host with
an independent headerless guest and a recoverable VDI. Median over 11 paired
runs was **167.10 ms** for Python and **43.78 ms** for Rust on the fragmented
case, and **209.08 ms** and **48.02 ms** on the dense case.
`python oracle/recover_headerless.py --rust rust/target/release/amanecer --repeats 11 --output headerless-samples.json`.
[Headerless benchmark samples](data/bench-rust-headerless-ntfs.json)

The VDI chain oracle also verified supplied and same-host parents, missing
layers, and inherited NTFS file results. Supplied-parent recovery was **124.43
to 23.02 ms** over 11 runs. `python oracle/recover_vdi_chain.py --rust rust/target/release/amanecer --repeats 11 --output vdi-chain-samples.json`.
[VDI chain benchmark samples](data/bench-rust-vdi-chains.json)

## Standalone VHD, VHDX, VMDK and QCOW2 recovery

Each benchmark compares the same evidence, recovered bytes, reports and
manifests after normalizing version metadata. Medians include CLI startup and
writing the output over 11 paired runs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Fragmented dynamic VHD | 122.06 ms | 34.88 ms |
| VHD with supplied parent and inherited NTFS | 232.46 ms | 52.52 ms |
| VHD with same-host parent and inherited NTFS | 334.11 ms | 77.84 ms |
| VHDX with active log replay | 158.32 ms | 46.55 ms |
| VHDX with same-host parent | 220.16 ms | 68.74 ms |
| Fragmented monolithic VMDK with NTFS | 138.71 ms | 39.46 ms |
| Fragmented VMDK stream with footer | 117.39 ms | 23.36 ms |
| VMDK stream with overwritten end marker and header tables | 108.87 ms | 21.08 ms |
| VMDK stream with overwritten end marker and footer tables | 109.94 ms | 21.24 ms |
| VMDK stream with overwritten grain and independently located next grain | 107.45 ms | 21.10 ms |
| VMDK stream with erased grain tables and end marker | 113.96 ms | 21.59 ms |
| Split VMDK grain with erased tables and end marker | 115.63 ms | 23.78 ms |
| Overwritten VMDK grain payload without tables or end marker | 110.05 ms | 21.34 ms |
| NTFS file verdicts from damaged VMDK without grain tables | 126.55 ms | 32.26 ms |
| QCOW2 supplied parent and internal snapshot | 98.74 ms | 13.31 ms |
| QCOW2 direct NTFS list, extraction, undelete and carve | 160.58 ms | 32.08 ms |
| QCOW2 inherited NTFS list, extraction, undelete and carve | 195.50 ms | 33.41 ms |
| QEMU-generated QCOW2 with LUKS1 | 151.41 ms | 37.17 ms |

Use the same release build and wheel with each of `oracle/recover_vhd.py`,
`oracle/recover_vhdx.py`, `oracle/recover_vmdk.py`, and `oracle/recover_qcow2.py`.
Pass `--rust rust/target/release/amanecer --repeats 11 --output samples.json` and
provide `--qemu-img qemu-img` to include external QEMU fixtures where supported.
[VHD samples](data/bench-rust-recover-vhd.json) · [VHDX samples](data/bench-rust-recover-vhdx.json) · [VMDK samples](data/bench-rust-recover-vmdk.json) · [QCOW2 samples](data/bench-rust-recover-qcow2.json)

With both the grain tables and end marker erased, the VMDK oracle verifies
surviving compressed grains and the reported missing ranges. In the NTFS
case, the file with overwritten nonresident data is marked lost and the
unaffected resident file is intact.

VMDK split sparse descriptors took **229.03 ms** in Python and **41.59 ms**
in standalone Rust. An inherited NTFS guest behind a VMDK chain took
**193.02 ms** and **43.62 ms**, respectively. Each median uses 11 paired
runs with byte and manifest checks.
`python oracle/recover_vmdk_set.py --rust rust/target/release/amanecer --repeats 11 --output vmdk-set-samples.json`.
`python oracle/recover_vmdk_chain.py --rust rust/target/release/amanecer --repeats 11 --output vmdk-chain-samples.json`.
[Descriptor-set samples](data/bench-rust-recover-vmdk-set.json) · [Chain samples](data/bench-rust-recover-vmdk-chain.json)

## Fragmented QCOW2 recovery

Standalone Rust matched Python on four fragmented plain active disks,
including a split L2 table recovered from NTFS free-space evidence with
runlist hints disabled. A ReFS host case also passed. The oracle verifies
assembled container and guest
bytes, extracted live and deleted files, fragment confidence, and manifests.
Timing includes CLI startup, extraction, and writing reports. All medians are
from 11 alternating pairs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Fragmented payload placed by NTFS anchors | 114.98 ms | 36.99 ms |
| Split L2 table recovered through a surviving NTFS runlist | 101.28 ms | 30.04 ms |
| Split L2 table recovered with runlist hints disabled | 106.90 ms | 30.62 ms |
| Plain QCOW2 on ReFS | 103.98 ms | 31.88 ms |

`python oracle/recover_qcow2_placement.py --rust rust/target/release/amanecer --repeats 11 --output qcow2-placement-samples.json`.
[QCOW2 placement benchmark samples](data/bench-rust-recover-qcow2-placement.json)

Standalone Rust also matched Python on fragmented compressed qcow2 disks
with 39 clusters per fixture. Each codec was exercised with guest anchors on
a raw host and with NTFS free-space evidence. In the latter cases, one
compressed stream crossed two host extents. The oracle compares the known
container and guest bytes, extracted live and deleted files, fragment confidence,
and manifests. Each median uses 11 alternating pairs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Deflate, guest anchors | 112.32 ms | 42.01 ms |
| Deflate, NTFS free extents | 102.04 ms | 30.50 ms |
| Zstandard, guest anchors | 115.87 ms | 41.04 ms |
| Zstandard, NTFS free extents | 103.27 ms | 30.41 ms |

`python oracle/recover_qcow2_compressed_placement.py --rust rust/target/release/amanecer --repeats 11 --output qcow2-compressed-samples.json`.
[Compressed QCOW2 placement benchmark samples](data/bench-rust-recover-qcow2-compressed-placement.json)

### Encrypted QCOW2 fragments

The native CLI recovered identical ciphertext container bytes and decrypted
NTFS guests for legacy AES and QEMU-generated LUKS1. The oracle checks physical
fragment geometry and IV rules, compares extracted live and deleted file bytes
to known answers, and compares verdicts, reports, and manifests with Python.
Each median uses 11 alternating pairs and includes unlocking, placement,
extraction, and report writing. QEMU generates the LUKS1 fixture before timing.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Legacy AES, guest anchors | 223.02 ms | 54.70 ms |
| Legacy AES, NTFS free extents | 144.33 ms | 34.19 ms |
| Legacy AES, deleted NTFS runlist | 141.79 ms | 33.29 ms |
| LUKS1, guest anchors | 249.28 ms | 66.06 ms |
| LUKS1 key material split across host extents | 186.11 ms | 56.52 ms |

`python oracle/recover_qcow2_encrypted_placement.py --rust rust/target/release/amanecer --qemu-img qemu-img --repeats 11 --output qcow2-encrypted-samples.json`.
[Encrypted QCOW2 placement benchmark samples](data/bench-rust-recover-qcow2-encrypted-placement.json)

### Fragmented QCOW2 backing chains

The oracle verifies reconstructed containers, merged NTFS guest bytes, file
extraction, physical ranges, verdicts, and manifests. The first fixture places
a child in the gap between the physical fragments of its same-host parent.
The second uses NTFS metadata inherited from a supplied parent to locate
the child's relocated payload. Each median uses 11 alternating pairs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Fragmented same-host parent | 153.60 ms | 58.24 ms |
| Fragmented child with a supplied parent | 124.65 ms | 35.88 ms |

`python oracle/recover_qcow2_backing_placement.py --rust rust/target/release/amanecer --repeats 11 --output qcow2-backing-samples.json`.
[QCOW2 backing-chain benchmark samples](data/bench-rust-recover-qcow2-backing-placement.json)

### Supplied mixed-format QCOW2 backing chains

The oracle compares reconstructed bytes, chain reports, NTFS verdicts and
normalized manifests. The tested chains distinguish inherited data, explicit
zeros and holes. Medians use 11 paired runs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| QCOW2 over a VDI chain | 145.35 ms | 42.89 ms |
| QCOW2 over a VHDX chain | 198.76 ms | 32.64 ms |
| QCOW2 over a VHD with NTFS | 142.49 ms | 41.35 ms |
| QCOW2 over a sector-mapped VHD chain | 155.52 ms | 52.64 ms |
| QCOW2 over a sparse VMDK chain | 159.67 ms | 32.96 ms |
| QCOW2 over a stream-optimized VMDK chain | 180.06 ms | 31.79 ms |
| QCOW2 over a VMDK descriptor set | 122.38 ms | 28.01 ms |
| QCOW2 over a VMDK extent set with NTFS | 163.88 ms | 52.51 ms |

`python oracle/recover_qcow2.py --rust rust/target/release/amanecer --guest --repeats 11 --output qcow2-mixed-samples.json`.
[Mixed-format QCOW2 backing-chain benchmark samples](data/bench-rust-recover-qcow2-mixed.json)

### Mixed-format QCOW2 parents from the same acquisition

The default command evaluates candidates from all enabled formats. The oracle
compares bytes, NTFS extraction, placement, reports, and manifests. Seven
paired runs measured a unique VDI parent at 157.44 ms in Python and 58.19 ms
in the installed Rust CLI. Both recognized a VMDK header and its verified
footer as one parent (178.13 ms and 32.10 ms). Both declined to choose between
two independent footer-table streams with matching geometry and CID
(192.46 ms and 42.78 ms).

`python oracle/recover_qcow2_acquired.py --rust rust/target/release/amanecer --repeats 7 --output qcow2-acquired-samples.json`.
[Same-acquisition QCOW2 benchmark samples](data/bench-rust-recover-qcow2-acquired.json)

### Fragmented QCOW2 snapshots

The snapshot oracle checks the container and guest bytes of both the active and
saved views, alongside physical placements, reports, and manifests. Each median
uses seven alternating pairs. The fragmented cases use the host NTFS allocation map, with
deleted host runlist hints disabled.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Relocated snapshot directory | 100.93 ms | 23.68 ms |
| Relocated directory and adjacent saved L1 | 96.24 ms | 23.53 ms |
| Saved L1 separated from the directory | 97.88 ms | 22.82 ms |
| Saved L1 repeats an L2 address | 97.49 ms | 19.87 ms |
| Saved L1 ends before the declared virtual size | 95.29 ms | 20.36 ms |

`python oracle/recover_qcow2_snapshot_placement.py --rust rust/target/release/amanecer --repeats 7 --output qcow2-snapshot-samples.json`.
[QCOW2 snapshot placement benchmark samples](data/bench-rust-recover-qcow2-snapshot-placement.json)

### FAT32 and exFAT guests

The oracle checks QCOW2 container and guest bytes, live and deleted extraction,
verdicts, and normalized manifests. The contiguous fixtures also carve an image
from guest free space. The fragmented fixtures place the boot backups on a
separate NTFS host extent. Each median uses 11 alternating pairs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Whole-disk FAT32 with carving | 133.55 ms | 24.56 ms |
| MBR-partitioned exFAT with carving | 132.92 ms | 24.95 ms |
| Fragmented FAT32 | 101.52 ms | 23.71 ms |
| Fragmented MBR-partitioned exFAT | 96.99 ms | 23.51 ms |

`python oracle/recover_fat_guest.py --rust rust/target/release/amanecer --repeats 11 --output fat-guest-samples.json`.
[FAT guest recovery sample timings](data/bench-rust-recover-fat-guest.json)

### ext2/3/4 and XFS guests

The oracles compare reconstructed QCOW2 and guest bytes, file verdicts,
live and deleted extraction, reports, and deterministic manifests. The ext4
fixture verifies checksummed extent trees and inline files. The XFS cases
verify BMAP trees, sparse and resident files, and hard links. Each median uses
11 paired runs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| ext2 | 110.38 ms | 31.87 ms |
| ext3 | 121.52 ms | 45.39 ms |
| ext4 | 117.36 ms | 24.86 ms |
| Fragmented ext4 | 126.10 ms | 31.73 ms |
| Headerless ext4 | 240.91 ms | 60.40 ms |
| ext4 located from a separated GPT and superblock | 127.78 ms | 36.92 ms |
| XFS v4 | 117.94 ms | 40.57 ms |
| Fragmented XFS v4 | 125.05 ms | 37.52 ms |
| XFS v5 | 116.58 ms | 35.69 ms |
| Fragmented XFS v5 | 151.26 ms | 41.40 ms |
| MBR-partitioned XFS v5 | 178.57 ms | 42.28 ms |

`python oracle/recover_ext_guest.py --rust rust/target/release/amanecer --repeats 11 --output ext-guest-samples.json`

Install the engine wheel to reproduce the Python timing for the separated GPT
fixture. The other five ext fixtures use the pure Python reference.

`python oracle/recover_xfs_guest.py --rust rust/target/release/amanecer --repeats 11 --output xfs-guest-samples.json`

[ext guest samples](data/bench-rust-recover-ext-guest.json) · [XFS guest samples](data/bench-rust-recover-xfs-guest.json)

### Headerless FAT and XFS guests

The FAT and XFS oracles compare known guest and recovered file bytes, reports,
and normalized manifests. The FAT cases include a GPT partition and a named
QCOW2 whose extents omit the data partition from the first host fragment. The
XFS cases include separated allocation groups and a dense layout that omits
unwritten grains. FAT medians use five paired runs and XFS medians use 11.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| FAT32 with two FATs | 111.45 ms | 28.28 ms |
| exFAT with a backup boot region | 314.91 ms | 39.12 ms |
| Fragmented exFAT | 387.64 ms | 45.18 ms |
| exFAT with independently located root directory | 353.56 ms | 40.87 ms |
| GPT-partitioned exFAT | 333.85 ms | 45.26 ms |
| QCOW2 with a readable EFI partition and disconnected exFAT data | 214.75 ms | 38.99 ms |
| XFS v4 contiguous | 141.36 ms | 40.00 ms |
| XFS v5 contiguous | 154.52 ms | 43.74 ms |
| XFS v5 with separated allocation groups | 186.39 ms | 67.75 ms |
| XFS v5 dense | 128.35 ms | 38.19 ms |

`python oracle/recover_headerless_fat.py --rust rust/target/release/amanecer --repeats 5 --output headerless-fat-samples.json`

`python oracle/recover_headerless_xfs.py --rust rust/target/release/amanecer --repeats 11 --output headerless-xfs-samples.json`

[Headerless FAT samples](data/bench-rust-headerless-fat.json) · [Headerless XFS samples](data/bench-rust-headerless-xfs.json)

## Aged NTFS host with fragmented VHDX

On the generated 2,600 MiB `real-1` host with deleted MFT records wiped,
standalone Rust and Python matched all 26 fragment placements, the recovered
VHDX SHA-256, and all 168 file verdicts. Both extracted 152 files, of which
144 matched their independently recorded original hashes. Neither marked an
incorrect file intact. Median wall time over three alternating pairs was
**13.81 s** for Python and **3.32 s** for Rust. Runs included extraction,
reports, and container output and used `--no-hash-inputs` and `--no-guest`.

Use an existing `real-1` fixture from the generator used by `tests/run_cases.py`.
The [aged-host oracle](../oracle/recover_vhdx_aged.py) compares the original
truth hashes and verdict outputs on each run.
[Aged-host benchmark samples](data/bench-rust-recover-vhdx-aged.json)

## VSS snapshot reads

Both engines listed and extracted a synthetic VSS snapshot with inherited
blocks and sector overlays. Extracted hashes and deterministic manifests
matched. Each time is the median of 11 alternating CLI subprocess runs.

| Workload | Python | Rust |
| --- | ---: | ---: |
| `shadows list` | 59.21 ms | 60.34 ms |
| `shadows extract`, 16 MiB volume | 95.73 ms | 94.02 ms |
| `shadows extract --whole-disk`, about 17 MiB | 126.79 ms | 116.71 ms |

With the engine wheel installed, run
`python oracle/vss_views.py --repeats 11 --output vss-views-samples.json`.
[VSS benchmark samples](data/bench-rust-vss-views.json)

The standalone CLI uses the same fixture. Each time is the median of 11
alternating subprocess runs, including input and output hashes for extraction.
The oracle compares bytes, manifests, and failure results for overlapping
paths and strict same-filesystem refusal.

| Workload | Python CLI | Standalone Rust | Speedup |
| --- | ---: | ---: | ---: |
| List snapshots | 50.76 ms | 3.40 ms | 14.92× |
| Extract volume view | 89.15 ms | 17.70 ms | 5.04× |
| Extract whole-disk view | 91.58 ms | 18.24 ms | 5.02× |

`python oracle/vss_views.py --rust rust/target/release/amanecer --repeats 11 --output vss-standalone-samples.json`.
[Standalone VSS benchmark samples](data/bench-rust-vss-standalone.json)

The VHD and VHDX shadow-copy oracle verified historical file bytes, a replayed
VHDX log, and current supplied-parent chains alongside a different historical
payload. Over 11 paired runs, median VHDX recovery with log replay fell from
**304.83 ms** to **45.99 ms**, with matching recovered container, guest and
report bytes after version normalization.
`python oracle/vss_formats.py --rust rust/target/release/amanecer --repeats 11 --output vss-formats-samples.json`.
[Standalone VHD and VHDX shadow-copy benchmarks](data/bench-rust-vss-vhd-formats.json)

The same oracle covers QCOW2 and VMDK recovery from a synthetic 16 MiB NTFS
host with a VSS store. It checks exact historical container and guest bytes,
artifact reports, and deterministic manifests. The compressed QCOW2 case also
checks live and deleted file bytes, and the VMDK descriptor case verifies the
rewritten descriptor and sparse extent. Each median uses 11 alternating pairs.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| QCOW2 shadow, automatic format selection | 162.07 ms | 32.03 ms |
| QCOW2 shadow alongside a current backing chain | 142.42 ms | 30.61 ms |
| QCOW2 shadow with compressed NTFS files | 113.69 ms | 32.89 ms |
| VMDK sparse shadow | 115.79 ms | 25.05 ms |
| VMDK descriptor and named sparse extent | 129.66 ms | 27.83 ms |
| VMDK stream-optimized shadow | 96.24 ms | 22.50 ms |

`python oracle/vss_formats.py --rust rust/target/release/amanecer --format qcow2 --format vmdk --repeats 11 --output vss-qcow2-vmdk-samples.json`.
[QCOW2 and VMDK shadow-copy samples](data/bench-rust-vss-qcow2-vmdk.json)

## Counterfeit-capacity detection

The Python CLI ran with each detector. The oracle compares verdicts and
evidence for a 128 MiB image with a 64 MiB wrapping period, a 128 MiB sparse
image with a constant tail, and an 8 MiB genuine image. A separate untimed
check confirms discard detection when allocation metadata indicates writes
beyond the constant-tail boundary.

| Workload | Python detector | Rust detector |
| --- | ---: | ---: |
| Wraparound | 111.37 ms | 104.48 ms |
| Sparse constant tail | 149.26 ms | 112.69 ms |
| Genuine | 59.41 ms | 56.49 ms |

Medians include process startup across 11 alternating runs. With the wheel
installed, run `python oracle/capacity.py --repeats 11 --output capacity-samples.json`.
[Capacity benchmark samples](data/bench-rust-capacity.json)

The standalone CLI also discovers host allocation from the input. In these 11
alternating subprocess runs, the NTFS MBR and GPT fixtures marked tail clusters
allocated. The free-tail fixture marked them unallocated. The commands returned
the same capacity verdict and evidence for each image.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Wraparound | 144.79 ms | 8.97 ms |
| Sparse constant tail | 170.74 ms | 15.62 ms |
| Genuine | 60.34 ms | 3.78 ms |
| NTFS MBR discard | 162.44 ms | 15.28 ms |
| NTFS GPT discard | 158.44 ms | 15.18 ms |
| Free NTFS tail | 165.80 ms | 15.40 ms |
| ReFS discard | 79.52 ms | 6.05 ms |

With the wheel installed, run
`python oracle/capacity.py --rust rust/target/release/amanecer --repeats 11 --output capacity-standalone-samples.json`.
[Standalone capacity benchmark samples](data/bench-rust-capacity-standalone.json)

### Recovery from counterfeit-capacity media

The standalone CLI verified recovered guest bytes, file verdicts, and run
manifests against Python on 30 fixtures. These included explicit capacity
settings, automatically detected wrap and discard, VDI data and signatures
that cross a physical wrap boundary, and headerless recovery on NTFS, FAT32,
exFAT, ext2/3/4 and XFS v4/v5. Four fixtures split the filesystem signature
at a wrap boundary inside a sector. The Python reference searches across
that boundary and checks alignment at logical offsets. The input
hash covers the full acquisition.
The timed runs include detection where selected, extraction, and manifest writes.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| VDI with automatically detected wrap | 532.89 ms | 121.12 ms |
| VDI on NTFS with automatically detected discard | 258.70 ms | 98.80 ms |
| VDI guest data crossing the physical wrap boundary | 281.99 ms | 121.92 ms |
| Wrapped VHDX | 198.54 ms | 58.52 ms |
| Wrapped sparse VMDK | 134.67 ms | 50.53 ms |
| Wrapped plain QCOW2 | 146.50 ms | 54.74 ms |
| Headerless NTFS with discard | 232.02 ms | 81.52 ms |
| Headerless NTFS crossing the wrap boundary | 358.91 ms | 120.12 ms |
| FAT32 signature split at the wrap boundary | 237.26 ms | 72.48 ms |
| exFAT signature split at the wrap boundary | 761.34 ms | 93.87 ms |
| ext4 signature split at the wrap boundary | 392.09 ms | 97.44 ms |
| XFS v5 signature split at the wrap boundary | 232.51 ms | 83.14 ms |

Medians are from 11 alternating pairs per fixture.
`python oracle/recover_capacity.py --rust rust/target/release/amanecer --repeats 11 --output recover-capacity-samples.json`.
[Capacity recovery benchmark samples](data/bench-rust-recover-capacity.json)

## Rust DEFLATE encoder in standalone salvage

Both standalone builds recovered the same bytes and matched the Python
reference reports and manifests. The table compares end-to-end salvage time
with the former C zlib encoder and the Rust encoder across 11 alternating runs.

| Workload | Python CLI | Rust CLI with C zlib | Rust CLI with Rust encoder |
| --- | ---: | ---: | ---: |
| PNG salvage | 282.91 ms | 97.64 ms | 97.87 ms |
| ZIP/ODF/Office salvage | 221.60 ms | 71.60 ms | 71.55 ms |

[Benchmark harness](../tests/bench/compare_zlib_backends.py) · [Timing samples](data/bench-rust-zlib-backends.json)

## JPEG, PNG, text, ZIP and SQLite salvage

The implementations produced identical salvage outputs, reports and
deterministic manifests on synthetic damaged files. The text workload
combined inferred damage with a footer that identifies damaged regions.

| Workload | Python | Python with `amanecer-native` | Rust |
| --- | ---: | ---: | ---: |
| Damaged JPEG and PNG | 105.51 ms | 105.73 ms | 105.48 ms |
| Text with inferred and footer-declared damage | 623.23 ms | 309.29 ms | 280.63 ms |
| Damaged ODF archive, about 1 MiB | 98.17 ms | 98.16 ms | 98.95 ms |
| Damaged SQLite database, about 1.6 MiB | 228.77 ms | 213.03 ms | 123.66 ms |

The medians include CLI startup and writing output over 11 alternating
runs. PNG and ZIP output uses Python compression libraries for matching
bytes, and SQLite output uses Python's `sqlite3` module.
With the engine wheel installed, run the command below. Install the
`amanecer_native` module to include the middle column.
`python oracle/salvage.py --repeats 11 --output salvage-samples.json`.
[Salvage benchmark samples](data/bench-rust-salvage.json)

Standalone SQLite salvage processed a recursive 3.35 MB fixture with damaged
and headerless databases. Median elapsed time across 11 paired runs was
**573.49 ms** with Python, **195.76 ms** with the wheel, and **99.51 ms** with
standalone Rust. SQLite 3.53.1 produced identical database bytes on this host.
The oracle verifies logical contents and original output hashes when the
reference uses a different SQLite version.
`python oracle/salvage_sqlite_standalone.py --rust rust/target/release/amanecer --repeats 11 --output sqlite-samples.json`.
[Standalone SQLite benchmark samples](data/bench-rust-standalone-sqlite-salvage.json)

Standalone PST/OST salvage matched rebuilt archives and reports for
a 1.81 MB synthetic fixture. Median elapsed time across 11 paired runs
was **214.02 ms** with Python, **112.28 ms** with the wheel, and **26.71 ms**
with standalone Rust. The SQLite and PST/OST samples predate standalone
executable hashing.
`python oracle/salvage_pst_standalone.py --rust rust/target/release/amanecer --repeats 11 --output pst-samples.json`.
[Standalone PST/OST benchmark samples](data/bench-rust-standalone-pst-salvage.json)

Standalone JPEG salvage recovered the same files with matching reports and
deterministic manifests from a recursive 3.0 MiB fixture. Median elapsed time
was **90.52 ms** with Python, **87.66 ms** with Python and the Rust wheel, and
**16.54 ms** with the standalone binary. Each configuration ran 11 times with
process startup, hashing, and output writes included.

`python oracle/salvage_standalone.py --rust rust/target/release/amanecer --repeats 11 --output jpeg-standalone-samples.json`.
[Standalone JPEG benchmark samples](data/bench-rust-standalone-salvage.json)

## PDF salvage

The salvage oracle compared recovered PDF bytes, reports, and deterministic
manifests on a 751,027-byte damaged PDF. Rust checks object framing, stream
lengths, and Flate checksums. The CLI shares page-tree reconstruction
and output writing between detectors.

| Python | Python with `amanecer-native` | Rust |
| ---: | ---: | ---: |
| 180.16 ms | 137.50 ms | 137.85 ms |

Medians include subprocess startup and writing output over 11 alternating runs.
Install the engine wheel and the optional `amanecer_native` module, then run
`python oracle/salvage_pdf.py --repeats 11 --output pdf-salvage-samples.json`.
[PDF salvage benchmark samples](data/bench-rust-pdf-salvage.json)

## Unicode PST and OST export and rebuild

Each synthetic mailbox held 160 messages. Both engines returned identical
message exports, attachment hashes, and deterministic manifests. The oracle
also checked decoded blocks, subnodes, properties, recipient tables, and RTF.
For rebuild, the oracle removed the header and both index trees before
comparing the replacement mailbox hashes, reports and manifests.

| Workload | Python | Rust |
| --- | ---: | ---: |
| Export, 512-byte pages and permute encoding | 229.43 ms | 227.84 ms |
| Export, 4 KiB pages with cyclic encoding and zlib | 670.32 ms | 240.27 ms |
| Rebuild, 512-byte pages and permute encoding | 138.36 ms | 112.20 ms |
| Rebuild, 4 KiB pages with cyclic encoding and zlib | 196.43 ms | 116.74 ms |

Medians include subprocess startup and writing output across 11 alternating
runs. The reference rebuild used the NumPy scanner. Install the engine wheel, then run
`python oracle/pst_export.py --messages 160 --heap-block 4096 --repeats 11 --output pst-export-samples.json`.
[PST and OST export benchmark samples](data/bench-rust-pst-export.json)

Standalone `pst rebuild` was measured on the same two page layouts with 160
messages each. The oracle compares rebuilt mailbox bytes, stdout and manifests.
The Python reference used its standard-library scanner. These medians include
process startup and file output over 11 alternating runs.

| Damaged mailbox | Python CLI | Standalone Rust | Speedup |
| --- | ---: | ---: | ---: |
| 512-byte pages and permute encoding | 127.71 ms | 19.00 ms | 6.72× |
| 4 KiB pages with cyclic encoding and zlib | 184.72 ms | 20.52 ms | 9.00× |

`python oracle/pst_rebuild.py --rust rust/target/release/amanecer --repeats 11 --output pst-standalone-samples.json`.
[Standalone PST benchmark samples](data/bench-rust-pst-standalone.json)

## Case replay

A three-step log used `image.info`, `image.verify`, and `probe --quick` on the
same 512 KiB raw input. The oracle checks the result and verifies the generated
step log for each run. It also checks that changed evidence is reported and
that Rust refuses to execute steps after a broken hash chain. The write case
replays a raw conversion and a carve into a fresh replay directory, compares
the artifacts, and verifies the new log. Approved steps require confirmation
in the replay case.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Three read operations | 436.59 ms | 52.55 ms |
| Two write operations | 311.41 ms | 59.52 ms |

Medians use 11 paired runs and include process startup, input hashing, and
manifest writes. Run
`python oracle/replay.py --rust rust/target/release/amanecer --repeats 11 --output replay-samples.json`.
[Replay benchmark samples](data/bench-rust-replay.json)


## Encrypted host workflows

The standalone CLI matched Python on decrypted evidence reads while recording
ciphertext hashes. The oracle verified a VDI hit, exact exFAT undelete bytes,
exact VSS snapshot bytes, and wrong-key failures with no recovered output.

| Workload | Python CLI | Standalone Rust |
| --- | ---: | ---: |
| Scan a LUKS1 host for VDI | 91.93 ms | 16.62 ms |
| Undelete exFAT files from a LUKS2 host | 93.64 ms | 19.90 ms |
| Extract a VSS snapshot from a LUKS1 host | 184.29 ms | 33.61 ms |

Medians include CLI startup over 11 paired runs.
`python oracle/encrypted_volumes.py --rust rust/target/release/amanecer --repeats 11 --workflow-output workflows-samples.json`.
[Encrypted workflow benchmark samples](data/bench-rust-encrypted-workflows.json)
