# Validation: what was tested, on which data, and the results

This document holds every test result for amanecer 0.2.0-alpha.1 and the unreleased changes
after it, except the head-to-head runs
against other tools, which are in [comparison.md](comparison.md), and the timing benchmarks, which
are in [rust-preview-benchmarks.md](rust-preview-benchmarks.md).

| Section | Data | Written by | Measured |
|---|---|---|---|
| [Synthetic recovery matrix](#synthetic-recovery-matrix) | 50 generated cases, 228 recovery variants, 72 repair runs | qemu-img, mkntfs, mkfs and the project's generators | 28 November 2026 |
| [Python reference and Rust on the matrix](#python-reference-and-rust-on-the-matrix) | The same 50 cases, 200 variants, both implementations | as above | 29 November 2026 |
| [Local tests](#local-tests) | Unit suites, fuzz smoke tests, forensic images, wheels | the project's generators, libewf, pyaff4 | 28 November 2026 |
| [Held-out fragmented pictures](#held-out-fragmented-pictures) | 80 images, 416 pictures split by gaps of eight kinds | the project's set builder, public pictures | 2 December 2026 |
| [Public carving challenges](#public-carving-challenges) | DFRWS 2006 and 2007 images | DFRWS | 2 December 2026 (amanecer), 28 November and 1 December 2026 (other tools) |
| [NIST CFTT 2023 carving images](#nist-cftt-2023-carving-images) | 16 of the 18 images | NIST | 1 and 2 December 2026 |
| [Tool comparisons](#tool-comparisons) | Plain-volume undelete, PST, salvage | the project's generators | 28 November 2026 |
| [Disks written by Windows](#disks-written-by-windows) | Virtual disks on NTFS, ReFS and Dev Drive hosts; a shadow copy; BitLocker | Windows 11 under emulation | three captures; the third on 29 November 2026 |
| [Hyper-V host](#hyper-v-host) | `New-VHD` disks and one checkpoint on an aged NTFS host | Windows Server with Hyper-V | 30 November 2026 (date of the record file) |
| [Windows executable](#windows-executable) | CLI smoke test inside Windows | | 29 November 2026 |
| [Public datasets](#public-datasets) | dfVFS test data, Ubuntu cloud image, OSBoxes, NIST CFReDS, Digital Corpora, Enron PSTs | Windows, VirtualBox, VMware, FTK Imager, EnCase and others | 27 November 2026 |

All test data is synthetic or comes from the named public sources. The generated images are
kept outside the repository. [What remains open](#what-remains-open) lists the checks not done.

Two rules hold for every table:
- A count is a number of files whose bytes equal the truth (SHA-256), unless a table says otherwise.
- The generator does not build the same host twice. Compare two tools or two implementations on
  one build. Do not read a difference between two sections' counts for the same case as a
  difference between tools ([details](#comparing-scores-between-builds)).

## Synthetic recovery matrix

Measured 28 November 2026 with the Python implementation. The ext-family cases
were measured with the indirect-block limits and `unconfirmed` verdicts described below.

Each cell gives byte-exact files recovered / files recovered by an oracle. The oracle uses the
true container mapping on the same medium. For the headerless column it uses the known guest
block table over the damaged image. An em dash marks a variant the harness does not apply.
An absent header can leave a guest file set recoverable through headerless analysis or carving.

The matrix scored 50 cases and 228 recovery variants, plus 54 synthetic encryption repair runs
and 18 structure repair runs. No scored file had a wrong `intact` or `complete (unchecked)` verdict.

Headerless recovery of the ext3-on-VMDK case completed in 13.3 seconds and extracted 77 of 1584
files byte-exact. With a supplied
container mapping, the same case recovered all 1584 files. When the block size is unknown and
ext metadata lacks checksums, the reconstructed placements are marked `unconfirmed` and remain
available for extraction.

| Case | Host record present | Record wiped | Discard | Wrap | Headerless |
|---|---:|---:|---:|---:|---:|
| `basic-2frag` | 80 / 80 | 80 / 80 | 12 / 12 | 79 / 80 | 80 / 80 |
| `gpt-4frag` | 80 / 80 | 80 / 80 | 28 / 28 | 0 / 0 (header absent) | 80 / 80 |
| `8frag-32M-blocks` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 0 / 0 (header absent) | 80 / 80 |
| `6frag-overwritten` | 49 / 49 | 49 / 49 | 0 / 0 (header absent) | 0 / 0 | 49 / 49 |
| `hyperv-10frag` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 0 / 45 | 80 / 80 |
| `hyperv-overwritten` | 76 / 76 | 76 / 76 | 0 / 0 (header absent) | 0 / 0 (header absent) | 76 / 76 |
| `vhd-dynamic-4frag` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 0 / 0 (header absent) | 80 / 80 |
| `vhd-fixed-3frag` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 64 / 64 | 80 / 80 |
| `vmdk-5frag` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 76 / 77 | 80 / 80 |
| `vmdk-contiguous` | 80 / 80 | 80 / 80 | 26 / 26 | 80 / 80 | 80 / 80 |
| `vhdx-contiguous` | 80 / 80 | 80 / 80 | 0 / 0 | 80 / 80 | 80 / 80 |
| `real-1` | 153 / 153 | 144 / 153 | 0 / 0 | 0 / 0 | 141 / 153 |
| `real-2-heavy-aging` | 0 / 0 (header absent) | 0 / 0 (header absent) | 0 / 0 (header absent) | 97 / 0 | 143 / 159 |
| `real-3-no-decoys` | 165 / 165 | 155 / 165 | 0 / 0 (header absent) | 141 / 144 | 161 / 165 |
| `ext4-gpt-4frag` | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 1584 / 1584 |
| `ext4-vmdk-overwritten` | 1578 / 1578 | 1578 / 1578 | 0 / 0 (header absent) | 1570 / 1572 | 1578 / 1578 |
| `xfs-5frag` | 1584 / 1584 | 29 / 1584 | 15 / 15 | 0 / 0 (header absent) | 1583 / 1584 |
| `xfs-vhd-gpt-6frag` | 1584 / 1584 | 1584 / 1584 | 2 / 2 | 1582 / 1584 | 1578 / 1584 |
| `ext4-shuffled-gpt` | 1584 / 1584 | 1584 / 1584 | 0 / 0 | 0 / 0 (header absent) | 23 / 1584 |
| `xfs-shuffled-gpt` | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 219 / 1584 |
| `fat32-gpt-4frag` | 1584 / 1584 | 1584 / 1584 | 28 / 28 | 0 / 0 (header absent) | 1584 / 1584 |
| `fat32-shuffled` | 1584 / 1584 | 1584 / 1584 | 0 / 0 | 0 / 0 (header absent) | 62 / 1584 |
| `exfat-vmdk-5frag` | 1584 / 1584 | 1584 / 1584 | 53 / 53 | 584 / 718 | 421 / 1584 |
| `exfat-shuffled-gpt` | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 40 / 1584 |
| `xfs4-5frag` | 1584 / 1584 | 1584 / 1584 | 1513 / 1513 | 1570 / 1572 | 1584 / 1584 |
| `ext3-vmdk-5frag` | 1584 / 1584 | 1584 / 1584 | 0 / 0 | 0 / 0 (header absent) | 77 / 1584 |
| `ext2-gpt-4frag` | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 1584 / 1584 |
| `ext4-nocsum-shuffled` | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 7 / 1584 |
| `qcow2-v3-4frag` | 80 / 80 | 80 / 80 | 32 / 32 | 76 / 79 | 80 / 80 |
| `qcow2-v2-compressed` | 80 / 80 | 80 / 80 | 62 / 62 | 78 / 80 | 0 / 80 |
| `qcow2-extl2-3frag` | 80 / 80 | 80 / 80 | 58 / 58 | 78 / 80 | 80 / 80 |
| `qcow2-zstd-3frag` | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| `vdi-4frag` | 80 / 80 | 80 / 80 | 64 / 64 | 79 / 80 | 80 / 80 |
| `vmdk-stream-4frag` | 80 / 80 | 80 / 80 | 0 / 0 (header absent) | 80 / 80 | 0 / 80 |
| `vmdk-stream-vmware` | 80 / 80 | 80 / 80 | 0 / 0 | 80 / 80 | 0 / 80 |
| `ova-3frag-overwritten` | 80 / 80 | 80 / 80 | 20 / 20 | 80 / 80 | 0 / 0 |
| `avhdx-chain` | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 0 / 67 | — |
| `vhd-diff-chain` | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 0 / 0 | — |
| `vmdk-delta-chain` | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 0 / 0 (header absent) | — |
| `qcow2-backing-chain` | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 79 / 92 | — |
| `vhdx-log-replay` | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 91 / 92 | 70 / 92 |
| `qcow2-snapshot-4frag` | 92 / 92 | 92 / 92 | 0 / 0 | 91 / 92 | 77 / 92 |
| `qcow2-aes-3frag` | 80 / 80 | 80 / 80 | 67 / 67 | 78 / 80 | 71 / 80 |
| `qcow2-luks-4frag` | 80 / 80 | 80 / 80 | 61 / 61 | 77 / 80 | 80 / 80 |
| `vmdk-flat-4frag` | 80 / 80 | 80 / 80 | — | — | — |
| `vmdk-split-flat` | 80 / 80 | 80 / 80 | — | — | — |
| `vmdk-split-sparse` | 80 / 80 | 80 / 80 | — | — | — |
| `vmdk-vmfs` | 80 / 80 | 80 / 80 | — | — | — |
| `vmdk-vmfsthin` | 80 / 80 | 80 / 80 | — | — | — |
| `vmdk-split-delta` | 92 / 92 | 92 / 92 | — | — | — |

The encryption-repair score matched a nonzero oracle in 30
runs, fell short in 6, and exceeded it in 3. Both scores were zero
in 15 runs. The oracle through the original mapping can miss files when the guest's
primary boot sector is overwritten and amanecer uses a backup copy. For the structure repairs,
qemu-img accepted 18 of 18 rebuilt
containers. See [the method and limits](../docs/methods.md).

### Wrap scores

The wrap model writes the container in file-offset order, including zero-filled blocks. For a
chain it writes the parent first. This can overwrite an earlier fragment sharing a physical
slot. The model approximates other host writes. Realistic 2 has an example where aliasing
restores enough metadata for recovery even though the oracle through the original mapping finds
no usable container header.

Treat the wrap column as unverified, for two reasons:

- **Another wrap model gives other scores.** The tables in
  [Part 1](part1-writeup.md#results) come from a simulation in which the container's blocks win
  slots over other writes, on other generated hosts. There Realistic 1 scores 153 / 153 on wrap;
  here it scores 0 / 0. The two models simulate different drives, and their scores are not
  comparable.
- **Unplaced ranges.** The wrap scores here and in Part 1 were measured with Python code that
  returned bytes from the start of the host for unplaced ranges. amanecer reads unplaced ranges
  as zeros ([below](#behaviour-the-matrix-checks)). On one build of `gpt-4frag` (wrap), the first
  code recovered 79 files and the second 68: the bytes read in place of an unreadable MFT bitmap
  happened to filter out misleading evidence. The run of 29 November 2026 measures the code that
  reads zeros, on other builds of the hosts; its per-variant counts are the `truth_files_exact`
  fields of [rust-corpus-parity.json](data/rust-corpus-parity.json).

Wrap and discard oracles change between generator runs: `ext4-nocsum-shuffled` came out 561/770 on
one build and 798/836 on another.

## Python reference and Rust on the matrix

Measured 29 November 2026 on an Apple M5 Pro, macOS arm64.

`oracle/corpus.py` builds each case of `tests/run_cases.py` once and runs `recover --extract` from
both CLIs on every host variant. Every output file is compared by SHA-256. JSON reports are
compared after dropping version, path and timing fields. Run manifests are not compared here;
the other scripts in `oracle/` compare them.

All 200 variants of the 50 cases matched. Per-run records:
[rust-corpus-parity.json](data/rust-corpus-parity.json).

The check holds only the merged view of a differencing disk to the child's truth. The parent
disk's own listing holds the older versions: in each of two `vmdk-split-delta` variants, 10 files
there differ from the child's truth. The merged listing has no wrong `intact` or
`complete (unchecked)` verdict.

### Behaviour the matrix checks

The matrix exercises behaviour that the targeted comparison scripts do not. Both implementations
agree on each point.

| Behaviour | Where it shows |
|---|---|
| An unreadable candidate, or a stream VMDK with no surviving grain, does not end the run | Other candidates are recovered |
| Unusual ZIP files are read natively; the standalone CLI has no Python reader | ZIP verdicts in extracted listings |
| A stream VMDK continues where nothing adjoins a break | `vmdk-stream-vmware`, 80 of 80 files |
| A differencing VHDX with an unread sector bitmap reads zero sectors through its parent | `avhdx-chain` with the record wiped, 92 of 92 files |
| Reports on a wrapping medium give the placed alias of the header address and omit empty unconfirmed ranges | Reports of wrap variants |
| Unplaced ranges read as zeros | Placements do not depend on unrelated host bytes |
| Headerless placements end at the end of the host volume | No cluster past the volume is claimed |

ZIP verdicts are compared on damaged archives by `oracle/zip_checks.py`. Four seeds of 40,000
inputs each matched.

### Comparing scores between builds

The generator does not build the same host twice. The guest kernel and the host allocator place
data differently on each run, so the 24 MiB written after the deletion destroys a different part
of the container each time. Six builds of `ext4-vmdk-overwritten` from one seed:

| Build | Container ranges destroyed (MiB) | Header | Best possible | amanecer |
|---|---|---|---:|---:|
| 1 | 0 to 24.0 | lost | 0 | 0 |
| 2 | 54.5 to 78.5 | kept | 1,468 | 1,468 |
| 3 | 0 to 24.0 | lost | 0 | 0 |
| 4 | 72.1 to 83.8 | kept | 255 | 255 |
| 5 | 72.1 to 83.8 | kept | 431 | 431 |
| 6 | parts of 0 to 1.2, 56.2 to 79.0 | lost | 0 | 0 |

Each count is out of 1,584 files. "Best possible" reads the container through the true layout
that the generator records before the deletion; no recovery can score higher on that build.
Python and Rust wrote the same guest disk and file listing on each build.

The score of a build depends on what the overwrite destroyed more than on the recovery. Read a
score against the best possible score of the same build, and compare implementations on one
build. Do not read a difference between two reports' counts as a code change.

In build 2 the piece after the destroyed range holds only text files. Text looks plausible at
any offset, so 100 positions for that piece had equal evidence. Among equal positions, amanecer
takes the one that reaches the end of the container. The 1,388 files in that piece are reported
`unconfirmed`.

### Time and memory

One run of each implementation per variant. A Windows virtual machine and other test jobs shared
the host for much of the run, so use these as comparisons, not as absolute timings. Runs in which
both implementations reported nothing found are left out. Rust was faster on all 174 runs
below; the median speedup was 2.7× and the range 1.4× to 11.0×.

| Variants | Runs | Python total | Rust total | Speedup | Python median peak | Rust median peak |
|---|---:|---:|---:|---:|---:|---:|
| All with output | 174 | 1,597 s | 477 s | 3.3× | 369 MiB | 58 MiB |
| Plain host | 50 | 337 s | 118 s | 2.9× | 414 MiB | 58 MiB |
| Container record wiped | 50 | 382 s | 126 s | 3.0× | 412 MiB | 58 MiB |
| Counterfeit, discard | 31 | 57 s | 24 s | 2.4× | 345 MiB | 51 MiB |
| Counterfeit, wrap | 43 | 821 s | 209 s | 3.9× | 333 MiB | 58 MiB |

The five longest Python runs:

| Case and variant | Python | Rust | Python peak | Rust peak |
|---|---:|---:|---:|---:|
| `real-2-heavy-aging/host.raw` | 183 s | 59 s | 2,726 MiB | 46 MiB |
| `real-2-heavy-aging/host-nomft.raw` | 173 s | 56 s | 2,727 MiB | 44 MiB |
| `hyperv-overwritten/host-wrap.raw` | 156 s | 41 s | 963 MiB | 52 MiB |
| `xfs-shuffled-gpt/host-wrap.raw` | 115 s | 25 s | 416 MiB | 63 MiB |
| `ext4-shuffled-gpt/host-wrap.raw` | 55 s | 5 s | 323 MiB | 51 MiB |

## Local tests

| Check | Environment | Result |
|---|---|---|
| Python suite | macOS arm64, CPython 3.12, NumPy and cryptography | 282 passed, 19 skipped, one expected failure |
| Native suite | Same interpreter with the Rust extension built from `native/Cargo.lock` | 294 passed, 7 skipped, one expected failure |
| Split VHDX metadata | Synthetic 64 KiB host clusters, first extent of 320 KiB | The rebuilt bytes match the original. |
| Parser smoke tests | Offline Linux arm64, synthetic seeds, 20 seconds per target | 90 targets, 6,406,404 inputs, zero unexpected errors or timeouts |
| Crypto smoke tests | Same limits, cryptography 43.0.0, synthetic keys and headers | Four targets, 3,626,031 inputs, zero unexpected errors or timeouts |
| Forensic image suite | libewf 20140814 and 20240506, pyaff4, qemu-img | E01, Ex01, split raw, AFF4 and VHDX recovered the same container bytes and per-file verdicts as the raw input. |
| Shadow copies | libvshadow and a generated, three-state NTFS host | Both snapshots match libvshadow byte for byte. Recovery from each yielded 30 of 30 guest files with matching SHA-256. |
| Python package | Wheel built from the source distribution and installed into a fresh environment | Version, capability catalogue, MCP and adapter list work from the installed wheel. |
| Native wheels | CPython 3.10–3.14, macOS arm64 and Linux arm64 and x86-64 | All 15 wheels installed and produced the known CRC-32C answer. Linux x86-64 ran under emulation. |

The skips in the native run cover six external adapter binaries and the cryptsetup-generated LUKS
fixture. The expected failure covers ext2 when the kernel has erased the file's block pointers.
The Ex01 file matched its stored hashes and raw-input recovery under amanecer. The fixture generator's
libewf 20240506 `ewfverify` reported a hash mismatch. See `tests/forensic/run_forensic.py` for the
known discrepancy in this reference check.

## Held-out fragmented pictures

This is the headline carving result: the pictures and gap data were not used while the gap
search was written. Two sets were built with the same generator and different seeds, with no
picture in common. The development set was used to write and tune `carve/gapfill` and
`carve/gapsearch`. The held-out set was scored once, after that work was committed.

Each set has 40 images: 5 picture types (JPEG, PNG, GIF, BMP, TIFF) times 7 gap kinds, plus one
image per type with every picture stored whole. Each image holds 5 or 6 pictures, each cut into 2
or 4 sector-aligned fragments with gaps of 1 to 64 sectors, in the layout of the NIST CFTT 2023
`frag` images. Gap kinds: random bytes, zeros, scan data of other JPEGs, Deflate streams, PDF
content streams, a mix of those five, and ASCII text. The slack after a picture's last byte holds
the same kind. Each set has 26 pictures (6 JPEG, 5 of each other type), 208 picture placements in
all.

Pictures: JPEGs from the DFRWS 2006 and 2007 challenges and NIST CFReDS; PNGs and GIFs from
CFReDS and the Scalpel3 repository's test files (which Scalpel3's authors may have tuned on); one
BMP and one TIFF from CFReDS. Real BMP, TIFF, PNG and GIF files are too few to fill the sets, so
the rest were converted from NPS-2009 Canon camera JPEGs with Pillow: real pixels in files written
by Pillow, not by a camera. Converted pictures are easier: Pillow writes uncompressed BMP and
regular strips. HEIF is not covered. The sets are not distributed: they contain third-party
pictures.

Exact MD5 matches on the held-out set, 26 pictures per gap kind:

| Tool | random | zeros | other JPEG | Deflate | PDF stream | mixed | text | whole | Total of 208 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| amanecer | 23 | 25 | 20 | 22 | 21 | 20 | 25 | 25 | 181 |
| Scalpel3 3.58.0, 600 s cap | 4 | 5 | 3 | 2 | 3 | 3 | 2 | 5 | 27 |
| PhotoRec 7.1, brute force on | 2 | 0 | 0 | 1 | 1 | 1 | 0 | 20 | 25 |
| PhotoRec 7.1, brute force off | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 20 | 20 |
| foremost 1.5.7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| Scalpel 1.60 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |

amanecer by picture source, held-out set, pictures split by a gap:

| | Original files | Converted by Pillow |
|---|---:|---:|
| amanecer | 63 of 84 | 93 of 98 |

The original-file figure is the one to quote. By type over all 208: JPEG 36 of 48, PNG 40 of 40,
GIF 35 of 40, BMP 36 of 40, TIFF 34 of 40. The misses: the only original TIFF is not joined across
any binary gap; the only original CFReDS GIF is joined in one of six binary-gap images; a CMYK
Photoshop JPEG is not carved even when stored whole (PhotoRec recovers it). Nine outputs that do
not match are labelled `complete (unchecked)`; none is labelled `intact`. On the development set
amanecer recovers 188 of 208.

Scalpel3 ran four images at a time beside the other tools and reached the 600-second cap on every
held-out image, so its row is a lower bound; run alone on development-set JPEG images with a
900-second cap it recovered 18 of 24. PhotoRec ran in paranoid mode, `paranoid_bf` for brute force,
with an 1800-second cap. amanecer took at most 5 seconds per image (Rust build).

## Public carving challenges

The image MD5s matched the published values. The 2006 answer-key archive also matched its published
SHA-256. Scores use the exact-file MD5s and the released layouts. Output counts exclude run reports.
The 2007 denominator includes the 83 targets whose entire file appears in the published layout.

| Tool | 2006 exact of 32 | 2006 outputs | 2007 exact of 83 | 2007 outputs |
|---|---:|---:|---:|---:|
| amanecer | 20 | 86 | 11 | 324 |
| PhotoRec 7.1, brute force off | 15 | 24 | 10 | 457 |
| PhotoRec 7.1, brute force on | 17 | 28 | 10 | 473 |
| foremost 1.5.7 | 6 | 25 | 3 | 618 |
| scalpel 1.60 | 0 | 6589 | 0 | 3397 |

PhotoRec ran in paranoid mode, without and with brute force (`paranoid_bf`, run on 1 December 2026 with a
60-minute cap per image). The brute-force run finished 2006 in 4 seconds and reached the cap on 2007.
On 2006 it recovered 2d.doc, which amanecer does not; amanecer recovered 3d.jpg, 3h2.jpg, 4b.html and
4c.zip, which it does not. On 2007 it recovered 1.flv and 14.pdf, which amanecer does not; amanecer
recovered 1.mpg, 2.jpg and 3.mov, which it does not. Scalpel's 2007 run stopped at the configured 4 GiB
output limit. The amanecer row is the Rust build of 2 December 2026; the targets amanecer adds on 2006
(3f.jpg, 3h2.jpg, 3j.jpg) are two-fragment JPEGs joined by `carve/gapsearch`. Every amanecer output
labelled `intact` on these images is a target or a PNG inside another file whose CRCs all match. It
recovered no exact targets stored in three or more fragments.
The benchmark sources are the [2006 challenge](https://github.com/dfrws/dfrws2006-challenge) and the
[2007 challenge](https://github.com/dfrws/dfrws2007-challenge). Run instructions are in
[`tests/compare/dfrws`](../tests/compare/dfrws/README.md).

## NIST CFTT 2023 carving images

NIST's 2023 file carving set has 18 images: for each of BMP, GIF, HEIF, JPEG, PNG and TIFF, one
image with 6 pictures stored whole (`contig`), one with them in fragments (`frag`) and one with them
in fragments separated by ASCII text (`non`). Two PNG images (`frag-png`, `non-png`) are damaged in
both copies of the archive obtained and were left out: 16 images, 96 pictures. Gaps here are text or the sectors
of other pictures, and `carve/gapfill` was written while looking at these images, so this is an
in-sample result. The [held-out set](#held-out-fragmented-pictures) is the measure of what carries
over.

| Tool | Exact of 96 | AutoDFBench F1 |
|---|---:|---:|
| amanecer | 96 | 1.00 |
| Scalpel3 3.58.0, better of default and `-E` per image | 84 | 0.84 |
| PhotoRec 7.1 | 27 | 0.52 |
| foremost 1.5.7 | 20 | 0.37 |
| Scalpel 1.60 | 2 | 0.30 |

amanecer wrote no output scored as a false positive (F1 measured on the 1 December build; the
2 December build recovers the same 96). Scalpel3's row takes, for each image, the
better of its default run and its `-E` run (headers at any offset), with a 900-second cap; with
`-E` it reached the cap on `non-bmp` and `non-tiff`.

## Tool comparisons

The plain-volume undelete comparison used 13 known files per file system. All exact amanecer
matches had their original paths. No wrong file was labelled intact.

| File system | amanecer | The Sleuth Kit | Other tools |
|---|---:|---:|---|
| NTFS | 11 | 10 | ntfsundelete 2 |
| ext4 | 7 | 0 | extundelete 2, ext4magic 0 |
| XFS | 13 | 0 | |
| FAT32 | 13 | 13 | |
| exFAT | 13 | 13 | |

The PST and salvage comparisons reproduced the tables in [the comparison report](comparison.md)
byte for byte. PST rebuild recovered all 23 attachments when only B-tree pages were zeroed, in
each of the three generated mailbox variants. With mid-file damage, the plain PST export and
at least one external comparator wrote a wrong attachment under its original name. Rebuild and
export wrote no wrong attachments under their original names. For partially encrypted ZIPs whose
heads survived, salvage recovered 170 of 325 members, against 148 for zip -FF. PDF scores exclude
marked placeholders from recovered content.

On a generated ext4 guest with the VHDX metadata overwritten, amanecer recovered 1584 of 1584
file hashes. PhotoRec recovered 1327 on the same host image. This result uses the host
generated for this run.

## Disks written by Windows

Every other test container, host file system and shadow copy is written by the project's own
generators (qemu-img, mkntfs/ntfs-3g, `tests/forensic/vsswriter.py`, `tests/crypto/bitlocker_gen.py`).
This section describes cases whose bytes were written by Windows itself, how they were made, and
what amanecer and other tools recovered. Only scripts, truth manifests and results are in the
repository (`tests/realwin/`); the Windows images were built in a throwaway VM and deleted
afterwards.

There are three captures. Each is a separate run of the scripts, so their layouts differ.
Two [BitLocker volumes](#bitlocker-volumes-written-by-windows) were made by a separate script.

| Capture | Windows build | Holds | Results |
|---|---|---|---|
| First | 26300 | Six recovery cases on NTFS, ReFS and Dev Drive hosts; one shadow copy | [six cases](#results-on-the-six-cases-first-capture) |
| Second | 26200 | Three ReFS hosts with five deleted containers; pre-aging did not run | [second capture](#refs-hosts-second-capture-refsps1) |
| Third | 26200 | Three ReFS hosts with aging; an NTFS host with a shadow copy. Python and Rust run on the same images | [third capture](#refs-hosts-third-capture-python-and-rust), [shadow copy](#shadow-copy-third-capture) |

### How the data was made

**Hypervisor.** QEMU 11.1.3 (Homebrew, open source) on an Apple M5 Pro, macOS 26. Nothing
closed-source ran on the host.

**Guest.** The only Windows evaluation build Microsoft offers without an account is *Windows 11
Enterprise Evaluation*, x64 only (Evaluation Center, direct ISO link; no form, no personal
details). There is no ARM64 evaluation build: the ARM64 ISO on microsoft.com is the retail
multi-edition image and needs a product key. So the x64 evaluation ran under QEMU's TCG emulator
(`-accel tcg,thread=multi -cpu Skylake-Client-v4`, 8 vCPUs, 8 GB, q35/AHCI, OVMF without Secure
Boot, no network device at any time). Installed build: 10.0.26300 (Windows 11 Enterprise
Evaluation). Install took about 2 h under emulation.

**Practical obstacles, for whoever repeats this.**
- With test disks attached, Setup installs onto the 50 GB test disk (it enumerates the second AHCI
  controller first). Setup therefore runs with the system disk alone; `run.ps1` arms a start-up task
  and powers off, and the VM is booted again with the test disks.
- OOBE stops at a region/keyboard page (`OOBEKEYBOARD`) unless the answer file has `oobeSystem`
  locale settings; `autounattend.xml` sets them.
- The VM clock is the host's (2026), so the evaluation counts as expired and Windows forces a
  shutdown about an hour after every boot (the licence service cannot be stopped, and the capture makes no attempt
  to work around licensing). `run.ps1` therefore runs
  in phases, one per boot, writing each case's truth to the OUT disk as soon as it exists.
- Hyper-V cannot run: TCG emulates no VT-x, and on the Apple Silicon host nested virtualization
  would need an ARM64 guest, which has no evaluation build. So `New-VHD` and Hyper-V checkpoints were
  not available; all containers were made by **diskpart / virtdisk** (`create vdisk`, `parent=`),
  which is the same VHD/VHDX driver Hyper-V uses.
- A differencing child named `.avhdx` failed in diskpart ("The file or directory is corrupted and
  unreadable"); with a `.vhdx` name the same chain worked.

**VMware.** Workstation Pro, Fusion and ESXi-Arm are free of charge but every download needs a
Broadcom account (or an unofficial mirror). Not done; no VMware host case exists. A
VMware-written VMDK is read in [Public datasets](#public-datasets).

**Scripts** (`tests/realwin/media/`): `autounattend.xml`; `run.ps1` (phases 0-6); `chain.ps1` (the
chain retry, on its own 2 GiB NTFS disk); `bitlocker.ps1`. `tests/realwin/import_case.py` turns what
the VM wrote into `run_cases.py` case directories (truth from Windows' own `fsutil` records, not
from amanecer); `tests/run_cases.py` runs them by name (`REAL_WINDOWS`) and never regenerates them.

**What each case is.** Host disks: 6 GiB NTFS (`H:`), 4 GiB plain ReFS (`R:`), 50 GiB Dev Drive
(`V:`, ReFS, "trusted developer volume", WdFilter attached), 2 GiB NTFS for the chain; all GPT with
the volume at 16 MiB, 4 KiB clusters; TRIM off (`DisableDeleteNotify 1`), scheduled defrag off.

| Case | Container (diskpart) | Host | Guest | Host fragments |
|---|---|---|---|---|
| `win-vhdx-dynamic-ntfs` | dynamic VHDX, 1 GiB, 32 MiB blocks, 260 MiB file | NTFS, pre-aged | GPT, NTFS, 160 files | 4 |
| `win-vhd-fixed-ntfs` | fixed VHD, 300 MiB | NTFS, written into pre-aged holes | GPT, NTFS, 90 files | 1 |
| `win-vhd-dynamic-ntfs` | dynamic VHD, 512 MiB, 2 MiB blocks | NTFS | GPT, NTFS, 110 files | 3 |
| `win-vhdx-diff-chain-ntfs` | base VHDX + differencing child (`parent=`), 8 parent files rewritten in the child | NTFS | GPT, NTFS, 120 files (70 + 50) | child 2, parent 2 |
| `win-vhdx-dynamic-refs` | dynamic VHDX, 768 MiB | plain ReFS 3.14 | GPT, NTFS, 120 files | 24 |
| `win-vhdx-dynamic-devdrive` | dynamic VHDX, 768 MiB | Dev Drive (ReFS 3.14) | GPT, NTFS, 120 files | 23 |

Guests were filled in steps of three files, with a 1-8 MiB host file written between steps, so the
growing container fragments the way a running guest's disk does. Content: deterministic random bytes
and word lists, hashed in the guest (`Get-FileHash`). Before deletion Windows recorded the
container's SHA-256, `fsutil file queryextents` (host runs) and `fsutil file queryfileid` (MFT
record). Then a Volume Shadow Copy of `H:` was taken (WMI `Win32_ShadowCopy.Create`,
ClientAccessible), all containers were deleted, and 25 files per host were written and every third
deleted again.

**Ground truth checks.** For all six cases the container rebuilt from the host image through the
recorded runlist has exactly the SHA-256 Windows recorded (so nothing was overwritten, and on ReFS
3.14 the LCNs `fsutil` reports are physical: partition offset + LCN x 4096 holds the data). The
aging files took over the containers' freed MFT records (Windows reuses freed records first), so on
every NTFS host the **record is already gone**: "record present" does not occur in these images
except through the shadow copy (below).

### Results on the six cases (first capture)

Files recovered byte-exact out of the guest's total (direct extraction; `mounted` = the rebuilt
guest mounted by ntfs-3g gave the same count unless noted).

| Case | Oracle | **amanecer** (MFT record reused / wiped) | Headerless | ntfsundelete / TSK | PhotoRec |
|---|---|---|---|---|---|
| VHDX dynamic on NTFS | 160 | **160** / 160, container identical | 11 | 0 / 0 | 0 (1 file carved) |
| VHD fixed on NTFS | 90 | **90** / 90, identical | 90 | 0 / 0 | 0 (1) |
| VHD dynamic on NTFS | 110 | **110** / 110 | 0 | 0 / 0 | 0 (1) |
| VHDX differencing chain on NTFS | 120 | **112** / 112 (8 wrong, none called intact) | n/a | not run | not run |
| VHDX dynamic on ReFS | 120 | **12** (0 mounted) | n/a | n/a | 0 (1) |
| VHDX dynamic on Dev Drive | 120 | **11** (0 mounted) | n/a | n/a | 0 (0) |

The ReFS and Dev Drive rows were measured without a ReFS free-space map. Those images are deleted;
ReFS recovery is measured on the [second](#refs-hosts-second-capture-refsps1) and [third](#refs-hosts-third-capture-python-and-rust) captures.

False-intact (a file labelled intact that is wrong) was 0 in every run. Full rows:
`tests/realwin/results.json`, `results.log`, `compare.json`.

- **ntfsundelete / TSK** find nothing because the MFT records were reused (this is what a real,
  aged host looks like; ntfsundelete also needs the bare volume, which the Docker VM could not
  provide as a loop device, so its column only repeats TSK's, which read the GPT disk at its offset).
  **PhotoRec** carves by signature; random and plain word-list content has none.
- **Shadow copy.** `amanecer shadows list` reads the Windows store (shadow copy ID, set ID and
  creation time match `vssadmin`; attributes `0x2001d`, 30 stored 16 KiB blocks), and `shadows extract` gives an
  image **byte-identical** to libvshadow's (vshadowinfo 20190323; SHA-256 equal over 6.4 GB). The
  snapshot still holds the containers' MFT records, and `amanecer recover` on the host used them
  ("a live file in shadow copy 0, deleted since; rebuilding that older copy") for `dyn.vhdx`,
  `base.vhdx` and `dyn.vhd`, so the "record present" path does run on real data, through VSS.
- **Synthetic check:** `vhd-dynamic-4frag`, `vhd-fixed-3frag`,
  `hyperv-10frag`, `real-1`, `ext4-shuffled-gpt`, `xfs-shuffled-gpt` give the same numbers as the
  [matrix](#synthetic-recovery-matrix) (real-1 153 / 144 / headerless 141), and the unit tests pass.

### What Windows-written hosts require

1. **The guest's own GPT** (`containers/common/assemble.py`, `_partitions`).
   When fragment 0 holds no guest data, the guest is seeded from GPTs found in free space.
   Windows writes the same small-disk layout (16 MiB MSR, then the data
   partition at 16 MiB) for every guest, so a host with several deleted VMs holds several such
   GPTs. Only a GPT whose backup-header LBA is this virtual disk's last sector is used.
2. **Seeds continue through their free extent** (`_candidates`). Seeds are single blocks and stop
   at the block's end. Windows writes a
   dynamic VHD's header and BAT (8 KiB) in one place and all its data in another, so every data
   block comes from seeds, and gaps holding random content have no anchors. Each seed is continued
   through its free extent.
3. **Only index buffers in use are anchors** (`fs/anchors.py`). Windows preallocates `$I30` index
   buffers and leaves unused ones unwritten (zeros). Only buffers the
   directory's `$BITMAP:$I30` marks in use are anchors.
4. Test harness: a fixed VHD is found by its footer, so `run_cases.py` compares against the
   footer's host offset, and `tests/compare` handles hosts that
   are partitioned disks and containers with their real names.

Tests: `tests/test_realwin_regressions.py` (synthetic, no Docker).

### ReFS findings (first capture)

- Windows 11 build 26300 formats ReFS **3.14** (`fsutil fsinfo refsinfo`), 4 KiB clusters, CRC64
  metadata checksums, no data checksums.
- A dynamic VHDX grown on ReFS lay in 23-24 extents (as `fsutil` lists them; many are physically
  contiguous), many far shorter than its 32 MiB block. Without a ReFS free-space map amanecer
  recovered 11-12 of 120 files, none falsely called intact. Those images are deleted; ReFS support
  is checked on the second and third captures below.
- ReFS can't hold the shadow copy (VSS needs NTFS here).

### ReFS hosts, second capture (`refs.ps1`)

**What was made.** Same VM approach (QEMU TCG, Windows 11 Enterprise Evaluation x64, build 26200,
no network), `tests/realwin/media/vm.sh` (install and phased run) and `refs.ps1` (phases 0-7, one
per boot). Three GPT host disks, volume at 16 MiB, all ReFS **3.14**:

| Host | Size | Clusters | Container (band) | Containers |
|---|---|---|---|---|
| `REFS4K` plain ReFS | 4 GiB | 4 KiB | 64 MiB | 63 |
| `REFS64K` plain ReFS (`-AllocationUnitSize 65536`) | 12 GiB | 64 KiB | 64 MiB | 191 |
| `DEVDRV` Dev Drive | 50 GiB | 4 KiB | 64 MiB | 799 |

Per host: a dynamic VHDX (120 guest files, grown between 1-8 MiB host writes) and a second container
(fixed VHD on `REFS4K`, dynamic VHD on `REFS64K`), all **deleted** in the last phase; a live VHDX
(20 files) that stays; 12 live and 12 deleted plain files; copy-on-write churn (integrity-stream
files rewritten in place five times, block-cloned copies, renames and deletions of small files);
after the deletion 25 aging files per host, every third deleted again. TRIM off for ReFS
(`fsutil behavior set DisableDeleteNotify ReFS 1`). Truth recorded by Windows before each deletion:
`fsutil file queryextents`, `queryfileid`, SHA-256 of the container and of every guest file; at
the end FSCTL_GET_VOLUME_BITMAP (Windows' own allocation bitmap) and `queryextents` of every live
file. No Windows tool dumps ReFS metadata tables: `refsutil` (fixboot, leak, salvage, triage,
streamsnapshot, compression, dedup, iometrics) repairs and reports, and `fsutil volume
allocationreport` needs NTFS. Manifests: `tests/realwin/refs/`
(the bitmaps as used-cluster runs) and `tests/realwin/cases/win-refs*`, `win-devdrv-*`. Host image
SHA-256s: `tests/realwin/refs/host-images.sha256`; the images were deleted after the run.

The run that made these hosts differs from the committed `refs.ps1` in two ways. The pre-aging of
phase 0 did not run, and the final `fsutil volume dismount` calls failed, so the shutdown closed
the volumes instead. The cause was in the script as run: PowerShell variable names are
case-insensitive, and the loop variable `$h` overwrote the host list `$H`. The committed script
keeps the two apart. An interrupted attempt of phase 1 left its filler files on `REFS4K` as
extra aging.

**What the parser does and how it was checked** (`amanecer/fs/refs.py`, method in
[docs/methods.md](../docs/methods.md), "ReFS hosts"). All checks: `tests/realwin/validate_refs.py`,
output `tests/realwin/refs/validation.json`.

- *Container translation.* File extents in the directory records are virtual; translated through
  the container table they equal the physical LCNs `fsutil file queryextents` reports for **every
  live file with extents on all three hosts: 148/148, 155/155, 133/133** (3 small files per host are
  resident and have no extents). The virtual slot is twice the container size (2^15 blocks for
  64 MiB containers at 4 KiB, 2^11 at 64 KiB); the container row's physical start is the value's
  last 16 bytes (the value is 160 bytes at 4 KiB clusters, 224 at 64 KiB).
- *Free-space map vs Windows' bitmap.* Windows reports a container that ReFS reserves as a whole
  (the ranges the medium allocator hands to the container and small allocators, and rows with flag
  4 or 8) as used, so the map is built from the medium allocator alone with those rows used. It then
  matches FSCTL_GET_VOLUME_BITMAP on all but **12 of 1,032,192 / 3 of 195,584 / 24 of 13,090,816
  clusters**, the same number in each direction: metadata pages that moved between the bitmap query
  and the final checkpoint (copy-on-write: one page freed, one allocated, 4 blocks each at 4 KiB). No
  block that holds file data differs. (Refining the metadata bands with the
  container and small allocators would call 131,056 / 8,191 / 180,140 used clusters free; this
  check rejects that.)
- *Live files.* Each live VHDX is skipped as a live file by `recover` (3/3), and no deleted container
  is called live (5/5).
- *Older table copies.* For **all 5 deleted containers** an older directory-page copy still gives
  exactly the runlist Windows recorded (up to 7 versions of a growing container survive; the one
  from the newest page is the final one in every case). Of the 36 deleted plain files, 12/12 on
  `REFS64K` and 6/12 on `DEVDRV` were still listed by an older page (each byte-exact through
  `undelete`); on `REFS4K` the pages of the deleted directory had been reused (their names survive
  only in the log region, which is not parsed). Sparse ranges (extent flag 0x20; the fixed VHD on
  ReFS is sparse, `fsutil` shows LCN 0xffffffffffffffff) are left out of runlists.

**Recovery results** (`tests/run_cases.py`, plain host image, files byte-exact out of the guest's
total; logs and JSON in `tests/realwin/refs/`):

| Case | Host fragments (fsutil) | Oracle | **amanecer** | False-intact |
|---|---|---|---|---|
| `win-refs4k-vhdx-dynamic` | 23 | 120 | **120**, container identical | 0 |
| `win-refs4k-vhd-fixed` | 33 (sparse VHD) | 70 | **70** | 0 |
| `win-refs64k-vhdx-dynamic` | 21 (496 ReFS extent records) | 120 | **0** | 0 |
| `win-refs64k-vhd-dynamic` | 25 | 90 | **90** | 0 |
| `win-devdrv-vhdx-dynamic` | 23 | 120 | **120** | 0 |
| live VHDX x3 | | | **skipped as live** | |

`win-refs64k-vhdx-dynamic` scored 0 of 120 files in this run. Its first extent is 320 KiB, so
the VHDX metadata at 1 MiB lies in another extent, and this run read container metadata from the
first extent only. amanecer reads the metadata through the runlist from the older directory page
when the first extent is too short. `test_vhdx_metadata_in_later_host_extent` in
`tests/test_unit.py` verifies this path with a synthetic split VHDX, and the
[third capture](#refs-hosts-third-capture-python-and-rust) measures it on a Windows-made 64 KiB
host: 120 of 120. The image of this run is deleted, so the table holds the result as recorded.

### ReFS hosts, third capture: Python and Rust

Measured 29 November 2026.

`tests/realwin/compare_refs_cli.py` on hosts written by Windows 11 Enterprise Evaluation, build
26200, under emulation. Python and Rust matched on all 11 checks. Record, including three timed
samples per Rust job: [rust-windows-refs-parity.json](data/rust-windows-refs-parity.json). These
hosts are a separate capture from the [second capture](#refs-hosts-second-capture-refsps1). In
this capture the aging step ran, so the layouts differ.

| Check | Files byte-exact in both |
|---|---|
| 4 KiB ReFS, dynamic VHDX | 120 of 120 |
| 4 KiB ReFS, fixed VHD | 70 of 70 |
| 64 KiB ReFS, dynamic VHDX | 120 of 120, container identical |
| 64 KiB ReFS, dynamic VHD | 90 of 90, container identical |
| Dev Drive, dynamic VHDX | 0 of 120 |
| Deleted plain files: 4 KiB, 64 KiB, Dev Drive | 0, 12 and 0 of 12 |
| Live containers (3) | skipped as live |

The 64 KiB dynamic VHDX checks on Windows-made data that the assembler reads VHDX metadata lying
beyond the first host extent.

On the 4 KiB fixed VHD, the partition table and the first partition's boot sector lie in
different host extents, so no single host offset passes as the start of the disk. The start is
also taken from a host record of the deleted file, when the record has the file's exact size,
puts the footer where it was found, and both structures read through its extents.

Two limits, in both implementations:

- Dev Drive VHDX, 0 of 120. Live files have overwritten the container's first 8 MiB, which held
  its header and block table. An older directory page still holds the full runlist. With that
  runlist and a block table found by trial against the known hashes, 115 files are byte-exact, so
  the data survives. Recovering it needs a method that starts from a host record without a header.
- Deleted plain files, 0 of 12 on the 4 KiB host and on the Dev Drive. No page of the deleted
  directory survives. On the 4 KiB host the data is intact and the names survive only in the ReFS
  log, which is not parsed. On the Dev Drive 11 of the 12 files have been overwritten.

### Shadow copy, third capture

`tests/realwin/compare_vss_cli.py` on an NTFS host written by the same Windows build (26200), with a
shadow copy taken before three containers (dynamic VHDX, fixed VHD, dynamic VHD) were deleted.
Both CLIs list the snapshot Windows created, extract the same 6 GiB snapshot volume
(identical SHA-256), and the three containers read from it through the extents Windows recorded
match Windows' hashes. Record with three timed samples each:
[rust-windows-vss-parity.json](data/rust-windows-vss-parity.json).

The capture script's differencing-chain step stopped responding twice under emulation, in
different places, with the guest idle. That step and the two ReFS steps after it were skipped
for this capture; the shadow copy check does not use their disks. A Windows-made differencing
chain is therefore not part of this run.

### BitLocker volumes written by Windows

`bitlocker.ps1` on a 1 GiB disk: `X:` (440 MiB NTFS) `Enable-BitLocker -EncryptionMethod
XtsAes128` with a recovery-password protector and an external key (`.BEK` exported); `Y:` (rest)
`-EncryptionMethod Aes256` (AES-CBC 256, no diffuser) with a user-password and a recovery-password
protector. Full-volume encryption, 40 known files each, both `FullyEncrypted`. The recovery
passwords, the password and the .BEK of these synthetic volumes are in `tests/realwin/bitlocker/`.

| Volume | amanecer (`image convert --unlock bitlocker`) | dislocker 0.7.3 | libbde 20240502 (bdemount) |
|---|---|---|---|
| XTS-AES 128, recovery password | 40/40 | 40/40 | 40/40 |
| XTS-AES 128, .BEK | 40/40 | 40/40 | - |
| AES-CBC 256, recovery password | 40/40 | 40/40 | 40/40 |
| AES-CBC 256, user password | 40/40 | 40/40 | - |

(Files compared by SHA-256 with Windows' hashes after mounting each plaintext with ntfs-3g;
`tests/realwin/bitlocker/crosscheck.sh`.) amanecer reports metadata copy and method correctly
(`aes-xts 128-bit`, `aes-cbc 256-bit`).

### Limits of the Windows-made cases

- One machine, emulated x64, Windows 11 builds 26300 and 26200. Hyper-V cannot run in these
  VMs, so they have no `New-VHD` disks, no Hyper-V checkpoints and no Hyper-V-written AVHDX or
  log replay; the [Hyper-V host](#hyper-v-host) is a separate capture. No VMware.
- Small hosts (2-6 GiB NTFS, 4 GiB ReFS) and a short aging; the MFT records happened to be reused,
  so "record present" was only exercised through the shadow copy.
- Counterfeit-drive variants were not run on these hosts (the wrap view holds the whole host in
  memory; the Dev Drive is 50 GiB).
- ReFS: one build (26200, ReFS 3.14), three small hosts written in a few hours; no Storage Spaces,
  tiering, compression, deduplication or ReFS on server editions. ReFS checksums are not verified,
  the log is not parsed, and block-cloned ranges (shared by several files) are not tracked. On
  the second capture the pre-aging did not run (above), so the containers lay in long
  runs on 4 KiB clusters (5-7 physical extents); the 64 KiB host fragmented them into 496 records.
- The chain case leaves 0.5 MiB at the child's end unplaced (the 8 files rewritten in the child come
  out wrong, not as intact); headerless VHDX/VHD on these hosts infer 1 MiB blocks and recover little.

## Hyper-V host

`tests/realwin/media/hyperv.ps1` ran on Windows Server with the Hyper-V role (nested
virtualisation on a cloud instance). It made a dynamic VHDX, a fixed VHDX and a dynamic VHD with
`New-VHD`, attached a VHDX to a virtual machine and took a checkpoint, wrote files before and
after it, deleted the disk files, aged the NTFS host and imaged it. Both CLIs then ran
`recover --extract` on the image. Record: [rust-hyperv-parity.json](data/rust-hyperv-parity.json).

| | Result |
|---|---|
| Output trees | identical, 575 files |
| Dynamic VHDX | 140 of 140 files byte-exact |
| Fixed VHDX | 80 of 80; the container itself is byte-exact |
| Dynamic VHD | 100 of 100 |
| Checkpoint (AVHDX on its parent) | 112 of 120 |
| Time | Rust 22 s, Python 100 s |

Counts are files whose SHA-256 equals the hash Windows recorded. No user file with other content
is `intact` or `complete (unchecked)`. Fifteen NTFS system files (`$Repair`, `$TxfLog`) carry
those statuses and have no recorded hash to compare.

The checkpoint lies in three host fragments. A block whose sector bitmap is unread matches the
guest's MFT anchors at the MFTs of the other disks on the host. Both implementations read sector
bitmaps first and do not retry a rejected placement. They also count as unconfirmed every byte of a block whose bitmap lies at an
unconfirmed placement.

Limits of this run:

- The 8 files changed after the checkpoint are not recovered. They are `unconfirmed` or
  `damaged`. The capture script filled `.txt` files with random bytes, the text checks fail on
  them at the true position, and the last 0.34 MiB of one fragment is placed elsewhere.
- One Windows build, one host, one checkpoint. No VMware host has been captured.

## Windows executable

An `x86_64-pc-windows-gnu` build of the CLI, built from the vendored source archive, ran inside
the Windows guest of the third capture from a read-only disc: version, `image info` on raw and E01 media, stored
digest verification and conversion to raw. The guest reported the executable's SHA-256, which
equals the build's. [Guest report](data/rust-windows-gnu-smoke.json). The release target is
`x86_64-pc-windows-msvc`, which has not been built or run here.

## Public datasets

Measured 27 November 2026. Every dataset below was downloaded from its public source,
checked against the hash its publisher gives where there is one, tested, and deleted. Only a manifest (URL and
SHA-256) was kept. Nothing downloaded, and nothing derived that reproduces it, is in the repository.

Independent references ran in throwaway Docker containers (`--network none`, input mounted read-only): qemu-img
8.2, libvhdi 20210425, libewf 20140816 (ewfverify/ewfexport), libvshadow 20190323, libpff 20180714 (pffinfo,
pffexport), The Sleuth Kit 4.12.1 (mmls, fls, icat), all from Ubuntu 24.04 packages. amanecer was installed
into a venv; Python reading downloads ran with `-I`.

What "external" means here:
- **Container and volume bytes** are written by the vendor's or publisher's software (Windows diskpart/vhdmp,
  VirtualBox, FTK Imager, EnCase, Ubuntu's image build, ZL Technologies' PST writer, Windows' NTFS driver).
- **Recovery scenarios** (a container deleted from a host volume, fragmented, its MFT record wiped, on a fake
  drive) are **the project's own**: `tests/gen/make_case.py --container FILE --truth REF.json` puts the unchanged vendor file
  onto a synthetic NTFS host built by mkntfs/ntfs-3g, and `tests/run_cases.py` scores it. Scores are against the
  reference reader's file hashes (TSK `icat`), not against amanecer's own parser.

### Results on public datasets

| Dataset | Source and licence | Written by | Tested | Result against the reference | Behaviour checked ([below](#behaviour-these-datasets-check)) |
|---|---|---|---|---|---|
| dfvfs test data, 24 files (commit db39a15) | github.com/log2timeline/dfvfs `test_data/`, Apache-2.0; no published hashes (manifest has SHA-256) | **Windows diskpart** (VHD fixed/dynamic/differencing, VHDX fixed/dynamic/differencing; NTFS and FAT; `utils/generate_test_data_windows.bat`), Windows (VSS volume `vss.raw`, 2 stores), qemu-img and libewf (ext2 containers, E01) | input view of every container; differencing chains with `recover --parent`; file lists vs TSK; VSS; Windows VHD/VHDX as external-bytes host cases | Input view = libvhdi byte for byte for all 9 non-differencing VHD/VHDX (qemu reports fixed VHDs 512 bytes long, footer included; `image.vhd` has a bad offset-0 footer copy, which qemu refuses and libvhdi and amanecer read alike). E01 = ewfexport. Chains = libvhdi for 3 of 4; `fat-differential.vhd` differs in 1 sector, where the child's sector bitmap says "parent" and libvhdi (which ignores VHD bitmaps) returns the child's stale zeros, so amanecer is right. Files: 6/6, 6/6, 2/2, 6/6, 6/6, 2/2 NTFS, 3/3 ext2. VSS: both stores byte-identical to vshadowmount. Host cases (the project's own): VHDX and VHD 6/6 in record present, wiped, wrap, headerless; container identical. | 1–4 |
| Ubuntu 24.04 server cloud image, qcow2, release 20261017 (621 MB; 3.5 GiB virtual, 27953 compressed clusters) | cloud-images.ubuntu.com/releases/noble/release/, SHA256SUMS (matched); Canonical's IP policy, freely redistributable | Ubuntu's image build (qemu-img), not by this project | guest view; all three volumes vs TSK; external-bytes host case (5 fragments, 1.4 GB host) | guest.raw = qemu-img byte for byte. Root ext4: **67957/67957** byte-exact (15 case-colliding name pairs land as "x (2)" on the case-insensitive output disk; 3 names sanitised: `\` and `aux.h`). /boot ext4 579/579, ESP FAT32 8/8. Host case: record present 67927/67957 = oracle (the 30 are the harness lower-casing case-colliding paths) and container identical; **record wiped: container identical**; discard 15737 = oracle 15737 (oracle 18660 on wrap); wrap not scored: the run was stopped by the disk guard when the shared disk fell below 12 GB free (the case itself peaked at 6.5 GB). 0 false-intact. | 5–11 |
| OSBoxes FreeDOS 1.3 RC4, VirtualBox VDI (100 GiB virtual, 230 MiB stored) | osboxes.org/freedos (download from SourceForge), published SHA-256 matched; no licence stated beyond "download any VM free of cost" (FreeDOS is GPL) | **VirtualBox** | guest view; FAT32 files vs TSK | guest.raw (100 GiB) = qemu-img byte for byte; 5236/5236 files (TSK's extra entry is the volume label). | 12 |
| OSBoxes FreeDOS 1.3 RC4, VMware VMDK (monolithic sparse, 100 GiB virtual) | as above (osboxes.org/freedos), published SHA-256 matched | **VMware** (OSBoxes' VMware build) | `image info/convert`; FAT32 files vs TSK | `image convert` output = qemu-img byte for byte (98377dc7…, 100 GiB, written sparse); 5236/5236 files. | none |
| CFReDS Data Leakage Case, RM#1 and RM#2 E01 | cfreds-archive.nist.gov/data_leakage_case, published SHA-1 matched; NIST CFReDS (public) | **FTK Imager 3.3.0.5** (RM#1, exFAT from Windows), **EnCase 7.09** (RM#2, FAT32) | `image verify`, `image info`, file lists vs TSK | MD5 and SHA-1 recomputed = stored = ewfverify. RM#1: the 5 live files byte-identical (TSK lists them twice, once through a deleted directory entry that points at the same directory). RM#2 holds only deleted files (41 per TSK); this check compared live files only and did not run `undelete` on it. | none |
| Digital Corpora nps-2009-ntfs1, gen1 and gen2 E01 | downloads.digitalcorpora.org/corpora/drives/nps-2009-ntfs1/, public domain (NPS); stored MD5 | **Windows NTFS driver** (folders Raw, Compressed, Encrypted; interleaved writes fragment the logfiles); E01 by libewf | `image verify`; file lists vs TSK; gen2 volume in a qemu-img VHDX as host case | MD5 = stored = ewfverify. Files 12/12 and 19/19 (TSK decodes LZNT1; EFS files compared as ciphertext, as TSK gives them). Host case (container the project's, guest Windows'): 19/19 record present and wiped, container identical; wrap 15/19 (oracle 19); discard 0 (oracle 0); headerless 0 (oracle 19). | 13, 14 |
| Enron PST, 2 custodians (zl_south-s_000, zl_pereira-s_000; 11 and 14 MB) | huggingface.co/datasets/intellekthq/enron-ferc-pst, CC BY 3.0 US; LFS SHA-256 matched | **ZL Technologies** (EDRM Enron v2, 2010), then modified by Intellekt (messages and attachments removed, free space overwritten). **Not Outlook-written.** Unicode (wVer 23) | `pst export` vs pffexport; `pst rebuild` after overwriting the 512-byte header and the first 64 KiB; libpff on the rebuilt files; `match-attachments` | Attachments: 65/65 and 97/97 byte-identical. Messages 250 vs 246 and 766 vs 760: the extra ones are the messages libpff fails on ("unable to read sub nodes"). Header destroyed: rebuild gives the same export, and libpff's item export of the rebuilt file equals its export of the original (246/760 messages, all attachments). First 64 KiB destroyed (data blocks lost too): 232/250 and 765/766 messages, 65/65 and 91/97 attachments. libpff's `-m all` recovery pass fails on rebuilt files (they set `fAMapValid = 0`); its normal export works. match-attachments (the project's scenario: 11 attachments XOR- or fully "encrypted", 256-byte trailer): 9 restored correctly, 2 ambiguous (same name and size, different content), 0 wrong. | none |

### Behaviour these datasets check

Each has a synthetic test in `tests/test_external_regressions.py` that needs no downloaded data.

| # | Behaviour |
|---|---|
| 1, 2 | INDX anchors only for buffers the `$I30` `$BITMAP` marks in use and within the allocation (Windows preallocates index buffers); system directories below record 16, such as `$Extend`, kept in paths |
| 3 | VHD: the footer after Windows' zero padding is found and mapped |
| 4 | input VHD/VHDX reads honour sector bitmaps (`Layout.segment`), so a differencing disk read as an input image shows the sectors it holds; VHDX children carry a "differencing" note |
| 5–8 | every GPT/MBR partition probed, including the ESP and an XBOOTLDR /boot; signature rules (xml/html as text, no `.db` rule, OLE names holding text give no evidence, UTF-16 text); leading dots kept (`.bashrc`); guest paths split on `/` only; ext4/XFS hard links listed under every name |
| 9 | the final block-table re-read also sets the file size, so a rebuilt qcow2 keeps its last compressed clusters |
| 10 | qcow2 L2 tables the L1 names but that are unread become a structural check; anchors can carry a scan pre-filter and the assembler searches free space for them; a placement cut at the then-known file size is continued. This places a last fragment that starts inside a merged free extent |
| 11 | re-read block tables that put the container past the host's end are not adopted; the rebuilt container is written sparse, with a guard that stops before the disk fills |
| 12 | guest.raw, chain guest.raw and `image convert` are written sparse, stopping before the disk fills (`core/rawout.py`); seeding also when no data partition is readable, with seed combinations scored by what they add |
| 13, 14 | `$ATTRIBUTE_LIST` merged in `Volume.record`; LZNT1 decoded per compression unit for extraction and checks; no content anchors for compressed or EFS data |

### Gaps these datasets show

- Unstored qcow2 clusters inside a file make it `partial` (5 ELF files on Ubuntu): conservative, since an
  unreadable table entry would look the same. They extract byte-exact.
- Extraction checks free space only against a 64 MiB margin, per file; on a shared disk a large extraction can
  still use nearly all of it.
- libpff's recovery pass fails on rebuilt PSTs because the allocation maps are marked invalid. Outlook is said to
  rebuild them; that could not be checked (no Outlook in a throwaway container).
- Headerless recovery of the nps-2009-ntfs1 VHDX host case finds 1 candidate and extracts 0 of 19.

### Not obtained

| Source | Why |
|---|---|
| Microsoft Windows Server evaluation VHD | the Evaluation Center page says "Register, then download"; skipped (sign-up with personal details). The Windows developer VMs (Hyper-V VHDX) were apparently withdrawn; not checked |
| VMware-written VMDK, OVA | a VMware OVA was not obtained (vendor appliances were not searched); the OSBoxes VMDK above is VMware-written |
| Public real OST | none found |
| EDRM Enron PSTs as originally released, Outlook-written PSTs | EDRM v2 has been withdrawn from distribution; the copies found are ZL-written and since modified. M57-Jean's Outlook PST was not obtained |
| CFReDS Data Leakage PC image (E01, 4 segments, 7.3 GB; Windows 7 with VSS and Outlook) | not run: the test disk had too little free space |
| Magnet CTF, DEFCON DFIR CTF, DFIR Madness "Szechuan Sauce", Ali Hadi's images | not attempted: multi-GB images, and the shared disk was the limit; their terms were not checked |
| libyal test data, DFTT | not checked; dfvfs's test data (maintained alongside libyal) and nps-2009-ntfs1 covered small Windows-written images |
| Debian cloud images | not run; the Ubuntu qcow2 covers the same writer |

## What remains open

- **A held-out recovery set from an independent author.** The deleted-file and counterfeit-drive
  scenarios on every dataset above were constructed for this project.
- **A VMware host.** No VMware host has been captured. The only VMware-written data is the
  OSBoxes VMDK, read as an intact container.
- **More Hyper-V hosts.** One Hyper-V host, one Windows Server build and one checkpoint have been
  captured. No Hyper-V-written log replay has been tested.
- **A Windows-made differencing chain in the third capture**, and the Windows-made counterfeit-drive
  variants.
- **Outlook-written PST and OST files.** The two public PSTs were written by ZL Technologies.
- **The release target of the Windows executable** (`x86_64-pc-windows-msvc`).
