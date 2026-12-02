# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `carve`: headers of binary formats are found at any byte offset, not only at sector
  boundaries: files inside other files, unaligned archive members, memory and swap images. Such
  a file is kept only when it validates whole, and never inside a file already carved.
  `--aligned-only` restricts the search to sector boundaries.
- `carve`: a JPEG, PNG, GIF, BMP, TIFF or HEIF file cut into sector-aligned fragments with text
  or one repeated byte between them is carved without that data, in up to four pieces, when the
  file then passes a check of its format that it fails with the data in place (JPEG scan
  decoding to its MCU count, GIF LZW pixel count, TIFF strip tables and tag values, HEIF NAL
  chains, BMP row padding or row continuity). A file that passes with the sectors in place is
  never cut.
- `carve`: a JPEG, GIF, BMP or TIFF file cut into sector-aligned fragments with binary data
  between them (random bytes, compressed streams, part of another file) is carved without it, in
  up to four pieces. The format locates each break (JPEG Huffman decoding, GIF LZW and sub-block
  chain, TIFF strips that inflate or LZW-decode to their rows, BMP and uncompressed TIFF row
  continuity) and the gap is searched at sector granularity from there, as in Garfinkel's
  bifragment gap carving; a TIFF whose IFD0 follows the image data is found whole sectors past
  its stated offset. The file is kept only when it then passes the check of its format that it
  fails as one run. On a held-out set of 208 fragmented pictures not used in development, exact
  recoveries went from 104 to 181; on the 84 pictures in it that are original files split by a
  gap, from 41 to 63 ([validation](research/validation.md#held-out-fragmented-pictures)).

### Fixed
- `carve`: the fragment search is bounded by work (`--search-budget`, MiB charged for the
  joins tried; default 1024) instead of 8 seconds of wall-clock time, so the same image and
  options give the same files on any machine and under any load.
- `recover`: when several positions for a surviving piece of a container have equal evidence,
  the position that reaches the next known piece or the end of the container is chosen. The
  first position tried used to win, which misplaced the tail of a container whose middle was
  overwritten and whose tail held only text files.
- `recover` (Rust): a VMDK delta link whose `parentCID` is written with fewer than eight
  digits, as qemu-img writes a CID with a leading zero, is linked to its parent, as the Python
  reference links it. The child used to be reassembled and listed alone, with the parent's
  grains read as zeros.
- `recover` (Python reference): a VMDK parent whose CID differs from the delta's `parentCID`
  is not linked, even when its file name matches the delta's `parentFileNameHint`, as the Rust
  executable decides.

## [0.2.0-alpha.1] - 2026-11-30

### Rust preview
- Installing the preview with pip installs the standalone Rust binary as
  `amanecer`. It has entry points for all 34 shared operations. The same package
  provides the Python reference through `python -m amanecer`. Stable release
  validation remains open.
- Native recovery covers fragmented and encrypted QCOW2, saved QCOW2 snapshots,
  VMDK stream chains, fragmented VMware-layout stream VMDKs, differencing VHDX
  disks, unusual ZIP files, deleted containers in NTFS shadow copies, and headerless
  NTFS, FAT32, exFAT, ext2/3/4, and XFS guest recovery on tested fixtures.
- Both CLIs produce the same outputs on every variant of the synthetic recovery matrix and on
  Windows-made ReFS hosts ([comparison](research/validation.md#python-reference-and-rust-on-the-matrix)). One unreadable
  candidate does not end a recovery, and unplaced ranges are never filled from unrelated host
  bytes.
- Native catalogue refresh regenerates the bundled index offline. Release checks
  cover local package reproducibility, SBOMs, vendored sources, and packaged CLI
  and C ABI smoke tests.
- `mcp --json` handles finite transcripts: the CLI returns one JSON result at
  EOF with the JSON-RPC reply lines. Interactive MCP clients use ordinary stdio mode.
- Native replay verifies the step log, redirects regenerated outputs, and checks
  approvals again. The official MCP and UTCP clients exercise native calls and
  share approval records with Python. The Linux ARM64 Docker oracle validates
  known outputs for six pinned adapters and records input and output hashes.

[Rust preview](rust/README.md) · [Release checks](rust/RELEASE.md) · [Benchmarks](research/rust-preview-benchmarks.md)

### Licence
- amanecer is licensed under GPL-3.0-or-later. Code under GPL-2.0-or-later, LGPL, MIT, BSD or
  Apache-2.0 may be included with its notices kept.

### Features
- External interface layer (docs/interfaces.md): one JSON Schema per operation in `schemas/ops/`;
  `--json` on every command; `probe`, `capabilities`, `plan` (deterministic rules, executes
  nothing), `run` with a hash-chained step log (`amanecer-steps.jsonl`), `replay`, background jobs
  (`job status`), evidence ids, human approvals (`approve`, terminal only) for steps that need a
  key or a large write; `amanecer mcp` (stdio, MCP revision 2026-07-28 with the 2025-11-25
  handshake, read-only by default, paged results) and a UTCP v1.0 manual, both generated from the
  schemas with a drift test; `amanecer adapter` for PhotoRec, The Sleuth Kit, libewf, libvshadow,
  libpff, qemu-img and bulk_extractor (argv templates, pins, parsers, container or bubblewrap
  sandbox, refusal without one unless `--unsandboxed`); `amanecer tools` (list, check, install,
  stale, refresh) over the capability catalogue.
- Carving: FLV, QuickTime files that start without `ftyp`, and the PDF linearization length,
  written from the Adobe FLV, Apple QuickTime and ISO 32000-1 specifications. Fragment
  joins for PDF (xref offsets, syntax and FlateDecode checks), FLV (tag chain), QuickTime/MP4
  with `moov` after `mdat` (chunk offset tables), JPEG restart intervals checked by Huffman
  decoding, a gap equal to another file found inside the break, and three or four pieces for
  PNG, ZIP, FLV and JPEG. Without a file system, joins are searched per sector. DFRWS 2006 / 2007:
  17 / 13 exact files (PhotoRec 15 / 10 without brute force, 17 / 10 with it).
- Carving: adjacent plain-text runs are merged into one output and runs shorter than 1024 bytes
  are dropped as noise (`--keep-small-text` keeps them). The DFRWS 2006 and 2007 images yielded
  82 and 525 carved files, with 17 and 13 exact matches.
- The wheel and the sdist carry the operation schemas, adapter manifests, generated MCP/UTCP files
  and the capability catalogue (`amanecer/_data/` in an installed package); a source checkout
  reads the repository folders. Adapter manifests pin version and SHA-256 per platform
  where a binary was measured and say `unpinned` otherwise. The catalogue lists libvshadow and
  qemu-img, and its adapter entries point at `adapters/<id>.json`.
- `match-attachments` with a source that is neither a folder nor a readable PST/OST ends with one
  error line instead of a traceback.
- ReFS 3.x hosts (`fs/refs.py`): checkpoint, container (band) translation, medium allocator as the
  free-space map, directory tables for the live-file check, and older copy-on-write directory pages
  as runlist hints for `recover` and as evidence for `undelete` on ReFS. Checked against Windows 11
  ReFS 3.14 hosts (allocation bitmap and `fsutil` extents; tests/realwin/refs); synthetic regression
  tests (`tests/test_refs.py`, `tests/gen/refs_gen.py`) and a fuzz target (`fs:refs`).
- Run manifest `amanecer-run.json` (and `amanecer-run.txt`) for every evidence-reading command:
  software versions, argv and options, input hashes (streaming, read-only; `--no-hash-inputs`,
  `--extra-hashes`, `--verify-stored-hash`), stored E01/AFF4 hashes, every output with SHA-256,
  warnings, errors, exit code; deterministic content kept apart from `timing`. `--log FILE` for
  stdout-only commands. `verify-output DIR` rechecks outputs against it.
- SHA-256 of recovered files in `files-*.csv`, `files-*-extracted.json`, `salvage-report.json`,
  `match-report.csv` and the `export-index.csv` of `pst export`.
- Encrypted volumes with a user-supplied key (`--unlock`, `--key-type`, `--key-file`/`--key-stdin`/
  `--key-prompt`; extra `[crypto]`): BitLocker (Windows 7+, AES-CBC with/without diffuser, AES-XTS;
  recovery password, password, .BEK, clear key, FVEK, VMK; all three metadata copies tried) and
  LUKS1/LUKS2 (AES, PBKDF2 and Argon2id key slots, secondary LUKS2 header). Every command that reads
  an image reads the plaintext.
- Output safety on every command with an output: no execute bits, `output-safety.json` with
  potentially dangerous outputs flagged, `--scan` (ClamAV), `--quarantine-archive`,
  `--read-only-outputs`, and a same-device warning (`--strict` refuses).
- `scan` / `recover`: find and reassemble deleted, fragmented VHDX, VHD, VMDK (sparse and
  stream-optimized), qcow2 and VDI containers in a host image, with per-file verdicts and direct
  extraction from NTFS, ext2/3/4, XFS, FAT32 and exFAT guests; `--headerless` assembly of guests
  whose container header is gone; differencing chains (AVHDX checkpoints, VHD/VMDK/qcow2 backing
  files) merged with a found or given parent; VHDX log replay.
- `repair`: guest recovery from a container whose block table is partly encrypted or overwritten.
- `capacity`: counterfeit-capacity (wrap / discard) detection from an existing image.
- `image`: read raw, split, EWF (E01/Ex01) and AFF4 images; `info`, `verify`, `convert`.
- `pst rebuild` / `pst export`: rebuild PST/OST files (512 B and 4 KiB pages) with a destroyed
  header; `match-attachments` to pair encrypted files with mailbox attachments.
- `shadows`: list and extract NTFS Volume Shadow Copy snapshots.
- `salvage`: recover the intact parts of partly encrypted ZIP/ODF, PDF, PNG, JPEG, SQLite, PST
  and text files.
- File status `intact (older version)`: a file that passes every check while the container
  says newer content may exist that could not be applied (a dirty VHDX log that was lost or not
  replayed). The harness reports such files apart (`older_version_labelled` /
  `older_version_unlabelled`).
- Optional extras: `[fast]` (numpy) and `[native]` (the `amanecer-native` compiled kernels,
  PyO3 0.29, wheels for CPython 3.10-3.14).
- Headerless recovery models containers written front to back (only blocks holding allocated
  guest clusters, in virtual order) and tries the formats' default block sizes, keeping the
  assembly the guest's anchors agree with best; it honours VHD sector bitmaps between blocks.
- A dynamic VHD whose footer copy at offset 0 is damaged is found from its dynamic header and
  rebuilt with the end-of-file footer.
- qcow2 internal snapshots (`--snapshot ID|NAME|all`, each its own guest) and encrypted qcow2
  (legacy AES and LUKS) with `--passphrase-file`; VMDK descriptor sets (monolithic and split flat,
  split sparse, vmfs / vmfsThin); VHDX repair beyond the block table.
- `undelete` (and `recover --deleted`): deleted files from NTFS, ext2/3/4 (with the jbd2 journal),
  XFS (with the metadata log), FAT32 and exFAT, judged against the current allocation.
- `carve` (and `recover --carve`): signature carving of unallocated space with structure-walking
  validators and bifragment gap carving; `--engine photorec` runs an installed PhotoRec and re-checks
  what it writes.
- `salvage`: members whose ZIP name was damaged are not counted intact; lost PDF pages are
  written as marked placeholders. `pst rebuild` infers node entries when no node B-tree page is left.
- ext2/3/4 indirect maps stop at the inode's file size and visit each indirect block at most once.
  Headerless ext recovery marks guessed placements unconfirmed when the guest metadata has no
  checksums and the container block size is unknown.
- Every command that writes an output folder, `salvage` included, refuses a non-empty one.
- The run manifest records `undelete` and `carve` outputs and an `--unlock` (scheme, key type, key
  source; never the key), and is written after output safety, so it hashes the final files
  (including `output-safety.json`) and takes their file mode.

### Notes
- Requires Python 3.10 or newer; no required dependencies.
- Inputs are only read, never written. Outputs go under the output path given.
- Known limitation: when the container header itself is lost (headerless recovery), amanecer
  cannot know that a VHDX log held newer content, and an older version of a file is reported
  plain `intact`.
