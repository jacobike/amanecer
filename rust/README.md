# amanecer 0.2 Rust preview

The workspace builds the standalone `amanecer` CLI, a Python extension named
`amanecer_engine`, and a C library with [a public header](crates/amanecer-capi/include/amanecer.h).
Installing the preview with pip places the standalone Rust binary on your PATH
as `amanecer`. Run `python -m amanecer` for the Python reference.
[Installation guide](../docs/install.md) · [Release checks](RELEASE.md)

The Rust workspace pins Rust 1.100.1. Run the commands from the repository root
with that toolchain and Python 3.10 or newer for the oracle. Building the
default CLI from source also requires a C compiler for bundled SQLite.

```sh
cargo build --manifest-path rust/Cargo.toml --locked --workspace --bins --examples
rust/target/debug/amanecer image info tests/fixtures/fx.E01 --json
rust/target/debug/amanecer image verify tests/fixtures/fx.E01 --json
rust/target/debug/amanecer image convert tests/fixtures/fx.E01 output.raw --json
rust/target/debug/amanecer undelete ntfs.img --output recovered --json
rust/target/debug/amanecer capacity ntfs.img --json
rust/target/debug/amanecer scan host.raw --format vhd --json
rust/target/debug/amanecer recover host.raw --format vdi --no-headerless -o recovered --json
rust/target/debug/amanecer shadows list ntfs.img --json
rust/target/debug/amanecer shadows extract ntfs.img --index 0 -o recovered --json
rust/target/debug/amanecer pst rebuild damaged.pst rebuilt.pst --json
rust/target/debug/amanecer salvage damaged.jpg -o recovered --json
rust/target/debug/amanecer probe tests/fixtures/fx.E01 --quick --json
rust/target/debug/amanecer verify-output path/to/amanecer-run.json --json
rust/target/debug/amanecer tools list --format fs/ntfs --json
rust/target/debug/amanecer tools check autopsy qemu-img --json
rust/target/debug/amanecer capabilities --image tests/fixtures/fx.E01 --json
rust/target/debug/amanecer adapter list --json
rust/target/debug/amanecer adapter check qemu-img --json
rust/target/debug/amanecer adapter run qemu-img info disk.qcow2 adapter-output --json
rust/target/debug/amanecer evidence register tests/fixtures/fx.E01 --case case --json
rust/target/debug/amanecer call image.info '{"image":"tests/fixtures/fx.E01"}' --case case --json
rust/target/debug/amanecer replay case/amanecer-steps.jsonl --into replayed --json
rust/target/debug/amanecer mcp --case case
python oracle/run.py
```

The C and Python bindings accept the same JSON request. For example,
`{"op":"image.info","params":{"image":"tests/fixtures/fx.E01"}}` returns the operation
result as JSON. Build the C library with `cargo build --manifest-path rust/Cargo.toml
--locked -p amanecer-capi`. Build the Python wheel from the checkout with
`maturin build --manifest-path rust/crates/amanecer-py/Cargo.toml --locked`.
For `probe`, `scan`, `capacity`, `image.info`, `image.verify`, and `shadows.list`, pass a new file path in
`params.log` to record a manifest. The response includes its path and
deterministic digest. These operations accept the CLI's hashing options
and use `key_file` for noninteractive unlocks.

For operations that produce recovered files, pass a top-level `case` directory
or set `AMANECER_CASE`. For example,
`{"op":"image.convert","case":"case","params":{"image":"disk.E01","output":"disk.raw"}}`
checks approvals, reserves the run manifest and appends the outcome to the case
step log. A response with `result.status` equal to `approval_required` includes
the step ID for a person to approve at a terminal before retrying. To obtain the
step record in the response, use `run` with the step JSON string in `params.step`
and the case directory in `params.case`. The bindings execute synchronous steps
in the host process. The native CLI worker provides background jobs and deadlines.
Poll a CLI-launched job from either binding with
`{"op":"job.status","params":{"case":"case","job_id":"j-…"}}`, using the job ID
returned by the CLI.

## Coverage

The standalone binary has verified entry points for all 34 operation schemas.
The coverage below describes the supported options and formats for those
commands, plus the Rust components used by the Python distribution.

- The preview opens regular raw files, numeric and alphabetic split raw images,
  EWF/Ex01, AFF4 image streams and sparse maps, standalone VDI, fixed and dynamic VHD,
  and VHD/VHDX child disks with sector bitmaps. It replays valid VHDX logs over a
  read-only view of the disk. It opens monolithic sparse or stream-optimized VMDK,
  VMDK descriptors with supported sibling extents, and standalone qcow2 with deflate
  or Zstandard compression and extended L2 tables.
  qcow2 inputs with snapshots expose the active disk by default and report the
  available snapshots. The Rust I/O API can select a saved state by ID or name
  and compose a chain from explicitly supplied parents, including inherited,
  stored and explicit-zero subclusters. Disk reads use only the selected input
  and the parents supplied by the caller.
  The same I/O library composes explicitly supplied VHD, VHDX and VDI
  differencing chains. It checks the recorded parent identifiers and size,
  uses sector bitmaps for partial VHD and VHDX blocks, and distinguishes
  inherited data from explicit zeros.
  VMDK chains support monolithic sparse disks and descriptor sets with
  supported sibling extents. The reader validates the supplied parent's CID
  and size, and uses the guest offset of each extent when inheriting grains.
- `probe` reports container anchors and identifies 512-byte-sector MBR/GPT layouts, supported filesystem
  signatures, and BitLocker/LUKS headers. `image convert` writes sparse raw images and
  v1 run manifests, with exclusive output creation and hash verification in either
  implementation.
- Standalone `scan` finds VHDX, VHD, VMDK, qcow2 and VDI anchors. It supports
  automatic scanning, per-format selectors and optional manifests. The oracle
  covers synthetic and QEMU-generated images.
- Standalone `recover` supports verified paths for VDI, VHD, VHDX, VMDK and
  qcow2. VDI coverage includes NTFS host allocation, runlists, supplied and
  same-host parents, and deleted files in VSS views. VHDX coverage includes log
  replay, sector bitmaps and checkpoint chains. VHD coverage includes fixed,
  dynamic and fragmented disks, with supplied and same-host parent chains.
  All five container families can recover deleted containers through NTFS
  shadow copies. The QCOW2 tests cover a historical copy alongside a current
  backing chain and extracted NTFS guest files. The VMDK tests cover hosted
  sparse, stream-optimized, and descriptor-backed sparse layouts.
  VMDK coverage includes fragmented monolithic sparse and stream disks,
  descriptor-backed split disks, and supplied or same-host parents.
  Stream-optimized chains include supplied stream parents, mixed grain sizes,
  and explicit zero grains. Carved streams can recover validated grains when
  both the grain tables and end marker are erased. Recovery can join a split
  grain using its compression checksum and resume after a damaged payload
  when its surviving marker locates the next verified grain in the same host
  extent. The report identifies the missing range and flags approximate file
  offsets. Missing child data stays unavailable in the merged view.
  QCOW2 recovery supports saved snapshots,
  supplied backing files, compressed clusters and AES or LUKS1 passphrases,
  with NTFS file listing, extraction, undelete and carving. Active qcow2 disks
  use native fragment placement for plain, deflate, Zstandard, legacy AES and
  LUKS1 data. The oracle covers split L2 tables, NTFS runlists and free-space
  evidence, compressed streams split across host extents, and plain qcow2 on ReFS.
  The encrypted fixtures cover legacy AES on raw and NTFS hosts and a
  QEMU-generated LUKS1 disk fragmented across a raw host. An NTFS runlist
  fixture covers a LUKS1 key slot split between physical host extents. The
  free-space oracle also tests a split key slot whose placement is corroborated
  by filesystem allocation data and QCOW2 tables.
  QCOW2 backing-chain recovery uses recovered fragment maps and can reassemble
  a child using NTFS metadata inherited from its parent. The oracle covers a
  fragmented same-host parent and a fragmented child with a supplied parent.
  Supplied VDI, VHD, VHDX, and VMDK backing chains preserve explicit zeros and
  missing sectors and are checked against Python for bytes, verdicts, and
  manifests. VMDK descriptor sets also record sibling extents in provenance.
  Default QCOW2 recovery considers backing candidates from all enabled formats
  in the same acquisition. The oracle checks inherited NTFS files, rejection of
  ambiguous same-size candidates, and isolation when selecting QCOW2 alone.
  Both implementations recognize a verified stream VMDK footer as part of
  the same disk. Two independent streams with identical geometry and CID
  remain separate candidates and make the QCOW2 parent ambiguous.
  Snapshot recovery can use a relocated directory and saved L1 tables on an
  NTFS host. If a saved L1 table ends early, recovery preserves the declared
  virtual size and leaves the uncovered range unallocated. If two entries
  point to the same L2 table, recovery uses its first mapping. The oracle
  compares the active and saved views to known bytes.
  The shared placement engine uses FAT32 and exFAT boot, directory, and file
  evidence. QCOW2 oracles verify whole-disk FAT32, MBR-partitioned exFAT,
  fragmented placement, live and deleted extraction, and free-space carving.
  The ext2/3/4 oracle covers a fragmented ext4 disk, checksummed extent
  trees, hard links, inline data, and live and deleted extraction.
  The XFS v4/v5 oracle covers a fragmented v5 disk, BMAP trees, sparse and
  resident files, hard links, and live and deleted extraction.
  Automatic selection can recover multiple formats on the same host. VDI, VHD,
  VHDX and VMDK use NTFS or ReFS host metadata when available. Headerless
  recovery can find NTFS, FAT32, exFAT, ext2/3/4, and XFS volumes directly in a
  host image. The oracles cover partitioned and fragmented guests, and dense
  placements on NTFS and XFS. XFS secondary seeds use numbered provenance for
  allocation groups 1–8. ext backup superblocks use numbered provenance for
  common sparse-super groups. Other groups use a generic label.
  Standalone `repair` handles VHDX with readable metadata and an NTFS guest,
  including independently recoverable missing BAT slots. It can also recover a
  guest after container metadata loss and rebuild missing VHDX metadata and
  region tables when the BAT survives. For recognized VHDX with an unusable BAT,
  verified guest metadata can rebuild payload locations when the BAT location
  is known. If the BAT location is lost, repair can still write the guest.
  Differencing repair matches Python's child-only payload view and preserves
  the sector bitmaps and an existing parent locator when rebuilding the file.
  If the locator is lost, repair records that loss in the report and rebuilds the
  child with the differencing flag set.
- Standalone `carve` covers all 34 signature families. The oracle covers verified
  fragment joins, NTFS allocation scopes and the PhotoRec interface with a
  substitute executable. A Linux ARM64 smoke test using Debian PhotoRec 7.1
  recovered the same byte-exact PNG under both CLIs.
- The differential harness compares media bytes, `image info` and `image verify` against
  the Python reference. It also checks valid and changed output files and directories
  against v1 manifests.
  The command comparison normalizes the implementation version.
- The [Python tool catalogue, MCP server, and UTCP manual](../docs/interfaces.md) are
  available through the Python interface. The Rust CLI embeds the catalogue index
  at build time. `tools list` uses the same filters as the Python CLI and `tools check`
  reports both installed adapters and catalogue entries without an adapter manifest.
  `capabilities` can narrow the same product catalogue to layers detected in an image.
  The local oracle runs on each push and PR in the Rust CI workflow.
- The same UTCP manual can call the native binary for `image.info`, `image.verify`,
  quick `probe`, `verify-output`, `capacity`, `shadows.list`, `tools.list`, `tools.check`, `capabilities`, `evidence.register`, `adapter.list`
  and `adapter.check`. The Rust `call` command records
  evidence steps in the v1 case log with manifests. Native `replay` checks the
  chain before rerunning steps and compares input and output hashes. It redirects
  writes into the replay directory and checks approvals again. The native MCP stdio server exposes
  those operations using the generated schemas and supports legacy initialization,
  revision 2026-07-28 discovery and result paging. MCP defaults to read-only.
  With `--allow-writes`, supported native operations use terminal approval, job
  tracking and case logs. Python and Rust approval records interoperate.
  Native UTCP calls support planning, background runs and status polling.
- Evidence IDs use the same `evidence.json` format as Python. Both implementations
  can reuse each other's IDs and reject stale files. Rust serializes its own
  concurrent registrations. The adapter inventory uses the same adapter manifests.
  The native adapter check reports versions, binary hashes, pin status, and local
  sandbox availability. Native `adapter run` uses the bundled manifests, enforces
  binary pins on the host and in immutable container images, and writes adapter
  results, the output-safety report, and the v1 run manifest. The differential
  oracle covers all manifest operations with a simulated container engine and
  ten live operations across six pinned adapters on Linux ARM64.
- When running `python -m amanecer` with the `amanecer-engine` wheel installed,
  `AMANECER_IMPL=rust` selects
  Rust for NTFS MFT lookup, allocation-bitmap validation, live file listing,
  and deleted-file discovery from MFT records and directory index slack.
  `oracle/ntfs_mft.py` compares reports, verdicts, recovered bytes and run
  manifests through the Python `undelete` and `recover` commands.
- The standalone Rust `undelete` handles NTFS, FAT32, exFAT, ext2/3/4, XFS and ReFS 3.x volumes. It
  writes recovery CSVs, inventory, recovered files, the output-safety report
  and a v1 manifest. The oracle covers whole-disk and partitioned NTFS fixtures,
  FAT32 long names and backup FATs, exFAT contiguous and fragmented files,
  ext inode tables, directory slack, orphaned indirect blocks, journal copies,
  and XFS v4/v5 log records, freed-inode extents, directory free space and allocation.
  XFS can reconstruct a cleared inode's file size for common images, media,
  documents including XML, executables, certificates and archives.
  For cleared XML sizes, the validator also accepts undeclared prefixes according
  to XML's literal-name rules.
  ReFS recovers files from older directory pages using checkpoint and container metadata.
  The oracle covers 4 KiB and 64 KiB synthetic volumes, GPT discovery, damaged
  allocation bitmaps, reallocated clusters and missing checkpoints.
- With the engine wheel and `AMANECER_IMPL=rust`, the Python `recover` command uses
  Rust ReFS host metadata for the free-space map, live-file checks and runlist
  hints at the file header or fixed-VHD footer. It falls back to the Python
  parser when the engine is unavailable or cannot read the metadata.
- The same setting uses a Rust guest map for recovery reads, including
  partly present blocks, inherited data, explicit zeros, and compressed
  clusters. Rust decodes deflate, Zstandard and VMDK zlib grains for guest
  reads and placement checks. The oracle exercises `recover --parent`,
  `recover --snapshot`, and compressed qcow2 recovery.
- With the engine wheel and a supplied passphrase, qcow2 recovery uses Rust
  for legacy AES and supported LUKS1 sector decryption, including the LUKS
  stripe merge for SHA-1 and SHA-2. The Python CLI handles passphrase
  entry, LUKS header parsing, key derivation, and key-slot selection.
  Read-only volume unlock for LUKS1/2 and BitLocker is available to `image info`,
  `image verify`, `image convert`, `probe`, `scan`, `recover`, `undelete`,
  `carve`, `capacity` and `shadows`. Input hashes cover ciphertext. The oracle checks credential variants, wrong-key failures and
  plaintext bytes on synthetic media.
- The standalone Rust CLI lists VSS snapshots and extracts either the selected
  volume or a whole-disk view. The wheel shares the same parser and overlay
  reader with Python `recover --snapshot`. The oracle compares listings,
  extracted bytes and manifests, and recovers a deleted VDI guest that exists
  only in a shadow.
- The Rust engine handles JPEG, PNG and text salvage, ZIP member discovery and
  CRC checks, SQLite page and record parsing, and PDF object and stream
  validation. Python handles command orchestration, PNG and ZIP output, SQLite
  database output, and PDF page-tree reconstruction and serialization.
  Standalone `salvage` identifies and recovers JPEG, PNG, text, ZIP-based
  archives, SQLite databases, PDFs and PST/OST, including mixed recursive input
  folders. Its automatic mode reports unknown-format damage and tests
  footer-declared damage in JPEG and unknown inputs. The stock-compatible Rust
  DEFLATE encoder matches the Python reference's PNG and ZIP output bytes and
  preserves the compressed-size test used by VHDX repair.
- Standalone `capacity` uses NTFS or ReFS allocation metadata when available.
  The wheel shares the sampling detector with the Python `capacity` and
  `recover --capacity auto` commands. The oracle compares verdicts, evidence,
  and manifests for wraparound, discard, ambiguous tails and genuine images.
  Standalone `recover` applies detected and explicitly configured capacity limits,
  with known-answer fixtures for VDI, VHD, VHDX, sparse VMDK and plain qcow2. The acquisition
  itself remains the manifest input, including bytes outside the mapped view.
- The Rust PST/OST reader implements Unicode page and block indexes,
  block decoding and decompression, subnodes, properties, recipient tables,
  and compressed RTF. The Python export command uses these readers
  when the wheel is selected. Standalone `pst rebuild` scans candidate pages and
  blocks, infers surviving nodes, and writes replacement indexes and headers.
  The oracle compares rebuilt archives, reports and manifests for 512-byte and
  4 KiB page layouts. Standalone `pst export` writes messages, attachments,
  decoded RTF and the CSV index. `match-attachments` accepts supported PST/OST,
  exported attachment trees and directories.
- The same setting selects Rust for LZNT1 decoding, PNG and supported ZIP checksum
  checks, file signatures and verdicts, deleted-file allocation accounting,
  evidence path sanitization, sparse extraction, recovery CSVs and deleted-file
  inventory JSON. Python handles the recovery commands, output reservation,
  guest placement accounting, extraction JSON and manifests. The reference code
  handles unsupported native inputs. `oracle/recovered_content.py` checks and
  measures these paths.

See the [benchmarks](../research/rust-preview-benchmarks.md) for the Python
baseline, the optimized Rust build and the timed workloads.

## Remaining for 0.2

| Area | Remaining work |
| --- | --- |
| Disk formats | Additional VMDK variants, unlock options across image commands, and broader malformed-media parity. |
| Recovery | VMware COWD and SEsparse extent formats, damaged qcow2 snapshot layouts, split LUKS1 key material without corroborating placement evidence, guest extraction and counterfeit-capacity parity beyond tested cases, broader headerless placement, a container whose header was overwritten but whose host record survives (a Windows-made Dev Drive case), deleted ReFS files named only in the ReFS log, and public evidence corpus parity. The [synthetic matrix](../research/validation.md#python-reference-and-rust-on-the-matrix) matches. |
| Orchestration | Full CLI and client parity across modes and differential manifest coverage on the complete corpus. |
| Catalogue | Live adapter conformance on the remaining platform and tool combinations, and selected upstream integrations with licence review. |
| Validation and release | The full [differential oracle and retirement gate](../docs/design/0.2-architecture.md#4-the-differential-oracle), captures from VMware hosts and from more than one Hyper-V host and Windows build ([capture procedure](../docs/testing-hyper-v.md)), a run of the `x86_64-pc-windows-msvc` executable, and the remaining [release checks](RELEASE.md). One Hyper-V host, Windows 11 ReFS hosts and one shadow-copy host are measured ([results](../research/validation.md#disks-written-by-windows)). |
