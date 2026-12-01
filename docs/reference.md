# amanecer reference

The full description of every command, output and limit. For a short introduction see the
[README](../README.md).

```
                                     |
                    \                |                /
          `-.         \              |              /         .-'
              `-._      \                         /      _.-'
                  `-.       _.-----------._       .-'
   --  ---  ----        .-''               ''-.        ----  ---  --
 ______________________/_______________________\______________________
        -       --       ---    =========    ---       --       -
    -        --        ---     ===========     ---        --        -
 -         --         ---     =============     ---         --         -
 ~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-._.-~-
                  |_|
                 /___\                                              __
                /_____\                                            /#/
       .       /_______\                                          /#/
              /_________\                                        /#/
             /___________\                                      /#/
   .        /_____________\                       _____________/#/
           /_______________\                     /############/
          /_________________\      .---.        /############/
         /___________________\    /_____\       /\           /\
   .    /_____________________\      |  /      /  \         /  \
       /_______________________\  .--|-/-.     /    \       /    \
      /_________________________\(        )   /      \     /      \
     /___________________________\'------'  /        \   /        \
```

**A**llocation **M**apping **A**nd **N**ested **E**xtraction for **C**ontainer & **E**xtent **R**ecovery.

amanecer recovers data that sits *inside a container that is itself damaged or deleted*.

| Command | Problem | What it does |
|---|---|---|
| `amanecer recover` | A **deleted virtual disk** (VHDX, VHD dynamic or fixed, VMDK sparse or stream-optimized, also inside an OVA, VMDK descriptor sets with flat or split extents, qcow2 v2/v3 including internal snapshots and AES/LUKS encryption with your key, VDI), possibly fragmented; also **checkpoint / differencing chains** (AVHDX, VHD differencing, VMDK delta, qcow2 backing files), lying in a host disk's free space | Finds the container, reads the guest's file system (NTFS, ext2/3/4, XFS, FAT12/16/32 or exFAT) through the container's block table, and uses the guest's own structures as *anchors* to work out where every other piece lies on the host. It writes the rebuilt container, a raw guest disk and per-file verdicts, and optionally the guest files themselves. |
| `amanecer recover` (headerless) | The same, but the container's **headers and block table were overwritten** after deletion | Finds the guest's NTFS boot sector and MFT, ext2/3/4 or XFS superblocks, or FAT12/16/32 or exFAT boot sector and FAT in free space and places the guest disk's own ranges by its anchors, with no container map. It infers the block size and writes a raw guest disk and per-file verdicts. Runs when no container is found, or with `--headerless`. |
| `amanecer repair` | A container file that is **present but partly encrypted** (head, stripes, spread chunks) or whose VHDX headers, region tables or metadata are damaged | Checks every header, region table and block-table entry, treats entries that fail as unknown, places those blocks by guest anchors and slot continuity, and verifies files by their own CRCs. `--write-container` writes a repaired `.vhdx` with the lost structures rebuilt from surviving copies or inferred, which passes `qemu-img check`. |
| `amanecer capacity` / `recover --capacity` | An image of a **counterfeit ("fake capacity") drive** | Works out from the image alone (no device needed) the real capacity, and whether the drive *discards* or *wraps* writes past it. Recovery then treats discarded ranges as unknown, and reads wrapped ranges modulo the real capacity at every alias. |
| `amanecer pst rebuild` | An Outlook **PST/OST whose header or index is destroyed**, for example partly encrypted or partly overwritten | Finds every surviving data block and B-tree page by its CRC and its ID signature, rebuilds both index trees, and writes a new header. The result opens in standard readers again. If no node B-tree page survives, it infers the nodes from the data blocks and labels each as inferred. |
| `amanecer salvage` | Files **encrypted only in some regions**: the head, stripes, spread chunks, growing gaps, ... | Finds the damage from each format's own checks and from randomness. It keeps every verified part: ZIP/OOXML/ODF members by CRC, PDF objects, PNG chunks, the JPEG scan, SQLite pages, PST blocks, text. It writes new, valid files and a report of what survived. For SQLite it also lists deleted rows and older versions of updated rows from freeblocks, free pages, the rollback journal and the WAL (`NAME.recovered-rows.json` and `.csv`). `--identify` names the catalogued layout a file fits. |
| `amanecer shadows` | Older states of an NTFS volume kept in **Volume Shadow Copies** | Lists the snapshots and extracts each one as an image. `recover` also searches them for an older, intact copy of a deleted container, or for its MFT record. |
| `amanecer image` | **Forensic images**: E01/Ex01, AFF4, split raw, and VMDK/VHD/VHDX/qcow2/VDI used as the input disk | Every command reads these formats directly. `image verify` recomputes the stored MD5/SHA-1 and compares them. |
| `amanecer pst export` | A PST/OST whose **folder tables are lost**, so readers show empty folders | Reads every message straight from the node table: headers, recipients, plain, HTML and RTF bodies (HTML recovered from encapsulated RTF), attachments and embedded messages. |
| `amanecer match-attachments` | Files **encrypted by ransomware** (renamed, with a trailer appended) whose originals were once sent or received by e-mail | Finds, for each encrypted file, an attachment with the original name and the exact size before encryption (encrypted size minus the trailer, which it can infer), and restores it. Reports how good each match is. |

Both `pst` commands handle 512-byte-page files and the 4 KiB-page format of Outlook 2013 and later, including its zlib-compressed blocks.

It never writes to its input. Everything it produces goes to the output path you give it.

## Why this exists

[research/part1-writeup.md](../research/part1-writeup.md) has the feature matrices of prior tools, both open source and commercial, with sources. In short:
- **Deleted, fragmented virtual disk → guest files.** No tool found documents a method for this on an NTFS host. A recovery service has described a block-scoring method for VMFS hosts. Commercial suites' own manuals say they recover only un-fragmented files. In an offline trial, two of them recovered 0 of 40 guest files correctly from an image on which amanecer recovers 70 of 70.
- **Fake-capacity drives from an image.** f3probe tells wrap from discard on a *live* device by writing to it. Nothing found works from an existing image, or that says which files survived.
- **PST/OST with a destroyed header.** Every open-source reader checked, including libpff, libpst and Microsoft's outlook-pst, refuses such a file. Commercial repairers claim support without documenting a method.

## Install

The 0.2 preview installs the standalone Rust binary as `amanecer`. The same package
includes the Python reference, which runs with `python -m amanecer`.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/amanecer --help
.venv/bin/python -m amanecer --help
```

Use Python 3.10 or later for pip. Installing from source builds the binary with the
pinned Rust toolchain and a C toolchain for native dependencies. A wheel built
for your platform contains the binary. The install guide covers Linux, macOS
and Windows. [Installation guide](install.md)

The 0.2 release is a preview while stable release checks are open.
[Rust preview](../rust/README.md) · [Release checks](../rust/RELEASE.md)

### Optional acceleration for the Python reference

`native/` is a small Rust extension (PyO3, built with [maturin](https://www.maturin.rs/)) that
takes over the byte-scanning loops: CRC-32C, the PST/OST block-trailer scan, signature search in the
image, VHDX BAT scoring, the ciphertext and text-damage window tests, and Snappy/LZ4 block decoding.
Every kernel has a pure-Python version with the same output, and
the tests compare the two. With it, `recover` on a 2.7 GB synthetic host image ran 1.6 to 3 times
faster, with byte-identical outputs, and the individual scans 3 to 400 times faster
([numbers](architecture.md#compiled-kernels)).

```
.venv/bin/pip install ./native          # from a checkout; needs a Rust toolchain (rustup.rs)
.venv/bin/pip install amanecer_native-0.2.0a1-cp312-cp312-manylinux_2_28_x86_64.whl   # or a prebuilt wheel
AMANECER_IMPL=python AMANECER_NATIVE=0 .venv/bin/python -m amanecer ...  # pure-Python reference
```

The extension is a separate distribution, `amanecer-native` (the `[native]` extra names it, once it
is on an index). To build wheels, `cd native && maturin build --release --locked` (wheels land in
`native/target/wheels/`); the CI workflow builds manylinux and macOS wheels for CPython 3.10-3.14. Crate licences: [native/THIRD-PARTY.md](../native/THIRD-PARTY.md).

## Use

```
amanecer scan disk.img                        # list VHDX / VHD / VMDK / qcow2 / VDI headers found
amanecer recover disk.img -o out/ --extract   # rebuild every container found, extract guest files
amanecer recover disk.img -o out/ --format vmdk
amanecer recover disk.img -o out/ --snapshot all          # qcow2: every internal snapshot as its own guest
amanecer recover disk.img -o out/ --passphrase-file key   # encrypted qcow2
amanecer recover disk.img -o out/ --parent base.vhdx   # a checkpoint whose parent you still have
amanecer recover disk.img -o out/ --headerless --extract   # also assemble guests with no container header
amanecer repair encrypted.vhdx -o out/ --extract           # container partly encrypted in place
amanecer capacity usb.img                     # test an image for counterfeit capacity
amanecer recover usb.img -o out/ --capacity wrap:32G
amanecer pst rebuild damaged.pst rebuilt.pst  # then open rebuilt.pst with any reader,
amanecer pst export rebuilt.pst mail/         # or export from the node table directly
amanecer match-attachments encrypted/ rebuilt.pst -o restored/   # or a `pst export` folder as the source
amanecer recover case.E01 -o out/             # any command takes E01/Ex01, AFF4, disk.001 or a .vhdx
amanecer image verify case.E01                # recompute the stored hashes and compare
amanecer shadows list disk.img                # Volume Shadow Copies; `shadows extract IMAGE -o snaps/`
amanecer salvage damaged/ -o salvaged/        # partly encrypted files -> new files + salvage-report.json
amanecer salvage --identify damaged/ -o rep/  # which catalogued layout each file fits
amanecer recover disk.img -o out/ --unlock auto --key-type recovery-password --key-file rp.txt
                                              # BitLocker / LUKS with your key
amanecer recover disk.img -o out/ --extract --scan --quarantine-archive --strict
amanecer undelete disk.img -o del/            # deleted files: NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT
amanecer carve disk.img -o carved/            # signature carving of unallocated space (--all-space for all)
amanecer recover disk.img -o out/ --deleted --carve   # both, inside every reassembled guest
amanecer verify-output out/                   # recheck every output against out/amanecer-run.json
```

`undelete` writes `deleted.json` (one list of rows per volume, keyed by the volume's byte offset on the image) and `deleted-<offset>.csv` per volume. Each row gives:

- `path`, `size` (null when the file system records none: a name whose inode number was cleared), `status`, `located` and `overwritten` (shares of the size), `checks_failed`, `source` (the evidence: `mft`, `i30-slack`, `inode`, `journal`, `dirent`, `log`, `indirect-block`, `refs-older-page`), `id` (`mft:N`, `inode:N`, `cluster:N`, ...), `assumed` and `notes`;
- `block_size` and `extents`: the file's ranges in file order, each with `file_offset`, `length`, `volume_offset` (bytes from the start of the volume) and `first_block`/`block_count` in the unit TSK's `istat` reports: a sector on FAT32 and exFAT, a block on ext2/3/4 and XFS (XFS blocks counted linearly from the volume start, not as AG-encoded numbers), a cluster on NTFS and ReFS. A range with no recorded location has null placement fields. Resident content (NTFS, ext4 inline data) has no extents;
- `times`: one entry per timestamp the file system records for the file, each with `source` (`$STANDARD_INFORMATION`, `$FILE_NAME`, `inode`, `directory entry`), `field` (`created`, `modified`, `changed` for a metadata change, `accessed`, `deleted`), `value` (ISO 8601; ending in `Z` in UTC, without a zone where the file system records local time without an offset), `zone`, `raw` (the field's on-disk bytes, hex), `resolution`, and `note` saying why `value` is null (not set, not a valid date, outside the years 1-9999, or a field this record does not have). NTFS: the four `$STANDARD_INFORMATION` times, then the four of the `$FILE_NAME` the name comes from (100 ns). ext2/3/4: created (only with large inodes), modified, changed, accessed, deleted, from the inode slot as it is now (1 s, or 1 ns with the extra fields). XFS: created (v5 only), modified, changed, accessed (1 ns, bigtime understood). FAT32: created (10 ms), modified (2 s), accessed (a date), local time with no offset recorded. exFAT: the same three, converted to UTC only where the entry's UTC offset is marked valid. ReFS: none reported.

The CSV has the same rows: `path, size, status, located, overwritten, checks_failed, source, id, placement_assumed, notes, block_size, blocks, extents, created, modified, changed, accessed, deleted`, where `blocks` lists block ranges (`170-171 8195`), `extents` lists `volume_offset:length` pairs (`-:length` for an unlocated range), and each time column holds the value of the first entry for that field (`$STANDARD_INFORMATION` on NTFS).

`undelete` and `carve` use the same statuses as `recover`. A deleted file whose clusters are now allocated again is `partial` or `damaged`, never `intact` unless its own checksums cover every byte. Content stored in the metadata record itself is `intact (resident)` only when that record passed its own whole-record check (the NTFS update sequence in every sector; the ext4 inode checksum) and is not allocated again: a record that fails the check is `damaged` (`record-check`), one that the `$MFT` bitmap marks in use while its own in-use flag is clear is `partial` with all of it overwritten, and ext4 inline data on a volume without inode checksums (or from a journal copy) is `complete (unchecked)`. A carved file is `intact` only when a check over its whole content passed (PNG, ZIP-based, gzip, bzip2, xz, PE checksum); otherwise it is `complete (unchecked)` or `partial`. See [docs/methods.md](methods.md) for the evidence each file system gives, the signature table and the comparisons with TSK, ntfsundelete, extundelete, ext4magic, PhotoRec, foremost and scalpel.

**Encrypted volumes.** BitLocker (recovery password, password, .BEK startup key, FVEK/VMK) and LUKS1/2
(passphrase, key file, volume key) open with a key you supply, read from a file, stdin or a
no-echo prompt, never from the command line, and never logged or written anywhere. Nothing is ever
brute-forced. See [docs/encrypted-volumes.md](encrypted-volumes.md), including how far the
BitLocker support is validated.

**Recovered files are untrusted.** Every output gets mode 0644 (no execute bits; `--read-only-outputs`
for 0444) and is never opened. `OUTPUT/output-safety.json` flags potentially dangerous outputs
(executables, scripts, LNK shortcuts, Office macros, PDF JavaScript). `--scan` runs ClamAV if it is
installed (and says so if it is not); `--quarantine-archive` moves recovered files into a clearly named,
password-less ZIP. See [docs/handling-recovered-files.md](handling-recovered-files.md).

**Same-device check.** Writing recovered data to the disk being recovered can overwrite what is
still recoverable. Each command warns when its output folder is on the same file system as an input
file, or on the same physical disk (any partition) as an input device (`/dev/sdb`, `/dev/rdisk4`; Linux
through `/sys/dev/block`, macOS through `diskutil`, including APFS physical stores); `--strict` refuses
instead.

`match-attachments` writes into the (new or empty) output folder:
- `restored/`: files whose name and pre-encryption size match exactly one attachment content (`name+size`);
- `size-only/`: files renamed beyond recognition, where exactly one attachment content has the right size;
- `ambiguous/`: up to `--max-candidates` candidates per file, where several different contents fit;
- `match-report.csv`: per file the confidence, the candidates and their sources, and how many 4 KiB chunks of the candidate are unchanged at the same offset in the encrypted file (ransomware that encrypts only part of each file leaves the rest as it was, which confirms a match).

Only `name+size` matches with a single candidate are safe to use without checking. A `size-only` match is a guess when many attachments share a size.

`recover` writes, for each container found:

- `recovered.<format>`: the container as rebuilt. Unplaced ranges are zero.
- `guest.raw`: the virtual disk as a raw image, for mounting or for other tools.
- `report.json`: every placed extent, where it came from, how many anchors confirmed or contradicted it, and the file ranges whose placement no evidence fixes.
- `files-<offset>.csv`: per guest file, the share of its bytes that was mapped, stored and unconfirmed, which content checks failed, and a status:
  - `intact` (also `intact (checksums)`, `intact (resident)`);
  - `intact (older version)`: as intact, but a dirty VHDX log could not be applied, so newer content may exist;
  - `complete (unchecked)`;
  - `unconfirmed`;
  - `partial`;
  - `damaged`;
  - `lost`.
- with `--extract`, `files-<offset>/`: the guest files, read directly through amanecer's NTFS, ext2/3/4, XFS, FAT12/16/32 or exFAT parser. This works even when the guest volume is too damaged to mount.
- for a VHDX whose log still held updates: `recovered-replayed.vhdx`, with the log applied; `report.json` says what was replayed (`--no-log-replay` turns this off).

For a differencing disk (checkpoint) whose parent was found, among the containers recovered from the same image (matched by the IDs the formats record) or given with `--parent`, `recover` also writes `chain-<child>/`:
- `guest.raw`: the child merged over its parent chain;
- `chain.json`: the layers, how each was matched, and which blocks came from which layer;
- `files-<offset>.csv` (and with `--extract`, the files) for the merged guest.

`intact` means every byte lies at a confirmed placement **and** a content check that covers the file ran and passed: its start signature and its end marker (both), or its own internal checksums (PNG chunk CRCs, ZIP/DOCX/XLSX member CRCs, checked over the whole file at any size). `intact (checksums)`: some placement is unconfirmed, but the file's own checksums cover every byte and pass. `intact (resident)`: the content is stored inside the file's metadata record itself. `intact (older version)`: the file passes those checks, but the container says newer content may exist that could not be applied (a dirty VHDX log that was lost or not replayed); its bytes are an exact earlier version. In headerless recovery amanecer cannot know a log existed, so such files keep their ordinary status. `complete (unchecked)` means every byte lies at a confirmed placement and no check failed, but no content check covering the file exists for its type (text, opaque data, or only a start signature): the bytes are where the file system says, and nothing confirms what they hold.

Every command refuses an output that is, contains or lies inside one of its inputs (every segment of a split or E01 set included), refuses an output file that already exists, and writes folders only when they are new or empty, so nothing is ever written next to the evidence. Names read from evidence (guest file names, PST folder, subject and attachment names) are sanitised before they become paths.

Exit codes: `0` success; `1` a check failed (`image verify`); `2` usage or input error (missing or unreadable input, output overlapping an input or already existing), reported in one line (`--debug` shows the traceback); `3` the input is empty or nothing was found.

## Using results as evidence

Every command that reads evidence writes a run manifest, `amanecer-run.json`. It goes into the output folder, or next to an output file as `OUTPUT.amanecer-run.json`. A command that prints to stdout only writes one with `--log FILE`. A readable `amanecer-run.txt` goes next to it. The manifest is created exclusively and records:

- the amanecer version, implementation, platform and available build metadata;
- the full command line and the parsed options;
- every input with its type, size and SHA-256 (`--extra-hashes` adds MD5 and SHA-1), plus the hashes an E01/AFF4 stores and whether they were verified (`--verify-stored-hash`);
- every output file with its size and SHA-256;
- warnings, errors and the exit code.

The deterministic part is byte-identical across identical runs; start and end times are kept separately under `timing`. For huge inputs, `--no-hash-inputs` skips the input hashing, and the manifest records that it was skipped. Recovered files also carry SHA-256 in the per-command reports: `files-*.csv` and `files-*-extracted.json` with `--extract`, `salvage-report.json`, `match-report.csv`, and `export-index.csv` for `pst export`.

```
amanecer verify-output out/      # rehash every output; exit 1 if any file was modified, is missing or was added
```

Image the medium first and work on a copy. amanecer never writes to its inputs. See [docs/forensic-use.md](forensic-use.md) for the fields, the statuses, chain-of-custody guidance and the limits.

## Automation: JSON, MCP, UTCP

Every command takes `--json` and then prints one JSON object that matches its schema in `schemas/ops/`. Without `--json` each command prints text. On top of the commands:

```
amanecer probe disk.img                                # layers: format, partitions, encryption, file systems, containers, damage hints
amanecer plan "recover deleted photos" --from disk.img --into out --json > plan.json   # proposed steps; executes nothing
amanecer run plan.json --step-id s-... --case case/    # one step under every invariant, logged in a hash-chained step log
amanecer replay case/amanecer-steps.jsonl --into re/   # re-run the log and compare hashes
amanecer approve s-... --case case/                    # a person at a terminal approves a step that needs a key or a large write
amanecer mcp --case case/                              # MCP server on stdio (revision 2026-07-28), read-only by default
amanecer adapter run sleuthkit list disk.img out/      # an external tool, sandboxed (container or bubblewrap), pinned, parsed
amanecer tools list --tier adapter                     # the capability catalogue; also check, install (prints), stale, refresh
```

`generated/mcp-tools.json` and `generated/utcp-manual.json` (UTCP v1.0, CLI call templates) are generated from the same schemas. Automation clients can't approve steps, can't pass keys except as key files, and see writing tools only when the server is started with `--allow-writes`. See [docs/interfaces.md](interfaces.md).

## How it works

The guest file system inside a container knows where its own metadata must be. amanecer reads what it can, turns that knowledge into checks at known offsets ("anchors"), and uses them to place, verify and bound the rest. [docs/methods.md](methods.md) explains each recovery in full.

## Results on synthetic cases

The [validation report](../research/validation.md) records the full 50-case matrix
and the test limits. Each cell gives byte-exact files recovered / files
recovered with the true mapping on the same medium. An em dash marks an inapplicable variant.
The three realistic cases use generated NTFS hosts aged by file creation, deletion and overwrite.

| Case | Host record present | Record wiped | Discard | Wrap | Headerless |
|---|---:|---:|---:|---:|---:|
| Realistic 1 | 153 / 153 | 144 / 153 | 0 / 0 | 0 / 0 | 141 / 153 |
| Realistic 2, heavy aging | 0 / 0 (header absent) | 0 / 0 (header absent) | 0 / 0 (header absent) | 97 / 0 | 143 / 159 |
| Realistic 3, no decoys | 165 / 165 | 155 / 165 | 0 / 0 (header absent) | 141 / 144 | 161 / 165 |
| AVHDX checkpoint and parent | 92 / 92 | 92 / 92 | 0 / 0 (header absent) | 0 / 67 | — |
| qcow2 with an internal snapshot | 92 / 92 | 92 / 92 | 0 / 0 | 91 / 92 | 77 / 92 |
| qcow2, legacy AES with a supplied key | 80 / 80 | 80 / 80 | 67 / 67 | 78 / 80 | 71 / 80 |
| qcow2, LUKS with a supplied key | 80 / 80 | 80 / 80 | 61 / 61 | 77 / 80 | 80 / 80 |
| ext4 in a VHDX | 1584 / 1584 | 1584 / 1584 | 0 / 0 (header absent) | 0 / 0 (header absent) | 1584 / 1584 |
| exFAT in a VMDK | 1584 / 1584 | 1584 / 1584 | 53 / 53 | 584 / 718 | 421 / 1584 |

The scores count byte-exact extractions. On wrap, the harness writes the container in file
order, so multiple host addresses can compete for one physical slot. On Realistic 2 the wrapped
image preserves metadata at an alias that the true mapping does not use.

### Comparisons

- **Deleted VHDX, Realistic 1.** When the host record survived, amanecer recovered 153 files.
  The three undelete tools and RecuperaBit copied container bytes that yielded the same files
  through amanecer's extractor, though qemu-img could not open the copy. With the record wiped,
  amanecer recovered 144 and PhotoRec carved 109. PhotoRec recovered 51 on discard and 100 on
  wrap, where the container recovery yielded zero. With container metadata overwritten,
  amanecer recovered 141 and PhotoRec recovered 109. [Comparison report](../research/comparison.md)
- **PST.** With every B-tree page zeroed and the data blocks intact, `pst rebuild` recovered
  all 23 attachments in each of three generated mailboxes. readpst, pffexport and plain
  `pst export` recovered zero. [PST results](../research/comparison.md#2-damaged-psts-testsgenpstgenpy)
- **Public DFRWS carving challenges, 2006 and 2007.** amanecer recovered 17 of 32 and 13 of 83
  exact files. PhotoRec recovered 15 and 10, foremost 6 and 3, and scalpel 0 and 0.
  [Carving results](../research/validation.md#public-carving-challenges)
- **Partly encrypted ZIPs with intact heads.** amanecer recovered 170 of 325 members and zip
  -FF recovered 148. For PDFs the harness counts marked placeholders separately from recovered
  content. [Salvage results](../research/comparison.md#3-partly-encrypted-files-amanecer-salvage-against-standard-repairs)

## Limits (read before relying on it)

- **External validation** on containers and volumes written by Windows, VirtualBox, VMware, Ubuntu's image build, FTK Imager, EnCase and a third-party PST writer, against qemu-img, libvhdi, libewf, libvshadow, libpff and TSK, is in [research/validation.md](../research/validation.md#public-datasets). The recovery scenarios there are the project's own.
- **The tests are mostly synthetic.** Most containers are written by qemu-img. One Hyper-V host is measured ([results](../research/validation.md#hyper-v-host)); no VMware host is. The NTFS volumes come from mkntfs and ntfs-3g, not Windows. The "Hyper-V-like" cases imitate a Windows guest (GPT layout, 32 MiB blocks, random block allocation, hidden sectors), but they are an imitation. Six further cases were written by real Windows 11 (diskpart, NTFS, ReFS, Dev Drive, VSS) in a throwaway VM, and five deleted containers on three further Windows-made ReFS hosts (4 KiB and 64 KiB clusters, Dev Drive) check the ReFS support: see [research/validation.md](../research/validation.md#disks-written-by-windows); the images themselves are not in the repository.
- **Wrap mode can trail the oracle.** For example, the wrapping 64 KiB-grain exFAT case recovered 584 of the 718 files the oracle could read. On a wrapping medium a file is `intact` only when a checksum over its whole content holds. Other complete files are `unconfirmed`. [Full matrix](../research/validation.md#synthetic-recovery-matrix)
- **Wrap mode, in general.** A wrapping drive usually overwrites the host's own free-space map, which is the strongest bound on fragment edges.
- **Discard mode** gives only a lower bound on the real capacity.
- **Pieces with no anchors**, such as the middle of a large random-content file, are placed by continuity only. Their edges are reported as unconfirmed.
- **Without the container's metadata** (headerless recovery), only guest anchors place data. Opaque or random-content files and dynamic VHD disks recover poorly, and the inferred block size can be a divisor of the true one. The NTFS guest needs its boot sector and a copy of MFT record 0 in free space. ext needs its primary superblock, XFS needs the AG 0 superblock and AGF, and FAT12/16/32 and exFAT need a boot sector (FAT12/16: one labelled "FAT12" or "FAT16" at offset 54). This worked best for containers stored front to back in blocks of 1 MiB or more. It recovered fewer files with 64 KiB VMDK grains and with blocks in random order. [Full matrix](../research/validation.md#synthetic-recovery-matrix)
- **Repair** handles VHDX block tables. Other formats fall back to headerless assembly of the whole file. Ciphertext is marked by compressibility and byte statistics, which cannot tell it from compressed data. So in a repaired guest, JPEG and other opaque files are `unconfirmed` at best, and only PNG and ZIP-based files can be called intact by their own CRCs. Stripes smaller than about 16 bytes inside non-text binary data are not detected by entropy. Patterns that prepend a header, and so shift the file, are not handled.
- **Linux and FAT guests are tested less.** The ext2/3/4, XFS, FAT32 and exFAT volumes come from mkfs and the Linux kernel (exFAT through exfat-fuse) inside qemu-img containers. FAT12 and FAT16 volumes are built by the tests themselves (`tests/gen/fatgen.py`), not by mkfs. XFS v4 cannot be mounted by the test kernel: it is built by `mkfs.xfs -p` from staged files (so none of its files is fragmented by interleaved appends) and verified through `xfs_db`. Without checksums (ext2/3, XFS v4) the guest's metadata gives mostly weak anchors, so more placements stay `unconfirmed`. A stretch of a guest that holds only text files and no metadata has no specific anchors, so a fragment there that does not start at a host free extent stays unplaced (`ext4-vmdk-overwritten`).
- **Several old copies** of the same container on one host are not tested.
- **Differencing chains** are tested with children written by `tests/gen/diffgen.py` from the specifications (AVHDX, VHD differencing; checked against libvhdi) and by qemu-img (VMDK delta, qcow2 overlay), and with one checkpoint chain written by Hyper-V: 112 of its 120 files come back byte-exact, and the 8 changed after the checkpoint are `unconfirmed` or `damaged` ([results](../research/validation.md#hyper-v-host)). No chain written by VMware is tested. qcow2 overlays record only a file name for their parent, so on a host where the name is lost the parent is matched by virtual size, and only when exactly one candidate fits.
- **VHDX log replay** is tested with logs written by `diffgen.py` (and checked against qemu's own replay). A log written by Hyper-V is not tested.
- **qcow2 snapshots and encryption** are tested with images written by qemu-img and qemu-io (`qemu-img snapshot -c`; `encrypt.format=aes` and `luks` with a synthetic key) and checked against qemu's own reading of them. A snapshot whose table lies in a later fragment is found by searching host free space for a well-formed table; when the active state's own L2 tables lie only in later fragments, the active guest of such an image may still not be readable without a host MFT record (the snapshot guest is). Legacy AES has no key check: a key is accepted when the first stored clusters decrypt to a zero run or a boot or partition signature.
- **VMDK descriptor sets** are tested with qemu-img's extents, split into three extents by `tests/gen/vmdkset.py` (real twoGbMaxExtent sets split at 2 GiB) and read back by qemu-img, not with files written by VMware. Split sparse extents of equal size are ordered by host MFT names; without them, by trying each assignment (at most 24, so at most 4 equal-size extents are ordered this way). The descriptor is found in its (deleted) resident MFT record; a set whose descriptor is gone is not reassembled as a set (its sparse extents are still recovered one by one).
- **VHDX structure rebuild** is tested by overwriting each structure (file identifier, one or both headers, one or both region tables, the metadata table or the whole metadata region, and all of them together) on qemu-img files. The parent locator of a differencing VHDX cannot be inferred; when the BAT is damaged too, the repaired copy holds only the BAT entries recovered as whole slots, so it may not mount even when the files extract.
- **Not handled:**
  - qcow2 external data files; encryption other than legacy AES and LUKS1 (LUKS2, other ciphers than AES);
  - VMDK VMFSSPARSE (COWD) and SEsparse extents, raw device maps, and descriptor sets passed as `--parent` from a set whose files are not next to the descriptor;
  - qcow2 extended-L2 subclusters flagged "reads as zeros" inside a partly allocated cluster (they fall through to the backing file);
  - guest file systems other than NTFS, ext2/3/4, XFS, FAT12/16/32 and exFAT;
  - ReFS before 3.x, ReFS checksums and log. A synthetic test covers deleted VHDX files whose metadata lies beyond the first extent, and a Windows-made 64 KiB-cluster ReFS host checks the same path (see [research/validation.md](../research/validation.md#refs-hosts-third-capture-python-and-rust));
  - BitLocker on Windows Vista volumes, TPM-only protectors, and LUKS with non-AES ciphers or detached headers;
  - VeraCrypt / TrueCrypt.
- **BitLocker** is validated against dislocker and libbde on volumes written by the project's own writer from the libbde documentation, and on two volumes written by Windows 11 (XTS-AES 128 and AES-CBC 256; recovery password, .BEK and password; 40/40 files each, see [research/validation.md](../research/validation.md#bitlocker-volumes-written-by-windows)), not on Vista-era or TPM-protected volumes ([docs/encrypted-volumes.md](encrypted-volumes.md)).
- **Shadow copies** are tested with synthetic fixtures that exercise forwarder and overlay descriptors, and on one Windows 11 store created with `vssadmin` and WMI, where the result matches libvshadow. [Results](../research/validation.md#disks-written-by-windows)
- **Forensic images:** tested on files written by libewf, pyaff4 and qemu-img, not by commercial acquisition software. Encrypted EWF2 and AFF4 logical images are not supported.
- **Salvage:**
  - tested on generated files, with the catalogued patterns scaled down to test sizes;
  - JPEG has no checksum, so where its scan is cut is a probabilistic choice;
  - SQLite pages full of high-entropy BLOBs are rejected as if they were encrypted;
  - the offsets of the fields in Medusa's footer are inferred from the file, not read from the paper's figure.
- **PST:**
  - Unicode formats only (512-byte and 4 KiB pages); not the 32-bit ANSI format.
  - The 4 KiB-page format is not in [MS-PST]. It follows libpff's documentation of it. The test files come from the project's own writer (`tests/gen/pstgen.py`), not from Outlook. `tests/compare/libpff4k.py` checks them, and the rebuilt files, against libpff; that is one independent reader, not Outlook.
  - Whether Outlook compresses the leaf blocks of data trees is not known. amanecer reads them either way. libpff 20180714 does not; it exports such attachments empty.
- **undelete:**
  - after a kernel delete, ext4 and XFS files come back only while the journal or log still holds their old inode, which a busy volume overwrites within minutes;
  - deleted FAT12/16/32 and exFAT files without a surviving chain are assumed contiguous (flagged), so a fragmented one comes out wrong after its first fragment;
  - tested on volumes made and deleted by the Linux kernel and ntfs-3g, not by Windows.
- **carve:**
  - about 200 MB/s on the 256 MB test image ([measurement](methods.md#signature-carving-carve-recover---carve)); the Python reference manages about 25 MB/s;
  - three or four fragments only for PNG, ZIP, FLV and JPEG, in on-disk order; two for PDF, QuickTime and MP4; none for MP3, MPEG, AVI, OLE or mail; JPEG joins need restart markers;
  - tested mostly on samples generated from the format specifications. One check used files written by ffmpeg and qpdf: 12 FLV, 12 QuickTime without `ftyp` and 37 linearized PDF files, all recovered byte-exact;
  - a truncated file can be `complete (unchecked)`: of those 12 QuickTime files cut to 70%, 3 with the index at the front came back at full length, because the index gives the media data's length and nothing checks its content;
  - a truncated linearized PDF is not carved as a PDF (0 of 37 in that check).
- **match-attachments:** needs the exact original size. Encryption that pads to a block size, or a trailer whose length varies from file to file, gives no exact match; give `--trailer` per batch or expect `no match`.

## Documentation

- [docs/install.md](install.md): Linux, macOS, Windows
- [docs/methods.md](methods.md): how each recovery works
- [docs/forensic-use.md](forensic-use.md): run manifests, output verification, chain of custody
- [docs/architecture.md](architecture.md): packages, interfaces, conventions
- [docs/interfaces.md](interfaces.md): `--json`, probe/plan/run, step log, approvals, MCP, UTCP, adapters, sandbox
- [docs/encrypted-volumes.md](encrypted-volumes.md): BitLocker and LUKS, keys, validation
- [docs/handling-recovered-files.md](handling-recovered-files.md): quarantine, scanning, danger flags, same-device check
- [docs/adding-a-container.md](adding-a-container.md): adding container formats (qcow2 is the worked example)
- [CONTRIBUTING.md](../CONTRIBUTING.md): ground rules and where things go
- [research/](../research/): the write-up, the gap analysis and the commercial trial notes

## Tests

```
python -m unittest discover -s tests     # unit tests, seconds, no Docker
python tests/run_cases.py WORKDIR        # end-to-end, needs Docker; builds tests/gen/Dockerfile
python tests/compare/libpff4k.py WORKDIR # PST/OST writer, rebuild and export against libpff; needs Docker
python tests/compare/undelete_compare.py WORKDIR   # undelete vs TSK, ntfsundelete, extundelete, ext4magic
python tests/gen/carve_image.py IMG --copies 20     # then tests/compare/carve_inside.sh in Dockerfile.carve

python tests/forensic/run_forensic.py WORKDIR   # E01/Ex01/AFF4/split/VHDX input, and VSS against libvshadow;
                                                # needs the images built from tests/forensic/Dockerfile*
sh tests/crypto/crosscheck_bitlocker.sh         # in Docker: BitLocker against dislocker and libbde
sh tests/crypto/make_luks.sh                    # in Docker: cryptsetup volumes (see tests/crypto/README.md)
```

`tests/test_native.py` runs every compiled kernel against its Python version (skipped when the
extension is not installed); `tests/bench/bench.py` measures both. Fuzzing (Python parsers and the
Rust kernels): [tests/fuzz/README.md](../tests/fuzz/README.md).

The end-to-end containers run with `--network none`. All test data is generated: random bytes and synthetic text.

## Specifications implemented

- [MS-VHDX], including the log (2.3), sector bitmaps and the parent locator;
- the Virtual Hard Disk Image Format Specification (VHD), including differencing disks;
- VMware Virtual Disk Format 1.1, including stream-optimized extents, delta links and text descriptors (flat, split and ESX vmfs extents);
- QEMU's qcow2 specification (docs/interop/qcow2.txt), versions 2 and 3, including the snapshot table and the encryption header pointer;
- the LUKS1 on-disk format specification (cryptsetup project), and QEMU's legacy qcow2 AES method (crypto/block-qcow.c);
- VirtualBox's VDI header 1.1 (VDICore.h);
- [MS-PST], including the 5.1 permute table and the 5.2 cyclic encoding;
- the 4 KiB-page PST/OST format, which [MS-PST] does not cover, as documented by libpff ("Personal Folder File (PFF) format", and `pff_block.h` / `pff_index_node.h`);
- [MS-OXRTFCP] and [MS-OXRTFEX];
- EWF, EWF2 and the VSS format, as documented with libewf and libvshadow (J. Metz);
- BitLocker (BDE), as documented with libbde (J. Metz), with dislocker's notes as a second description;
- the LUKS1 (1.2.3) and LUKS2 on-disk format specifications (cryptsetup);
- the AFF4 Standard v1.0;
- for salvage: the ZIP application note, PDF 1.7, PNG, the JPEG markers (ITU T.81) and the SQLite file format.

The specifications' own example vectors are in the unit tests where they exist.

## Licence

GPL-3.0-or-later. See [LICENSE](../LICENSE). Third-party components and their licences are listed in [NOTICE](../NOTICE) and [native/THIRD-PARTY.md](../native/THIRD-PARTY.md).
