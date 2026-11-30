# Head-to-head comparison with other tools

This document records every run of amanecer against another tool on the same input.

| Section | Input | Other tools | Measured |
|---|---|---|---|
| [1](#1-deleted-vhdx-on-an-ntfs-host-realistic-1) | Deleted VHDX on a generated NTFS host | ntfsundelete, The Sleuth Kit, TestDisk, RecuperaBit, PhotoRec, foremost, scalpel | 28 November 2026 |
| [2](#2-damaged-psts-testsgenpstgenpy) | Generated PSTs with damage | readpst, pffexport | 27 and 28 November 2026; both runs gave the same table |
| [3](#3-partly-encrypted-files-amanecer-salvage-against-standard-repairs) | Generated partly encrypted files | zip -FF, qpdf, sqlite3, pngfix | 27 and 28 November 2026; both runs gave the same table |
| [4](#4-commercial-tools) | Deleted VHDX on a small synthetic host | R-Studio demo, UFS Explorer trial | 25 November 2026; amanecer on 26 November |

Other comparisons are recorded elsewhere:
- three-tool scores for all 14 cases of the NTFS experiment, in [Part 1](part1-writeup.md#against-other-open-source-tools);
- plain-volume undelete against The Sleuth Kit, ntfsundelete, extundelete and ext4magic, in the [validation report](validation.md#tool-comparisons);
- the DFRWS 2006 and 2007 carving challenges against PhotoRec, foremost and scalpel, in the [validation report](validation.md#public-carving-challenges);
- BitLocker against dislocker and libbde, and shadow copies against libvshadow, in the [validation report](validation.md#bitlocker-volumes-written-by-windows).

In sections 1 to 3, external tools ran in throwaway Docker containers with networking disabled and the input mounted read-only. The scripts are in `tests/compare/`, and the raw results are in `research/data/` ([Realistic 1](data/compare_real1.json), [PST](data/pst_compare.json), [salvage](data/salvage_compare.json)).

**Scoring** (the same for every tool, amanecer included):
- **files**: guest files byte-exact (SHA-256) against the generator's truth.
- **container**: whether the tool writes a VM disk that qemu-img converts to a guest disk that mounts read-only with files in it ("usable"). Separately, how many guest files amanecer's own direct extraction gets from that container file.
- **false ok**: files a tool writes under a true name but with wrong content. These look like successes and are not.

## Tools, versions and licences

| Tool | Version | Licence | Settings |
|---|---|---|---|
| ntfsundelete (ntfs-3g) | 2022.10.3 | GPL-2.0 | `-u -m NAME`, output cut to the size given by the MFT record |
| The Sleuth Kit fls/icat | 4.12.1 | IPL/CPL/GPL | `fls -r -d`, `icat -r` on the container's entry |
| TestDisk (undelete) | 7.1 | GPL-2.0+ | Advanced > Undelete, container copied with `c`. Driven through tmux, because 7.1 has no `/cmd` form for undelete. |
| RecuperaBit | git 90930dc (1.1.6.post1) | GPL-3.0+ | `restore N 5` and `restore N -1` for every partition it rebuilds |
| PhotoRec | 7.1 | GPL-2.0+ | `wholespace,fileopt,everything,enable,search` |
| foremost | 1.5.7 | public domain | `-t all`, then a second pass with VHDX/VHD/VMDK/qcow2 headers capped at 700 MB (just above the true container size, which favours the carver) |
| scalpel | 1.60+git20240110 | GPL-2.0 | Shipped config with gif/jpg/png/pdf/zip/doc/htm/txt enabled, plus the same VM headers; `-q 4096` |
| qemu-img (opens containers) | 8.2.2 | GPL-2.0 | `convert -O raw` on every container a tool produced |
| readpst (libpst) | 0.6.76 | GPL-2.0 | `-S -D -b` |
| pffexport (libpff) | 20180714 | LGPL-3.0+ | `-m items`, and `-m all` (recovery); the better result is kept |
| zip -FF (Info-ZIP) | 3.0 | Info-ZIP | prompts answered `y` |
| qpdf | 11.9.0 | Apache-2.0 | default repair on read |
| sqlite3 `.recover` | 3.45.1 | public domain | piped into a new database |
| pngfix (libpng-tools) | 1.6.43 | libpng | `--out` |

All are Ubuntu 24.04 packages, except RecuperaBit, which is a pinned git checkout. dfVFS 20201219, libvhdi 20210425, libvmdk 20200926 and libqcow 20201213 are installed in the image, but only qemu-img was used to score containers. dfVFS opens VM disks through the libyal libraries, which need the same intact headers.

## 1. Deleted VHDX on an NTFS host (Realistic 1)

Realistic 1: 168 guest files, of which the oracle (perfect mapping) extracts 153. The VHDX is in 30 host fragments, with 60 MB written after deletion. The host also holds an old copy and a second VM as decoys.

| Tool | Record present: files / container | Record present: false ok | Record wiped: files / container | Record wiped: false ok |
|---|---|---|---|---|
| ntfsundelete | 0 / **153** (not usable) | 0 | 0 / 0 | 0 |
| TSK fls+icat | 0 / **153** (not usable) | 0 | 0 / 0 | 0 |
| TestDisk undelete | 0 / **153** (not usable) | 0 | 0 / 0 | 0 |
| RecuperaBit | 0 / **153** (not usable) | **168** | 0 / 0 | **168** |
| PhotoRec | 109 / – | 0 | 109 / – | 0 |
| foremost | 96 / – | 0 | 96 / – | 0 |
| scalpel | 15 / – | 0 | 15 / – | 0 |
| **amanecer** | **153** (117 mounted) | 0 | **144** | 0 |

**Record present:**
- All four undelete tools copy the container through its MFT record. The copy is right, so amanecer's direct extraction from it gets 153, the oracle.
- No standard tool can open that copy. Writes after the deletion overwrote the VHDX file identifier at offset 0, so qemu-img refuses the file, and libvhdi needs the same header.
- So for a user without amanecer, the undeleted container is unusable here. amanecer's own mount of its rebuilt guest gets 117; the oracle mount gets the same 117.

**Record wiped:** no undelete tool gets anything. PhotoRec (109) and foremost (96) carve guest files that are stored in one piece. amanecer gets 144.

**RecuperaBit:** it finds the guest NTFS's MFT records in raw host space and rebuilds the guest tree, with all 168 names. It then reads the contents as if the guest disk were contiguous on the host. All 168 files come out with the right names and wrong bytes. This is the same failure the R-Studio and UFS Explorer trials showed ([section 4](#4-commercial-tools)).

**Carving VM disks:** foremost and scalpel each carved one container from a VM disk signature. PhotoRec carved none here. None of the carved containers converted with qemu-img, and amanecer's own extraction got nothing from them either: 0 usable. Carvers cut a contiguous run from the header, and these containers are fragmented, with the identifier overwritten.

### Counterfeit-drive and headerless variants

The same run scored the discarding, wrapping and headerless variants on the same generated Realistic 1 host. Cells give files byte-exact; false ok is in brackets where it is not 0.

| Tool | Discard | Wrap | Headerless (container metadata overwritten) |
|---|---|---|---|
| ntfsundelete, TSK, TestDisk | 0 | 0 | 0 |
| RecuperaBit | 0 | 0 (13 false ok) | 0 (168 false ok) |
| PhotoRec | 51 | 100 | 109 |
| foremost | 45 | 88 | 96 |
| scalpel | 4 | 14 | 15 |
| **amanecer** (oracle) | 0 (0) | 0 (0) | **141** (153) |

- **Discard and wrap:** amanecer's container recovery yielded zero in both variants, as did the true container mapping. The carvers read guest files directly.
- **Headerless:** amanecer recovered 141 files (oracle 153), and PhotoRec recovered 109.
- **Wrap model:** this run writes the container in file-offset order, zero-filled blocks included, as the [validation matrix](validation.md#synthetic-recovery-matrix) does. The three-tool tables in [Part 1](part1-writeup.md#against-other-open-source-tools) use another generated host and another wrap model. There the best other tool and amanecer both score 153 on Realistic 1. The two wrap results are not comparable.

## 2. Damaged PSTs (tests/gen/pstgen.py)

Each mailbox has 24 messages and 23 attachments. Each cell gives attachments byte-exact; false ok was 0 for all tools except where noted.

| Mailbox | Damage | readpst | pffexport | amanecer `pst export` | amanecer `pst rebuild` + export |
|---|---|---|---|---|---|
| 512-byte pages | none | 23 | 23 | 23 | 23 |
| | header 16 KiB | 0 | 0 | 0 | **23** |
| | first 160 KiB + 4 KiB | 0 | 0 | 0 | **11** |
| | B-trees (last 64 KiB) | 0 | 0 | 0 | **20** |
| | every B-tree page zeroed | 0 | 0 | 0 | **23** |
| | 64 KiB mid-file | 22 (1 false ok) | 22 (1) | 22 (1) | 22 (0) |
| 4 KiB pages | none | 23 | 23 | 23 | 23 |
| | header | 0 | 0 | 0 | **23** |
| | heavy | 0 | 0 | 0 | **21** |
| | B-trees | 0 | 0 | 0 | **20** |
| | every B-tree page zeroed | 0 | 0 | 0 | **23** |
| | mid-file | 18 (1) | 18 (1) | 18 (1) | 18 (0) |
| 4 KiB, zlib blocks | none | **0** (unsupported) | 23 | 23 | 23 |
| | header | 0 | 0 | 0 | **23** |
| | heavy | 0 | 0 | 0 | **19** |
| | B-trees | 0 | 0 | 0 | **20** |
| | every B-tree page zeroed | 0 | 0 | 0 | **23** |
| | mid-file | 0 | 18 (1) | 18 (1) | 18 (0) |

- **Undamaged and mid-file damage:** all readers tie. readpst does not read compressed 4 KiB-page blocks.
- **Header damage:** only `pst rebuild` recovers anything.
- **Node and block B-trees zeroed:** readpst, pffexport and `pst export` get nothing. With every NBT page gone, nodes cannot be mapped to blocks through the index. `rebuild` infers the node entries from the data blocks themselves (amanecer/mail/pst/infer.py): it finds data-tree roots and top-level subnode trees from the XBLOCK/SLBLOCK references, classifies each heap-on-node by its client signature and properties, pairs each message with the one subnode tree consistent with its subnode references and attachment flag, and takes node IDs and folders from surviving contents and hierarchy tables where they match exactly one item. Every inferred entry is marked in the NBT, `pst export` writes a RECOVERY-NOTE.txt into each such message, and the rebuild report says how each node was inferred. "Last 64 KiB zeroed" also destroys the last data blocks (the folders, their tables and 3 messages), so 20 of 23 attachments remain and the messages go to "Recovered without index (inferred)". With only the B-tree pages zeroed (data blocks intact), all 23 are recovered in their own folders. No attachment was attributed to the wrong message in either case. The rebuilt file is read by `pst export`; whether libpff or readpst open an inferred file was not checked.
- **pffexport `-m all`:** libpff's recovery mode aborts on these files (`libpff_recover_data_blocks: unable to retrieve number of unallocated data blocks`), because they have no allocation maps. `-m items` works.

## 3. Partly encrypted files (`amanecer salvage` against standard repairs)

There are 13 pattern classes from intermittent-encryption.md, each laid over the whole file ("from 0") and over its last two thirds ("head kept"). Totals over the 13 patterns are below. Units: ZIP members (25 per file), PDF pages (40), SQLite rows (3000) and PNG rows (256).

| Format | Other tool | From 0: other / false ok | From 0: **amanecer** / false ok | Head kept: other / false ok | Head kept: **amanecer** / false ok |
|---|---|---|---|---|---|
| ZIP/OOXML (of 325) | zip -FF | 108 / 0 | 108 / 0 | 148 / 0 | **170** / 0 |
| PDF (of 520) | qpdf | 0 / 0 | **172** / 0 (13 placeholders) | 171 / 69 | **273** / 0 (247 placeholders) |
| SQLite (of 39000) | sqlite3 .recover | 0 / 0 | 0 / 0 | 0 / 0 | **25335** / 0 |
| PNG (of 3328) | pngfix | 0 / 0 | 0 / 0 | 0 / 0 | **1092** / 0 |

**Against zip -FF:** amanecer ties or beats zip -FF on every file. On whole-file patterns zip -FF ties amanecer at 108.

**sqlite3 `.recover`** refused every damaged database ("file is not a database"), even with page 1 intact.

**How `salvage` avoids false ok:**
- **ZIP member names.** A member name is not covered by any CRC. On three members here (head+stripe and adaptive patterns, head kept) the stripe hits the member's name in the central directory, but not its CRC, sizes or offset, so the data pass their CRC-32 under a damaged name. A central-directory entry for an offset already kept from an intact local header is skipped. A name is accepted only if it reads as a path, and where the local and central copies differ the readable one wins. A member whose every copy of the name is damaged is written as `amanecer-unverified-name/member-at-OFFSET.bin` and listed under `data_verified_name_unverified`, not counted as intact. Tests: tests/test_salvage.py `TestZipNames`. Result: 170 / 0, with all three members recovered under their true names.
- **PDF placeholders, 13 and 247 pages.** Two kinds of page have no content to recover. (a) The page object survives but its content stream is lost. (b) The page tree root survives and lists pages whose objects are lost. Each such page gets a visible notice ("amanecer salvage: PLACEHOLDER - ... was lost") and `/AmanecerPlaceholder true` in its page dictionary. Lost pages listed in a surviving page tree get a placeholder at their own object number, so page numbering survives, and every /Count is recomputed. The report gives `pages_with_content`, `pages_placeholder`, `placeholder_page_objects` and `pages_lost_listed_in_page_tree`, and `survived_fraction` does not count placeholders. The harness counts pages marked as placeholders apart from false ok. Result: 0 false ok, and 13 and 247 placeholders. Test: tests/test_salvage.py `test_placeholder_pages_marked`.

## 4. Commercial tools

### R-Studio and UFS Explorer trials (25 November 2026)

**Environment:** a throwaway Linux x86-64 container with `--network none` (loopback only), an Xvfb virtual display, and the vendors' Linux trial packages installed offline. The container saw only the read-only synthetic images.

**Test image (synthetic, built with ntfs-3g and qemu-img):**
- The host is a 330 MiB NTFS volume holding a deleted dynamic VHDX (138,412,032 B, 1 MiB blocks).
- The VHDX holds a 256 MiB NTFS guest with 70 files of known SHA-256: 40 text documents of 21–60 KB, and 30 "photos" of 1–6 MB.
- The VHDX is stored in **at least 4 host fragments, out of order**. Its tail sits earlier on disk than its head.
- Variant `host-nomft.raw` has the VHDX's MFT FILE record zeroed. This is the realistic case where the host record was reused.

This image is simpler than Realistic 1.

#### R-Studio for Linux Demo 5.5.191869

The EULA permits "testing, demonstration and evaluation purposes" and forbids reverse engineering (none was done).

1. **`host.raw` (MFT record intact):** "Show Files" lists the deleted `guest.vhdx` with its correct size. This is the easy case; it was not tested further, because the demo cannot recover files over 1 MB.
2. **`host-nomft.raw`, full scan** (all file systems plus "Extra Search for Known File Types"):
   - It found the guest NTFS twice from the guest's own MFT records in raw space: "Recognized2" at 250.6 MB, rated good, and "Recognized1" at 138.6 MB.
   - **Recognized2 → Docs (40 text files) recovered: 0/40 correct. All 40 have the right names and sizes but are all-zero bytes.** R-Studio's log said "Successfully recovered: 4 files. Failed: 36 files."
   - **Recognized1 → Docs:** no files written. It "Successfully recovered: 1 folder" (`$Extend`).
   - **Raw carving:** it recognised the VHDX signature ("Disk images / Hyper-V Virtual Disk"), but at **10,911,7xx bytes**, about 8% of the 132 MiB file. That is a guessed length with no fragment reassembly. Its contents could not be checked under the demo's 1 MB limit.
3. **Interpretation:** R-Studio finds the deleted container and even the guest file system's metadata. It cannot map guest clusters through the VHDX BAT or across host fragments, so the recovered content is wrong. This matches its manual: "Using scan for Known File Types, R-Studio can successfully recover only un-fragmented files."

#### UFS Explorer Standard Recovery 10.23.1 (Linux, trial)

The trial copies files up to 256 KB only.

1. **`host-nomft.raw`, full scan with IntelliRAW enabled:**
   - It found the host NTFS, two guest NTFS instances ("241.86 MB in 20 files" and "in 15 files"), and a guest NTFS "110.10 MB in 81 files" whose tree is correct (Docs 40, Photos 30).
   - **Docs (40 text files, all under the 256 KB limit) saved: 0/40 correct.** The files have the right names and sizes, but most are zero-filled and the rest contain unrelated data.
2. **Interpretation:** the same failure as R-Studio. The guest file system's metadata is found in raw host space, but contents are read as if the guest disk were contiguous, ignoring the VHDX BAT and the host-file fragmentation.

#### Summary

| Tool | Finds the deleted VHDX? | Finds guest file tree? | Guest files correct |
|---|---|---|---|
| R-Studio Linux 5.5 (demo) | Signature only, carved at about 8% of its true length | Yes (2 instances) | **0 / 40** (all-zero) |
| UFS Explorer Std 10.23.1 (trial) | Not as a container | Yes (3 instances) | **0 / 40** |
| **amanecer** (26 November 2026) | Yes, reassembled from 2 fragments | Yes | **70 / 70** |

**amanecer on the same image** (`amanecer recover host-nomft.raw --extract`): the VHDX was reassembled from 2 fragments, and 70 of 70 guest files came out byte-exact, verified against the recorded SHA-256 values. The input image's SHA-256 was unchanged afterwards. This image was available during amanecer's development, so treat this as a regression check, not an independent benchmark.

**Caveats:**
- These are single synthetic images, so the result is not a benchmark of the tools in general.
- The trial and demo size limits prevented checking the larger photos and the carved VHDX.
- The paid tools and the Professional editions were not tested.
- No vendor network access was possible during the tests, so licence-dependent features cannot have been affected by network checks.

### Other commercial tools

| Tool | Status |
|---|---|
| DMDE 4.4.4.842 Free, Linux console (x86-64, run under emulation on arm64) | Downloaded without an account. It launched offline and its EULA was accepted. Its file dialog lists `*.vhd;*.vhdx` images. **Not scored:** the console UI is a full-screen TUI that could not be driven reliably by script in this run. The Free edition also recovers only one directory panel per request (no nested directories), and the guest has nested folders. EULA 1.1 permits non-commercial use "including ... for evaluation". EULA 5 forbids reverse engineering; none was done. |
| R-Studio Linux 5.5.191869 demo | GUI only, and the demo saves files under 1 MB only. Not run on Realistic 1. The trial above scored 0/40, with all files the right names and sizes but all zeros (false ok). |
| UFS Explorer Standard Recovery 10.23.1 trial | GUI only, and the trial copies files under 256 KB only. Not run on Realistic 1. The trial above scored 0/40, false ok. |
| SysDev Raise Data Recovery (Linux build) | Not tested: same vendor and engine family as UFS Explorer, GUI only. |
| DiskInternals, ReclaiMe, GetDataBack, Hetman, EaseUS, Klennet | **Not tested: Windows-only.** No Linux recovery builds were found. DiskInternals Linux Reader is a Windows program. |

No vendor was contacted and no account was created. The only download was DMDE, from the vendor site, without personal details, and it has been deleted.

## Comparison coverage

- The seven-tool deleted-container comparison covers Realistic 1 only.
- Three-tool scores (ntfsundelete, The Sleuth Kit, PhotoRec) for Realistic 2 and 3 and for the 11 simple cases are in [Part 1](part1-writeup.md#against-other-open-source-tools). They use a different wrap model.
- No other tool was run on the ext4, XFS, FAT, qcow2 and VDI cases of the [validation matrix](validation.md#synthetic-recovery-matrix), except PhotoRec on one generated ext4 guest ([tool comparisons](validation.md#tool-comparisons)).
- No commercial tool was run on Realistic 1, and no paid or Professional edition was tested.
