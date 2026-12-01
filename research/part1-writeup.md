# amanecer, Part 1: recovering files inside damaged containers

*Draft, 28 November 2026.*

Sometimes the data you need sits inside a container that is itself broken:
- a deleted virtual machine disk, in pieces across free space;
- a "2 TB" USB drive with 32 GB of real flash;
- an Outlook mailbox with its first kilobytes encrypted.

To get the data back, you rebuild the container first. amanecer does that for these three cases. It runs on Linux and macOS, with a Python implementation and optional compiled scan and decoding routines. The source is licensed under GPL-3.0-or-later. The results below compare recovery against known files and document where the available evidence runs out.

## The three problems

1. **A deleted, fragmented virtual disk (VHDX, VHD or VMDK) in a host's free space.** The host often loses its record of where the pieces lie. The pieces survive, but nothing says which goes where.
2. **An image of a counterfeit-capacity drive.** The drive threw away writes past its real capacity, or wrapped them around over earlier data. Often only an image survives.
3. **An Outlook PST/OST with a destroyed header.** Ransomware that encrypts only the start of large files, a partial overwrite or a truncated copy can cause this. Every standard reader refuses the file, though most of it is intact.

## What exists

Each mark rests on the linked source. "–" means the sources read don't mention the capability, not that the tool lacks it. "Marketing" marks a vendor claim with no documented method. [Method and limits of this research](#method-and-limits-of-this-research) describes how the survey gathered this. The survey also covered capabilities next to these three problems; its tables are in the appendices ([A](#appendix-a-adjacent-gaps-in-open-source), [B](#appendix-b-commercial-manuals), [C](#appendix-c-capabilities-that-only-closed-tools-offer)).

Legend: **yes** = documented; **no** = documented as unsupported or failing; **partial** = documented with significant limits; **–** = not documented in the sources read.

### 1. Deleted virtual disk files

| Tool | Open source | Reads an intact VHDX / VHD / VMDK | Carves a deleted container from free space | Reassembles a **fragmented** deleted container | Guest files straight from the host image |
|---|---|---|---|---|---|
| **amanecer** | **yes** (GPL-3.0-or-later) | yes / yes / yes (sparse) | yes | **yes**: guest-file-system anchors, no host runlist needed | yes |
| libvhdi, libvmdk ([libyal](https://github.com/libyal/libvhdi)) | yes (LGPL-3.0) | yes / yes / yes | no | no | no (exposes the virtual disk) |
| qemu-img / qemu-nbd ([docs](https://www.qemu.org/docs/master/tools/qemu-img.html)) | yes (GPL-2.0) | yes | no | no; `check -r` on VHDX only reports BAT errors and repairs nothing beyond replaying the log ([block/vhdx.c](https://github.com/qemu/qemu/blob/master/block/vhdx.c)) | via nbd, intact files only |
| PhotoRec ([source](https://github.com/cgsecurity/testdisk/blob/master/src/file_vmdk.c)) | yes (GPL-2.0) | n/a | VMDK header signature only (`KDMV`, `COWD`); no VHD or VHDX signature module found | – | no |
| The Sleuth Kit / Autopsy, dfVFS | yes | yes, through libvhdi and libvmdk | – | – | only for intact, allocated files |
| Jimenez Haro, TalTech MSc thesis, 2019 ([PDF](https://digikogu.taltech.ee/en/Download/10640497-04bf-4311-a6b0-cf79aaefc46b)) | code printed in the thesis; no licence found | VMDK | partial: locates VMDK sparse headers, grain directories and grain tables in unallocated space and gives their offsets "for a manual carving procedure"; "the tool doesn't output a fully carved file" | no: it does not address host fragmentation; it "cannot order" split sparse extent files; it assumes fragmentation is rare | – |
| Scalpel3 ([arXiv 2608.20363](https://arxiv.org/abs/2608.20363)) | yes | n/a | generic fragmented carving of images, programs, audio, archives and Office files | no VM disk formats listed | no |
| R-Studio (R-Tools) | no | yes | yes: "Hyper-V virtual disk: .vhdx" is a known file type | **no**, by its manual: "can successfully recover only un-fragmented files" (help manual, read offline; not found online) | – |
| DMDE | no | yes ("without compression / encryption") | – | **no**, by its [manual](https://dmde.com/manual/fullscan.html): "only the first file fragment is recovered correctly" | – |
| ReclaiMe Pro | no | yes | – | **no**, by its [manual](https://www.reclaime-pro.com/manual/carving.aspx): carving "allows you to extract only the first fragment" | – |
| UFS Explorer ([VM page](https://www.ufsexplorer.com/solutions/virtual-machine-data-recovery.php)) | no | yes | – | – (the text of its manual says nothing about BATs or fragments) | yes, for intact containers |
| X-Ways Forensics | no | yes (VHDX in current manuals; an [older manual, unofficial mirror](https://documentation.help/WinHex-X-Ways/topic138.htm) says VHDX is not supported (seen in a search snippet; the mirror blocks fetches)) | user-defined signatures | – | for intact containers |
| DiskInternals VMFS Recovery ([changelog](https://www.diskinternals.com/vmfs-recovery/change-log-for-vmfs-recovery/)) | no (from $699) | yes | partial: a "new recovery algorithm for deleted VMDK files on VMFS volumes" that "works for thick provisioned VMDK files with NTFS and EXT guest file system inside" | – (no fragmentation mentioned; VMFS hosts, not NTFS) | yes |
| Wondershare Recoverit ([page](https://recoverit.wondershare.com/what-is/virtual-disk-data-recovery.html)) | no | marketing | marketing | **marketing only**: "pieces together scattered blocks"; no method documented | marketing |
| QueTek ([VHD case](https://www.quetek.com/blogs/deleted-vhds-on-iscsi-device.htm), [VMDK carving](https://www.quetek.com/blogs/VMDK-file-carving.htm)) | no (a recovery service) | – | yes | **partial, as a service**: rebuilt deleted VHDs from host-side volume metadata plus carving. For a lost VMDK (VMFS inside iSCSI files on an Ext4 host) it describes scoring candidate blocks with a custom program and joining them into segments, locating about 87% of a lost VMDK; the customer found the result mostly corrupt. | yes |
| GDATA VMDK-Dumper ([repo](https://github.com/GDATAAdvancedAnalytics/VMDK-Dumper)) | yes | stream-optimized VMDK | no (reads a damaged file sequentially) | no | – |
| openrecover ([repo](https://github.com/CGRLabs/openrecover)) | yes (MIT) | VHDX only: "the file identifier, both headers and region tables" | no | no: "Not implemented, by design: any write, repair…; E01/VMDK containers and differencing VHD/VHDX disks" | – |
| vhdx-forensic ([repo](https://github.com/SecurityRonin/vhdx-forensic)) | yes (Apache-2.0) | VHDX (integrity analyser; repairs header and region CRCs in memory) | no | no: it checks the BAT and does not rebuild it | – |

**Direct test.** The test ran R-Studio for Linux 5.5 (demo) and UFS Explorer Standard 10.23.1 (trial) offline. The image was a synthetic host holding a deleted VHDX in four fragments, with its host MFT record wiped. Both tools found the guest file system. Both recovered 0 of 40 text files correctly: right names and sizes, but zero-filled or unrelated content ([trial notes](comparison.md#4-commercial-tools)). amanecer recovered all 70 of 70 guest files byte-exact from the same image. Caveats:
- That image was available during amanecer's development.
- The demo size limits prevented a comparison of the 30 large files.
- The test did not cover paid or Professional editions.

**The claim.** The survey found no tool, open or closed, that documents a method for reassembling a fragmented, deleted VHDX/VHD/VMDK from an NTFS host's free space. The nearest:
- QueTek, a recovery service, rebuilt deleted VHDs from surviving host-side volume metadata. For a lost VMDK (VMFS inside iSCSI files on an Ext4 host), it described a block-scoring method: "A separate program will pick all potential blocks and give each of them points depending on the likelihood of matching", "fine tuned for each project". That method located about 87% of the file, but the result was mostly corrupt. This is the closest documented method.
- DiskInternals VMFS Recovery 4.12.2 lists a "new recovery algorithm for deleted VMDK files on VMFS volumes" that "works for thick provisioned VMDK files with NTFS and EXT guest file system inside"; the method is undisclosed.
- Jimenez Haro (2019, TalTech MSc thesis) located VMDK structures in unallocated space for manual carving; it did not address fragmentation.
- GDATA's VMDK-Dumper ([write-up](https://cyber.wtf/2024/02/29/recovering-data-from-broken-appliance-vmdks/), 2024) rebuilds a damaged stream-optimized VMDK by reading its grains in order: each grain marker gives the grain's LBA, and gaps between LBAs are zero-filled (`vmdk_dump.c`). It reads one file, not fragments in free space.
- Recoverit claims the capability but does not describe a method.

Ransomware recovery work on VM disks is close in technique, though it starts from a file still in place:
- CyberArk's White Phoenix (Apache-2.0) carves unencrypted files out of partly encrypted `vmdk` and `vmem` files by header and footer signatures, without parsing the container.
- CISA's [ESXiArgs-Recover](https://github.com/cisagov/ESXiArgs-Recover) "works by reconstructing virtual machine metadata from virtual disks that were not encrypted by the malware"; it decrypts nothing.
- Sophos X-Ops ([seven methods](https://www.sophos.com/en-us/blog/extract-data-from-encrypted-vms)) recommends DMDE for "reconstructing data and volumes from partially encrypted virtual disks".

**The idea is not new; the combination is.** Using known structure to score candidate placements of fragments is established:
- Cohen (2007, "Advanced carving techniques") is widely described as searching over file-to-image offset mappings and scoring them with format checks. The paper could not be opened (paywalled), so this summary is unverified.
- Garfinkel (2007) enumerates candidate gap sizes between two fragments and validates each reassembly (Bifragment Gap Carving, §5.2.1). Its validators check container structures, use self-referential structures in Office and ZIP files to give a structure's offset in the file, and decode JPEG Huffman data (§4.1.2, §4.1.3, §4.2). For an Office file it derives the file's length and where its MSAT must lie, and searches only the splits consistent with both (§5.3).
- RecuperaBit (Lazzarotto, 2016) infers partition geometry from MFT record numbers (record x at sector y = p + s·x), and by matching $INDEX_ALLOCATION runlists against index records found on disk.
- RAID recovery practice orders stripe blocks by MFT record-number continuity ([R-Studio](https://www.r-studio.com/finding-raid-parameters.html)).
- Closed-source tools and labs say they use guest file systems for VMDK recovery on VMFS: DiskInternals (deleted thick VMDKs, method undisclosed), and [Rossmann Group](https://rossmanngroup.com/services/virtual-machine-data-recovery), which states briefly that fragmented thin-provisioned VMDK offsets "must be reconstructed by parsing guest filesystem signatures".

Jimenez Haro (2019) parsed VMDK block tables in unallocated space. He could not order split sparse extent files, left that open, and suggested that "a tool which leverages both the file system metadata and the file structure could represent a bigger improvement".

What amanecer adds:
- it projects guest-NTFS invariants through the container's block table onto container offsets, and uses them to place the container's own host fragments;
- each placement makes more of the guest readable, which yields more evidence;
- it is open source, documented, works on NTFS hosts, and handles VHDX, VHD and VMDK.

No published tool or paper found does this. amanecer does not claim the anchor idea or the scoring idea.

### 2. Counterfeit-capacity drives

| Tool | Open source | Needs the live device | Writes to it | Real capacity | Wrap vs discard | Works from an existing image | Says which files survived |
|---|---|---|---|---|---|---|---|
| **amanecer** | **yes** | **no** | **no** | yes (exact for wrap; a lower bound for discard) | **yes** | **yes** | **yes**, per file: stored share and content checks |
| f3probe ([usage](https://fight-flash-fraud.readthedocs.io/en/latest/usage.html)) | yes (GPL-3.0) | yes | yes (probe blocks; restores them by default) | yes, "exact geometry" | **yes**: classifies "limbo", "wraparound" and "chain" | no; its `--debug-*` options emulate a fake drive for testing f3 itself ([src/f3probe.c](https://github.com/AltraMayor/f3/blob/master/src/f3probe.c)) | no |
| f3write / f3read | yes (GPL-3.0) | yes | yes (free space only) | partial | no | no | no |
| f3fix / f3brew ([man](https://manpages.ubuntu.com/manpages/noble/man1/f3brew.1.html)) | yes (GPL-3.0) | yes | yes | – (f3fix takes f3probe's result) | – (f3brew is experimental, for developers; f3's docs also mark f3probe "experimental for now") | no | no |
| H2testw ([heise](https://www.heise.de/download/product/h2testw-50539)) | no (freeware) | yes | yes (test files) | yes | – | no | no |
| ValiDrive ([GRC](https://www.grc.com/validrive.htm)) | no (freeware) | yes | yes (spot checks) | partial | – | no | no |
| FakeFlashTest, RMPrepUSB | no (freeware) | yes | yes | yes (per secondary sources) | – | no | no |
| R-Studio, UFS Explorer, DMDE and other recovery suites | no | n/a | no | – | – | they read images in general, but nothing documented for fake drives | – |
| DriveSavers, Gillware (services) | n/a | – | – | – | – | – | DriveSavers: data past the real capacity "might be permanently lost" ([guide](https://drivesaversdatarecovery.com/?p=71335), seen via search; the page blocks fetches) |

**The claim.** f3 already models the drive types, wraparound included, and f3probe tells them apart on a live device. f3's documentation calls wraparound drives rare, "if existing at all". The survey found no tool that works after the fact, from an image: infers the real capacity and the wrap or discard behaviour, then maps each file's extents to stored or lost. amanecer adds that. For discard, it can give only a lower bound, because stored-but-never-written space looks the same as discarded space.

### 3. PST/OST files with a destroyed header

| Tool | Open source | Intact files | Header destroyed | Rebuilds the index from a scan | Messages without folder tables (orphans) | 4 KiB-page OST | Recipients / RTF / embedded messages |
|---|---|---|---|---|---|---|---|
| **amanecer** | **yes** | yes (Unicode, 512-byte and 4 KiB pages) | **yes** | **yes**: CRC- and signature-checked block trailers and B-tree pages; writes a new BBT, NBT and header | **yes**: walks the node table | yes, including zlib-compressed blocks | yes / yes (LZFu and HTML de-encapsulation) / yes |
| libpff / pffexport ([recover.c](https://raw.githubusercontent.com/libyal/libpff/main/libpff/libpff_recover.c)) | yes (LGPL-3.0) | yes | **no**: open fails, "invalid file signature" ([file_header.c](https://github.com/libyal/libpff/blob/main/libpff/libpff_file_header.c)) | partial: scans index nodes and unallocated data/page blocks for *deleted items*, in memory, after a valid header | yes: `-m recovered` exports "orphan and recovered items" | yes | RTF yes; others not checked |
| Microsoft outlook-pst ([repo](https://github.com/microsoft/outlook-pst-rs)) | yes (MIT) | yes | **no**: rejects a bad header magic or CRC | no (it can rebuild the allocation map) | – | – | has an LZFu crate |
| libpst / readpst ([libpst.c](https://raw.githubusercontent.com/pst-format/libpst/master/src/libpst.c)) | yes (GPL) | yes | **no**: "not a PST file that I know" | no | – | has a 4K code path | – |
| java-libpst ([repo](https://github.com/rjohnsondev/java-libpst)) | source available; GitHub detects no licence | yes | no: README says it won't "fix or work with broken PST files" | no | no | – | – |
| XstReader, go-pst, libratom | yes | yes | – (libratom uses libpff) | no | – | – | partial |
| pstfree ([repo](https://github.com/sp00nznet/pstfree)); OST-PST-Studio is built on it | yes (MIT) | yes | **no**: "no !BDN signature. This is not a PST or OST file." | **yes**: rebuilds the node and block B-trees from surviving pages; libpff reopens the result | – | – | – |
| Microsoft scanpst ([docs](https://learn.microsoft.com/en-us/troubleshoot/outlook/data-files/how-to-repair-personal-folder-file)) | no (free with Outlook) | yes | – (not documented) | repairs the existing structure | "Lost and Found" | – | – |
| DataNumen Outlook Repair ([page](https://www.datanumen.com/outlook-repair/)) | no | yes | – | "the entire hierarchy … will be rebuilt" (no method) | yes: "Recovered_Groupxxx" | – | – |
| Stellar, Kernel, SysTools, Aspose.Email ([corrupted PST docs](https://docs.aspose.com/email/python-net/read-corrupted-pst-ost-files)) | no | yes | marketing: Stellar claims repair at a "severe corruption level"; Aspose "scan[s] and extract[s] undamaged messages", walking folders from the root and skipping what fails | – | – | – | – |

**The claim.** Every open-source reader the survey checked refuses a file without its header: libpff, libpst and Microsoft's outlook-pst all check the signature or CRC first. libpff comes closest. It scans for leftover blocks and pages, but only inside a file whose header it parsed, and it keeps the results in memory. Commercial repairers claim support for severe corruption without saying how. pstfree ([repo](https://github.com/sp00nznet/pstfree), MIT, 2026) rebuilds the node and block B-trees from surviving pages and writes a file that libpff opens again; OST-PST-Studio is built on it. pstfree needs the header: it refuses a file without the `!BDN` signature at offset 0 (`src/ndb.rs`). amanecer rebuilds the index and writes a new header when the header itself is destroyed, and exports messages without the folder tables. Its RTF decompression and HTML de-encapsulation are not new. They follow Microsoft's [MS-OXRTFCP] and [MS-OXRTFEX], compressed_rtf and outlook-pst's compressed-rtf crate implement the decompression; RTFDE implements the de-encapsulation for .msg bodies; libpff exports RTF bodies. amanecer includes them so its export needs no other tool.

## How amanecer works

- **Virtual disks.** amanecer reads the container's block table from the first fragment, which makes part of the guest disk readable. The guest's NTFS says where its own structures must be: MFT records carry their numbers, index blocks their positions, files their signatures and end markers. amanecer turns each fact into a check on bytes at a known virtual offset, and the block table maps that offset into the container file. It then tests candidate placements of file ranges on the host: the checks pass or fail. It picks placements by evidence, bounds them with the host's free-space map, and refines them as more of the guest becomes readable.
- **A surviving host record.** amanecer checks a deleted file's runlist against the guest's anchors. It can take the runlist from the NTFS MFT or from an older ReFS directory page. A runlist also lets the assembler read container metadata that falls beyond the first fragment.
- **Blocks in random order.** A running guest allocates blocks out of order. Then the first fragment holds nothing of the guest file system. amanecer searches the whole host for three structures: the GPT; the NTFS boot sector, matched to its partition by size and *hidden sectors*; and MFT record 0. It seeds its placements from those.
- **Counterfeit capacity.** Wrap shows as self-similarity at period *R*. Discard shows as allocated space that holds no data. To recover from a wrapping medium, amanecer reads it modulo *R* and considers every search hit at all its aliases.
- **PST.** Data blocks and B-tree pages carry CRCs and an ID bound to their file offset ([MS-PST] 2.2.2.7–2.2.2.8; the signature binding ID and offset is defined in 5.5). amanecer finds them anywhere, rebuilds both indexes and writes a fresh header. It takes the decoding table from the specification ([MS-PST] 5.1).

[docs/methods.md](../docs/methods.md) has the details.

## Results

The tables in this section record the NTFS experiment, measured up to 27 November 2026 with the Python implementation. The [validation report](validation.md) holds the full matrix of 50 cases, measured on 28 November 2026 on other generated hosts, and the results on Windows-made disks, one Hyper-V host and public datasets. Two sets of synthetic cases were built offline with open tools (mkntfs, ntfs-3g, qemu-img, qemu-io, sfdisk, mkfs.vfat, The Sleuth Kit):

- **Simple cases (11).** A fresh guest NTFS with 80 files goes into a container, which is copied onto a freshly formatted host whose free space was cut into holes, then deleted. These favour the method: the host's free-space map is exact, and every fragment starts where free space starts.
- **Realistic cases (3).**
  - The host is aged first: rounds of file creation and deletion.
  - The VHDX then grows in 1–24 MiB chunks, interleaved with other host writes and deletions, as a running guest's disk does. Fragments start and end anywhere: in Realistic 1, only 7 of 35 started at a free-extent start.
  - Elsewhere on the host: an older copy of the same VM's disk, written and deleted earlier, and a live second VM whose guest NTFS has the same MFT record numbers. After the deletion, more files are written (scattered overwrites) and others deleted, so freed space merges.
  - The guest is aged too: deleted files, and files that grew in pieces. Its content is structurally valid (text, CSV, PNG with 8 KiB IDAT chunks, DOCX/XLSX, multi-page PDF with xref tables), plus opaque data.
  - Ground truth comes from The Sleuth Kit (`istat -r`), not from amanecer.

  **Realistic 1 was used for development. Realistic 2 and 3 were generated afterwards, and their results were not used to tune anything.** The held-out cases are not fully clean: the reported runs follow changes to a verdict rule, a wrap-mode lookup and the comparison harness that those cases prompted.

Each case runs in four variants: the host image as is; the same with the container's host MFT record wiped; and the same image on a simulated counterfeit drive that discards or wraps writes past its real capacity. An oracle sets the bar: what a perfect mapping, the true runlist, recovers through the container from the same medium. Cells read *amanecer / oracle*; **bold** means amanecer matched it. Files count when recovered byte-exact by direct extraction.

**Realistic cases**

| Case | Fragments | MFT record present | MFT record wiped | Fake drive, discards | Fake drive, wraps |
|---|---|---|---|---|---|
| Realistic 1 (development) | 30 | **153** / 153 | 144 / 153 | **0** / 0 | **153** / 153 |
| Realistic 2 (held out): heavy aging | 113 | **0** / 0 | **0** / 0 | **0** / 0 | **131** / 0 |
| Realistic 3 (held out): no decoys | 22 | **165** / 165 | 155 / 165 | **0** / 0 | **151** / 151 |

**Simple cases**

| Case | Fragments | MFT record present | MFT record wiped | Fake drive, discards | Fake drive, wraps |
|---|---|---|---|---|---|
| VHDX, unfragmented | 1 | **80** / 80 | **80** / 80 | **0** / 0 | **80** / 80 |
| VMDK, unfragmented | 1 | **80** / 80 | **80** / 80 | **26** / 26 | **80** / 80 |
| VHDX, 1 MiB blocks | 2 | **80** / 80 | **80** / 80 | **12** / 12 | 79 / 80 |
| VHDX, GPT guest | 3 | **80** / 80 | **80** / 80 | **28** / 28 | 79 / 80 |
| VHDX, 32 MiB blocks | 9 | **80** / 80 | **80** / 80 | **0** / 0 | 75 / 80 |
| VHDX; 24 MiB written after deletion | 3 | **49** / 49 | **49** / 49 | **0** / 0 | 48 / 49 |
| Hyper-V-like VHDX (random block order) | 9 | **80** / 80 | **80** / 80 | **0** / 0 | 75 / 76 |
| Hyper-V-like VHDX; 40 MiB written after deletion | 6 | **76** / 76 | **76** / 76 | **0** / 0 | **70** / 70 |
| VHD dynamic | 4 | **80** / 80 | **80** / 80 | **0** / 0 | **69** / 69 |
| VHD fixed | 3 | **80** / 80 | **80** / 80 | **0** / 0 | **73** / 73 |
| VMDK sparse | 3 | **80** / 80 | **80** / 80 | **0** / 0 | 78 / 79 |

How to read the tables:
- **Realistic 2.** On the host, the writes after deletion destroyed the VHDX's headers, region tables and block table. Even a perfect mapping recovers nothing through the container (0 / 0), while PhotoRec carved 94 files directly (next section). Its wrap result (131) is an artefact of how the test simulates a wrapping drive: the simulation lets the container's blocks win slots over later writes, so the header survives there but not on the real host image.
- **With the host's MFT record wiped,** amanecer gets 144 of 153 and 155 of 165 on the realistic cases. The rest lies in stretches with no evidence: middles of opaque or large files, where nothing in the guest says what belongs.
- **Capacity detection.** Wrap was exact in every case. Discard gives only a lower bound, and was undetectable in cases with no allocated-but-empty space past the data.
- **On discarding drives amanecer recovered nothing** whenever the container's metadata lay past the real capacity. A carver does better there (next section).
- **The wrap column depends on the simulation.** Here the container's blocks win slots over other writes. The [validation matrix](validation.md#wrap-scores) writes the container in file-offset order, zero-filled blocks included, on other generated hosts. Under that model Realistic 1 scores 0 / 0 on wrap, Realistic 2 scores 97 / 0 and Realistic 3 scores 141 / 144. The two models simulate different drives, so the two sets of scores are not comparable. Both sets come from a build that read unplaced ranges from the start of the host, not as zeros; treat every wrap score as unverified.

**False-intact: 0 in 56 runs.** The run of 27 November 2026 on all formats, chains, Linux and FAT guests, headerless recovery and repair had false-intact 0 in all 227 scored runs. The [validation report](validation.md#synthetic-recovery-matrix) has the tables for the same scope, measured on 28 November 2026. The wrapping-drive cells for Hyper-V-like with 40 MiB overwritten (70 / 70) and for VHD dynamic (69 / 69) come from that run. A fill pattern (a run of one byte value) does not count as text evidence. This removes false text votes, and costs three placements in headerless recovery on Realistic 3 (161).

**Headerless recovery** (`recover` with the container's headers, region tables and block table gone). Realistic 2 lost them on the host; in every other case the harness overwrites the container's own metadata with random bytes in place. Oracle: the true block table through the true runlist. Files byte-exact by direct extraction; false-intact 0 in every case.

| Case | amanecer / oracle | Block size inferred (true) |
|---|---|---|
| Realistic 1 | 141 / 153 | 32 MiB (32 MiB) |
| **Realistic 2 (held out; PhotoRec 94)** | **143** / 159 | 16 MiB (32 MiB) |
| Realistic 3 | 161 / 165 | 32 MiB (32 MiB) |
| Hyper-V-like VHDX, 32 MiB blocks | 80 / 80 | 32 MiB |
| Hyper-V-like VHDX; 40 MiB written after deletion | 76 / 76 | 32 MiB |
| VHDX, 32 MiB blocks, 8 fragments | 80 / 80 | not inferred |
| VHDX, 1 MiB blocks (2 / 3 / 1 fragments) | 64, 39, 43 / 80 | 16 MiB or none |
| VHDX; 24 MiB written after deletion | 37 / 49 | 8 MiB |
| VHD fixed | 80 / 80 | n/a |
| VHD dynamic | 55 / 80 | 2 MiB (2 MiB) |
| VMDK sparse (5 fragments / contiguous) | 51 / 80, 19 / 80 | 16 MiB / none |

**Repair** (`repair`) of a container encrypted in place with 18 pattern classes taken from research/intermittent-encryption.md (head, fixed stripes from 64 B to 1 MiB, hybrid head+stripe, "smart" percentages, fixed-count spread, 100-piece grid, growing gaps, tiered skips, random chunks, head percent). Oracle: the true block table over the encrypted file. False-intact 0 in all 54 runs. Of the 54 runs, amanecer matched a non-zero oracle in 30. It fell short in 6: 88 / 101, 134 / 137, 49 / 51, 64 / 67, 69 / 74 and 34 / 39. It beat the oracle in 3: stripes of 4 KiB every 64 KiB, with 5, 27 and 38 files against 0. There the primary boot sector was encrypted and amanecer used the backup copy. Both scored 0 in the other 15, where the encryption hit the guest's MFT or left nothing whole (64 B every 256 B, for example).
 No file amanecer labelled `intact` was wrong. That rests on several rules:
- text checks cannot establish a placement;
- weakly supported placements are unconfirmed;
- on a wrapping drive, ranges that two parts of the container claim are unconfirmed;
- mapped space the host has since reallocated is unconfirmed;
- PNG chunk CRCs and ZIP member CRCs are checked over the whole file.

The whole-file checks matter on the held-out Realistic 3: it holds a PNG whose middle was overwritten after deletion, with an intact start and end.

**amanecer never writes its input.** The trial image's SHA-256 matched before and after the run.

## Against other open-source tools

The same cases were run through three other tools, offline, and scored the same way:
- **ntfsundelete** 2022.10.3 and **The Sleuth Kit** 4.12.1 (`fls` + `icat`) undelete the container through its host MFT record. The output is truncated to the size the record gives, then scored both by mounting with ntfs-3g and by direct extraction; the better count is shown.
- **PhotoRec** 7.1 carves files from the whole image. The comparison also opens any VM disk it carves.

The harness is in `tests/compare/`.

**Realistic cases**

| Case | Record present: ntfsundelete / TSK / PhotoRec / **amanecer** | Record wiped: undelete / PhotoRec / **amanecer** | Discards: best other / **amanecer** | Wraps: best other / **amanecer** |
|---|---|---|---|---|
| Realistic 1 (development) | 153 / 153 / 109 / **153** | 0 / 109 / **144** | 51 / **0** | 153 / **153** |
| Realistic 2 (held out): heavy aging | 0 / 0 / 94 / **0** | 0 / 94 / **0** | 34 / **0** | 88 / **131** |
| Realistic 3 (held out): no decoys | 165 / 165 / 113 / **165** | 0 / 113 / **155** | 28 / **0** | 151 / **151** |

**Simple cases**

| Case | Record present: ntfsundelete / TSK / PhotoRec / **amanecer** | Record wiped: undelete / PhotoRec / **amanecer** | Discards: best other / **amanecer** | Wraps: best other / **amanecer** |
|---|---|---|---|---|
| VHDX, unfragmented | 80 / 80 / 36 / **80** | 0 / 36 / **80** | 0 / **0** | 80 / **80** |
| VMDK, unfragmented | 80 / 80 / 27 / **80** | 0 / 27 / **80** | 26 / **26** | 27 / **80** |
| VHDX, 1 MiB blocks | 80 / 80 / 23 / **80** | 0 / 23 / **80** | 12 / **12** | 23 / **79** |
| VHDX, GPT guest | 80 / 80 / 34 / **80** | 0 / 34 / **80** | 28 / **28** | 34 / **79** |
| VHDX, 32 MiB blocks | 80 / 80 / 19 / **80** | 0 / 19 / **80** | 7 / **0** | 19 / **75** |
| VHDX; 24 MiB written after deletion | 0 / 0 / 14 / **49** | 0 / 14 / **49** | 0 / **0** | 14 / **48** |
| Hyper-V-like VHDX (random block order) | 80 / 80 / 20 / **80** | 0 / 20 / **80** | 10 / **0** | 16 / **75** |
| Hyper-V-like VHDX; 40 MiB written after deletion | 76 / 76 / 30 / **76** | 0 / 30 / **76** | 13 / **0** | 29 / **67** |
| VHD dynamic | 80 / 80 / 8 / **80** | 0 / 8 / **80** | 0 / **0** | 16 / **53** |
| VHD fixed | 80 / 80 / 26 / **80** | 0 / 26 / **80** | 11 / **0** | 24 / **73** |
| VMDK sparse | 80 / 80 / 17 / **80** | 0 / 17 / **80** | 13 / **0** | 17 / **78** |

Two amanecer wrap cells differ from the Results tables. This comparison run scored 67 on Hyper-V-like with 40 MiB overwritten and 53 on VHD dynamic. The run of 27 November 2026 scored 70 / 70 and 69 / 69 on the same cases, and the Results tables hold those. Every other amanecer cell is the same in both.

Findings:
- **With the host's MFT record present, plain undelete is as good as amanecer.** ntfsundelete and The Sleuth Kit match the oracle. So does amanecer, which uses the record as a hint and checks it against the guest.
- **With the record gone, undelete recovers nothing.** amanecer is the only tool here that rebuilds the container. PhotoRec recovers guest files stored in one piece that it can validate: 94–113 of 168 on the realistic hosts, 8–36 of 80 on the simple ones.
- **PhotoRec never produced a usable VM disk.** It recognised a VMDK header but carved 80 KiB of a 57.8 MiB file.
- **On discarding drives, PhotoRec beats amanecer** whenever the container's metadata was not stored, for example 51 against 0 on Realistic 1. If amanecer reports that no container header is stored, run a carver.
- **When the container's metadata is destroyed on the host** (Realistic 2), only carving helps: PhotoRec 94, amanecer 0.
- **On wrapping drives, in the two tables above,** amanecer matched or beat every other tool. Where the host's MFT survived the wrap, The Sleuth Kit matched it. Under the validation matrix's wrap model, on another generated Realistic 1 host, the result reverses: PhotoRec recovered 100 files and amanecer 0 ([variant table](comparison.md#counterfeit-drive-and-headerless-variants)).

Caveats:
- The simple cases' files have random bodies or repeated text, which PhotoRec rejects or ignores. The realistic cases use structurally valid files, and PhotoRec does far better on them.
- The comparison used Ubuntu 24.04's PhotoRec 7.1, and only its default options. The current release is 7.2.
- R-Studio was not run on these cases. Its demo refuses to save files over 1 MB, and it opens disk images only from saved files.


**Broader comparison (27 and 28 Nov 2026, [research/comparison.md](comparison.md)).** More tools were run on Realistic 1, scored the same way, with "false ok" counting files written under the true name with wrong content.

| Realistic 1 (oracle 153) | Record present: files / via container | Record wiped | False ok |
|---|---|---|---|
| TestDisk 7.1 undelete | 0 / 153 | 0 | 0 |
| RecuperaBit (git 90930dc) | 0 / 153 | 0 | **168** |
| foremost 1.5.7 | 96 / – | 96 | 0 |
| scalpel 1.60 | 15 / – | 15 | 0 |
| **amanecer** | **153** | **144** | 0 |

- **Undeleted containers:** every container an undelete tool produced is correct, but no standard tool can open it. qemu-img refuses it because the VHDX file identifier was overwritten after deletion. Only amanecer's direct extraction reads it.
- **Carved VM disks:** none converted.
- **RecuperaBit** rebuilds the guest tree from raw space but reads it as if the guest disk were contiguous. All 168 files come out with the right names and wrong bytes, the same failure as R-Studio and UFS Explorer in the direct test.
- **Damaged PSTs:** readpst and pffexport tie with amanecer when the header is intact. Only `pst rebuild` recovers anything after header damage.
- **Zeroed PST B-tree pages:** with node inference, `pst rebuild` recovered all 23 attachments in each of the three generated mailbox variants. The damage left their data blocks intact. See [the PST comparisons](comparison.md#2-damaged-psts-testsgenpstgenpy).
- **Partly encrypted files:** `salvage` matched or exceeded zip -FF on all 26 ZIP runs. The PDF comparison counts marked placeholders separately from recovered page content. See [the salvage comparisons](comparison.md#3-partly-encrypted-files-amanecer-salvage-against-standard-repairs).
- **Discard, wrap and headerless variants of Realistic 1:** the same seven tools were scored on them, on the host generated for that run and with the wrap model of the validation matrix. PhotoRec recovered 51 files on discard and 100 on wrap, where amanecer and the oracle both scored 0. With the container metadata overwritten, amanecer recovered 141 (oracle 153) and PhotoRec 109. See [the variant table](comparison.md#counterfeit-drive-and-headerless-variants). These wrap results are not comparable with the wrap column above.
- **Not measured with these tools:** Realistic 2 and 3, and the ext4, qcow2 and VMDK cases. The three-tool tables above are the measurement for Realistic 2 and 3.

## Limits

- **The NTFS experiment is synthetic.** qemu-img and qemu-io wrote the containers, and mkntfs and ntfs-3g made the file systems. Additional runs used [published images and mailboxes](validation.md#public-datasets), [Windows-made hosts and containers](validation.md#disks-written-by-windows), [one Hyper-V host](validation.md#hyper-v-host), and the [DFRWS carving challenges](../docs/methods.md#signature-carving-carve-recover---carve). The DFRWS run recovered 17 of 32 and 13 of 83 targets byte-exact.
- **Three realistic cases are not a benchmark.** One was used for development. The reported runs follow three changes that the two held-out cases prompted, so those cases are not untouched. Several thresholds were set on these cases:
  - MIN_ACCEPT = 2.5, MIN_WEAK = 1.5 and MIN_SUPPORT = 4.0;
  - the anchor weights;
  - the candidate and pre-check limits.

  A credible evaluation needs:
  - frozen code;
  - a larger held-out set built by someone else;
  - Hyper-V and VMware hosts aged by real use (one Hyper-V host, aged by script, has been [captured](validation.md#hyper-v-host));
  - ablations of each heuristic.
- **Evidence runs out in the middle of large opaque files.** amanecer can place such stretches only by continuity, and reports them as unconfirmed.
- **Without any container metadata**, headerless recovery places the guest's own ranges by anchors alone. On Realistic 2 it got 143 of 168 files (oracle 159; PhotoRec 94), with false-intact 0. In the headerless table above it is weak on VHD dynamic disks (55 of 80), on opaque content, and on the simple cases with 1 MiB blocks (39–64 of 80). The [validation matrix](validation.md#synthetic-recovery-matrix) of 28 November 2026 scored 80 of 80 on both, on other generated hosts, and 7 to 421 of 1584 on seven Linux and FAT guests with shuffled blocks, small grains or no metadata checksums. The block-size inference returned a divisor of the true size or nothing in about half the cases. It also needs the guest's boot sector and a copy of MFT record 0 in free space. The headerless code was developed on Realistic 2 and on simple cases, so Realistic 2 is not held out for it.
- **Repair of partly encrypted containers** was tested with synthetic stripes (seeded random bytes) on three cases and 18 pattern classes, with the patterns described generically after the catalogue in research/intermittent-encryption.md. Real lockers' layouts depend on file size and version and were not reproduced exactly. Entropy cannot tell ciphertext from compressed data, so files that cannot verify themselves are reported `unconfirmed`. The development cases (Hyper-V-like, 32 MiB blocks, Realistic 1) are also the test cases; no held-out repair case exists.
- **Performance** has been checked only on images up to 2.6 GB, with tens of thousands of free extents. Wrap mode on the realistic cases takes about 5–20 seconds per container.
- **Format limits.** VMDK COWD and SEsparse, split VMDK sets with a missing descriptor, compressed host files, and ReFS before 3.x remain outside the supported formats. See the [current format limits](../docs/reference.md#limits-read-before-relying-on-it).
- **PST:**
  - amanecer reads the 512-byte and 4 KiB Unicode formats. ANSI PSTs remain unsupported.
  - The test suite builds PST structures from the specification. Independent mailbox checks used two published Enron PSTs written by ZL Technologies. Outlook-written mailboxes remain an open validation case.

## Sources

Everything the research turned up, grouped by kind. The sources were not all read with the same depth:
- the three Microsoft specifications were read directly;
- most code, READMEs and vendor pages were read with LLM assistance;
- the five vendor manuals were read in full;
- a fact-check pass re-opened 9 sources;
- some entries come from an LLM's background knowledge, or could not be opened at all; those are marked.

A verification pass opened every source it could and checked each claim against it. Sources it could not open are marked "not opened"; claims resting only on them are unverified.

### Papers and theses
- Cohen, M. I. "Advanced carving techniques." *Digital Investigation* 4(3–4):119–128, 2007. doi:10.1016/j.diin.2007.10.001. Not opened (paywalled); summary unverified.
- Garfinkel, S. L. "Carving contiguous and fragmented files with fast object validation." DFRWS 2007 / *Digital Investigation* 4S:2–12. doi:10.1016/j.diin.2007.06.017. Author's copy: https://simson.net/clips/academic/2007.DFRWS.pdf (read: §3 fragmentation statistics, §4 object validation, §5 carving with validation)
- Memon, N. & Pal, A. "Automated reassembly of file fragmented images using greedy algorithms." *IEEE Transactions on Image Processing* 15(2):385–393, 2006. https://pubmed.ncbi.nlm.nih.gov/16479808/
- Pal, A., Sencar, H. T. & Memon, N. "Detecting file fragmentation point using sequential hypothesis testing." DFRWS 2008.
- Lazzarotto, A. "RecuperaBit: Forensic File System Reconstruction Given Partially Corrupted Metadata." MSc thesis, Ca' Foscari University of Venice, 2016. https://unitesi.unive.it/handle/20.500.14247/19884 (tool: https://github.com/Lazza/RecuperaBit)
- Jimenez Haro, R. E. "Forensic Tool to Study and Carve Virtual Machine Hard Disk Files." MSc thesis, TalTech, 2019. https://digikogu.taltech.ee/en/Download/10640497-04bf-4311-a6b0-cf79aaefc46b
- "Generic RAID reassembly using block-level entropy." DFRWS EU 2016. https://dfrws.org/sites/default/files/session-files/2016_EU_paper_generic_raid_reassembly_using_block-level_entropy.pdf (not opened)
- Waguespack, Goodwin, …, Richard III, G. G. "Scalpel3: A High-Performance Data Carving Architecture for Recovery of Fragmented Files." arXiv 2608.20363, 2026; GPLv3. File types: PNG, JPEG, GIF, ELF, MP3, ZIP/Office Open XML. https://arxiv.org/abs/2608.20363 (code: nolaforensix/scalpel3-release on GitHub)
- Schneider et al. Study of leftover data on new USB sticks, 2021. https://faui1-files.cs.fau.de/public/publications/mmsec/2021-Schneider-ISLD.pdf
- "File carving." Wikipedia. https://en.wikipedia.org/wiki/File_carving

### Specifications
- [MS-VHDX] Virtual Hard Disk v2 (VHDX) File Format, Microsoft Open Specifications.
- Virtual Hard Disk Image Format Specification (VHD), Microsoft, 2006.
- VMware Virtual Disk Format 1.1 (VMDK technical note).
- [MS-PST] Outlook Personal Folders (.pst) File Format, v20250218. https://officeprotocoldoc.z19.web.core.windows.net/files/MS-PST/%5bMS-PST%5d.pdf
- [MS-OXRTFCP] Rich Text Format (RTF) Compression Algorithm, v20250520. https://officeprotocoldoc.z19.web.core.windows.net/files/MS-OXRTFCP/%5bMS-OXRTFCP%5d.pdf
- [MS-OXRTFEX] Rich Text Format (RTF) Extensions Algorithm, v20250520. https://officeprotocoldoc.z19.web.core.windows.net/files/MS-OXRTFEX/%5bMS-OXRTFEX%5d.pdf

### Open-source tools: virtual disks and carving
- libvhdi: https://github.com/libyal/libvhdi
- libvmdk: https://github.com/libyal/libvmdk
- qemu-img: https://www.qemu.org/docs/master/tools/qemu-img.html; VHDX check code: https://github.com/qemu/qemu/blob/master/block/vhdx.c
- PhotoRec / TestDisk: https://www.cgsecurity.org/wiki/File_Formats_Recovered_By_PhotoRec; VMDK signature: https://github.com/cgsecurity/testdisk/blob/master/src/file_vmdk.c
- The Sleuth Kit / Autopsy: https://sleuthkit.org
- dfVFS: https://github.com/log2timeline/dfvfs
- libguestfs: https://libguestfs.org
- xmount: https://www.pinguin.lu/xmount
- bulk_extractor: https://github.com/simsong/bulk_extractor
- openrecover: https://github.com/CGRLabs/openrecover
- vhdx-forensic: https://github.com/SecurityRonin/vhdx-forensic
- GDATA VMDK-Dumper: https://github.com/GDATAAdvancedAnalytics/VMDK-Dumper; write-up: https://cyber.wtf/2024/02/29/recovering-data-from-broken-appliance-vmdks/
- MFTEntryCarver: https://github.com/cyb3rfox/MFTEntryCarver
- carvX (HFS+/APFS only), found on GitHub, not opened in detail.
- ntfs-3g / ntfsundelete: https://github.com/tuxera/ntfs-3g

### Open-source tools: counterfeit capacity
- f3 (f3write, f3read, f3probe, f3fix, f3brew): https://github.com/AltraMayor/f3; README: https://raw.githubusercontent.com/AltraMayor/f3/master/README.rst; usage: https://fight-flash-fraud.readthedocs.io/en/latest/usage.html; f3probe source: https://github.com/AltraMayor/f3/blob/master/src/f3probe.c; f3brew man page: https://manpages.ubuntu.com/manpages/noble/man1/f3brew.1.html

### Open-source tools: PST/OST and RTF
- libpff / pffexport: https://github.com/libyal/libpff
  - header check: https://github.com/libyal/libpff/blob/main/libpff/libpff_file_header.c
  - recover mode: https://raw.githubusercontent.com/libyal/libpff/main/libpff/libpff_recover.c
  - export tool: https://raw.githubusercontent.com/libyal/libpff/main/pfftools/pffexport.c
  - libpff alpha announcement, Forensic Focus: https://www.forensicfocus.com/news/libpff-alpha-released-for-open-source-pst-and-ost-forensics/
- libpst / readpst: https://raw.githubusercontent.com/pst-format/libpst/master/src/libpst.c
- Microsoft outlook-pst-rs: https://github.com/microsoft/outlook-pst-rs (lib.rs page not opened, HTTP 403)
- java-libpst: https://github.com/rjohnsondev/java-libpst
- XstReader: https://github.com/Dijji/XstReader
- go-pst: https://github.com/mooijtech/go-pst
- libratom: https://github.com/libratom/libratom
- pstfree: https://github.com/sp00nznet/pstfree (header check: `src/ndb.rs`); OST-PST-Studio, built on it: https://github.com/wildbondinteractive/OST-PST-Studio
- compressed_rtf: https://github.com/delimitry/compressed_rtf
- RTFDE: https://github.com/seamustuohy/RTFDE
- A SourceForge "Outlook PST Repair" project turned up in searches; its licence and method are unverified.

### Commercial tools, manuals and services
- R-Studio: "Finding RAID parameters" (orders RAID blocks by MFT record numbers), https://www.r-studio.com/finding-raid-parameters.html (old URL https://www.r-tt.com/Articles/Finding_RAID_parameters/). Full help manual read on 25 November 2026 (quotes in [Appendix B](#appendix-b-commercial-manuals)). The R-Studio for Linux 5.5 demo was tested offline ([trial notes](comparison.md#4-commercial-tools)).
- UFS Explorer: https://www.ufsexplorer.com/solutions/virtual-machine-data-recovery.php; full manual read on 25 November 2026. The Standard Recovery 10.23.1 trial was tested offline ([trial notes](comparison.md#4-commercial-tools)).
- X-Ways Forensics / WinHex: older manual, unofficial mirror (blocks fetches), https://documentation.help/WinHex-X-Ways/topic138.htm; current manual read on 25 November 2026.
- DMDE: manual, https://dmde.com/manual/fullscan.html (quote verified).
- ReclaiMe Pro: manual, https://www.reclaime-pro.com/manual/carving.aspx (quote verified). ReclaiMe RAID recovery overview: https://www.reclaime.com/library/what-is-raid-recovery.aspx
- DiskInternals VMFS Recovery: changelog, https://www.diskinternals.com/vmfs-recovery/change-log-for-vmfs-recovery/; product page, https://diskinternals.com/vmfs-recovery/recover-vhdx-files
- Wondershare Recoverit: https://recoverit.wondershare.com/what-is/virtual-disk-data-recovery.html
- Magnet AXIOM: review, https://www.forensicfocus.com/reviews/axiom-2-7-from-magnet-forensics/ (not opened in verification, HTTP 403)
- Hetman: manual download blocked; claims unverified. Article on fragmented files: https://hetmanrecovery.com/recovery_news/data-recovery-of-fragmented-files.htm (Medium copy: https://medium.com/hetman-software/data-recovery-of-fragmented-files-aa31ccd9a2a6), quote unverified.
- EnCase, FTK: manuals not read.
- QueTek: https://www.quetek.com/blogs/deleted-vhds-on-iscsi-device.htm; https://www.quetek.com/blogs/VMDK-file-carving.htm
- Rossmann Group: https://rossmanngroup.com/services/virtual-machine-data-recovery
- Ontrack: "Myth: Deleted VMware VMDK files cannot be recovered", https://www.ontrack.com/en-gb/blog/myth-deleted-vmware-vmdk-files-recovered
- H2testw: https://www.heise.de/download/product/h2testw-50539
- ValiDrive (GRC): https://www.grc.com/validrive.htm
- FakeFlashTest / RMPrepUSB: https://pendriveapps.com/fakeflashtest-test-for-fake-flash-drives/
- DriveSavers: https://drivesaversdatarecovery.com/?p=71335 and https://drivesaversdatarecovery.com/wp-content/uploads/2024/05/Fake-FD-.pdf
- Gillware: tag page listing a "False Capacity Flash Drives" post (2016), https://www.gillware.com/tag/capacity; no claim cited.
- Microsoft scanpst (Inbox Repair Tool): https://learn.microsoft.com/en-us/troubleshoot/outlook/data-files/how-to-repair-personal-folder-file (formerly KB 272227)
- DataNumen Outlook Repair: https://www.datanumen.com/outlook-repair/
- Stellar Repair for Outlook: https://www.stellarinfo.com/outlook-pst-file-recovery.php
- Aspose.Email, reading corrupted PST/OST: https://docs.aspose.com/email/python-net/read-corrupted-pst-ost-files

### Blogs, forums and articles
- Forensic Focus, "RAID Forensics: Handling Unknown Configurations": https://www.forensicfocus.com/articles/raid-forensics-handling-unknown-configurations-in-dfir-investigations/ (not opened in verification, HTTP 403)
- Forensic Focus forum threads on fake USB drives:
  - https://www.forensicfocus.com/forums/general/usb-stick-misreporting-capacity/ (HTTP 403 in verification)
  - https://www.forensicfocus.com/forums/general/fake-32gb-sony-usb-flash-drive/ (not opened, HTTP 403)
  - https://www.forensicfocus.com/forums/general/hidden-files-on-usb-drive-how/ (HTTP 403 in verification)
- Sophos, "Extracting data from encrypted virtual disks: seven methods": https://www.sophos.com/en-us/blog/extract-data-from-encrypted-vms
- BackupAssist, "Tech Tip: How to rebuild or repair a corrupt PST file" (2022), about its own PSTRebuild tool: https://www.backupassist.com/blog/?p=18596
- Hetman Software, "Data recovery of fragmented files": see the Hetman entry above.

### Open-source tools for adjacent gaps
From the survey in [Appendix A](#appendix-a-adjacent-gaps-in-open-source), which gives each tool's licence, last push and quoted evidence. None of these handles amanecer's three problems. [Appendix C](#appendix-c-capabilities-that-only-closed-tools-offer) lists the repositories opened for the closed-tool survey.
- VSS: vss_carver https://github.com/mnrkbys/vss_carver; libvshadow https://github.com/libyal/libvshadow
- RDP cache: bmc-tools https://github.com/ANSSI-FR/bmc-tools; RdpCacheStitcher https://github.com/BSI-Bund/RdpCacheStitcher
- Registry and event logs: yarp https://github.com/msuhanov/yarp; EVTXtract https://github.com/williballenthin/EVTXtract
- Ransomware salvage:
  - White Phoenix https://github.com/cyberark/White-Phoenix
  - CISA ESXiArgs-Recover https://github.com/cisagov/ESXiArgs-Recover
  - VSphereRansomwareRecovery https://github.com/Ki4nb/VSphereRansomwareRecovery
  - recover-vmdk-from-lockbit3.0 https://github.com/enguerr/recover-vmdk-from-lockbit3.0
  - RaTS https://github.com/robo3945/RaTS
  - ScanCrypt https://github.com/ironsightscyber/scancrypt (closed source)
- Other: WinDedup_Extracter https://github.com/starson1/WinDedup_Extracter; forefst https://github.com/xbqt/forefst; OpenVMM https://github.com/microsoft/openvmm; VMkatz https://github.com/nikaiw/VMkatz

## Method and limits of this research

- **Survey.** The prior-art survey used LLM-assisted web research in several passes on 25–26 November 2026, and checked each table claim against its linked primary source: a vendor manual, a README or source file, a specification or a paper.
- **Scope of the survey.** Ten passes covered the web, GitHub repository and code search, GitLab, crates.io, academic literature and the official manuals of commercial tools. The candidate gaps covered four areas: virtual disk containers, counterfeit-capacity media, deleted virtual machines on a host, and partly encrypted files. Each tool was recorded with its licence, its last push, a mark per gap (YES / PARTIAL / NO / UNVERIFIED) and a direct quote from its README, source or manual. A mark was given only where such evidence existed.
- **Verification of the survey.** A second pass re-checked the licence, last push and stars of all 20 key tools against the GitHub API. It re-read from the README or source tree every capability a verdict depends on: openrecover, yarp, White Phoenix, RecuperaBit, RdpCacheStitcher, WinDedup_Extracter and OpenVMM. It repeated the gap searches with GitHub code search. A control search confirmed that the method finds relevant code: `"vhdxfile"` returns 22 repositories, and none combines it with carving or scanning.
- **"Open source"** in Appendix A means an OSI-style licence file is present. A repository with no licence file counts as not open source, even if its source is public.
- **Limits of the survey.** No tool was installed or run for the survey. GitHub search rate limits cut several queries short. GitLab, academic artefacts and closed vendor internals were covered only lightly. A fuller search of GitLab, Codeberg and the DFRWS and DFIR Review papers from 2020–2026 remains open. The RaTS README was not read directly. A "GAP" verdict means that no open-source tool documents the capability. It does not mean that nothing exists anywhere.
- **Commercial trials.** The trials ran R-Studio and UFS Explorer offline in a throwaway sandbox, on synthetic data only, within each evaluation licence. The trials did not cover the fake-capacity variant.
- **Fact-check.** A first pass re-opened 9 sources. A second pass, on 27 November 2026, opened every linked source it could and checked each claim attributed to it. The pass could not open Cohen 2007 (paywalled), the DFRWS 2016 RAID paper, the Forensic Focus pages, the X-Ways mirror or lib.rs; those stay marked. The R-Studio "un-fragmented files" quote comes from its offline help manual and is not online.
- **Not checked:** paid and Professional editions, and the full EnCase, FTK and AXIOM manuals. Vendors may have undocumented capabilities.
- **Corrections:** if you know a tool that does any of this, open an issue.

## Appendix A: adjacent gaps in open source

Survey of 25 November 2026. It asked, for sixteen capabilities next to amanecer's three problems, whether an open-source tool documents each one. Rows A1, A2 and D1 are the three problems of this document; the tables in [What exists](#what-exists) cover them in more detail. A1 and A2 are the verdicts verified most strongly: three independent passes, plus verified negatives in code search.

### Verdicts

| # | Capability | Verdict (open source) | Why, in one line |
|---|---|---|---|
| A1 | Find a **deleted VHDX/VMDK** in host free space, rebuild its BAT/mapping (including fragmented), extract the guest files | **GAP** | Parsers read only intact files. openrecover reads intact VHDX and excludes repair and VMDK by design. Commercial tools document only opening intact or dirty disks. Recovery firms do it by hand. |
| A2 | On an image of a **fake-capacity drive**: infer the real capacity and wrap/discard behaviour, map file and container extents to stored vs lost, extract the survivors | **GAP** | Every tool found (f3, H2testw, ~10 GitHub detectors) tests a live device destructively or repartitions it. None works from an existing image. |
| B1 | **Deleted-VM triage** end to end (find guest disks and artefacts in host free space, group by guest, build a timeline) | **GAP** | No tool found. Velociraptor and Volatility do not do this. |
| B2 | Carved MFT records **attributed to the deleted volume or VM disk** they came from | **GAP** (attribution) | Carvers exist (bulk_extractor ntfsmft, MFTEntryCarver), and RecuperaBit rebuilds trees. No tool groups records by origin volume. |
| B3 | Automatic stitching of the RDP bitmap cache | **GAP** (automatic) | bmc-tools decodes and builds a grid collage. RdpCacheStitcher is a manual GUI ("hints"). |
| C1 | Recover **deleted/purged VSS** snapshots | **COVERED** | vss_carver (MIT, 101★, last push 2023-01), from the Black Hat 2018 talk: "Carves and recreates VSS catalog and store from Windows disk image." Used with a modified libvshadow. |
| C2 | Rebuild broken **Hyper-V AVHDX chains** | **GAP** | libvhdi reads valid chains only. The GitHub hits are PowerShell merge scripts needing a healthy chain. |
| C3 | **Storage Spaces** pools from member disks; **Windows Server Backup** catalogs | **GAP** | Nothing found beyond a narrow OS-pool dumper (OsPoolVhdx2Vhdx). |
| D1 | Repair **OST/PST/MDF/EDB/QBW** files whose head is encrypted but whose body is intact | **GAP** (header destroyed) | Commercial repairers claim it, and their "encrypted" means S/MIME or a password. libpst handles healthy files. libpff scans for leftover pages and blocks (for deleted items), but only after it has parsed a valid header. pstfree (MIT, 2026) rebuilds a PST's B-trees from surviving pages, but refuses a file without its `!BDN` header signature. |
| D2 | Entropy triage of a disk image (per-file and per-region % encrypted) | PARTLY COVERED, leaning gap | RaTS (licence unasserted) and the SANS method exist. ScanCrypt is closed source. |
| D3 | Intermittent-encryption salvage | PARTLY COVERED | White Phoenix (Apache-2.0) covers PDF, Office and zip only. The VMDK scripts are family-specific. |
| C4 | Data Deduplication chunk store | PARTLY COVERED | WinDedup_Extracter: no licence file, E01-only, last push 2023, carving "Unsupported". |
| C5 | ReFS deleted-data recovery | PARTLY COVERED | forefst (GPL-3.0) claims it but is new (6★) and unvalidated. libfsrefs supports ReFS v1 only. |
| C6 | VMRS / VMGS state files | PARTLY COVERED | VMGS: Microsoft OpenVMM `vmgstool` (MIT). VMRS: VMkatz (MIT) extracts credentials only. |
| B4 | Registry hive and transaction-log carving | PARTLY COVERED | yarp (GPL-3.0) ships `yarp-carver` with fragment-reconstruction tests. Last push 2022, one maintainer. |
| B5 | EVTX carving | COVERED | EVTXtract (Apache-2.0). It has not been checked against current Windows. |

**What amanecer 0.2.0-alpha.1 covers of these.** `recover` covers A1, and it reads and recovers deleted differencing chains, AVHDX included (C2). `capacity` and the counterfeit-drive modes of `recover` cover A2. `pst rebuild` covers D1 for PST and OST only. `salvage` and `repair` cover D3 for the formats listed in the [README](../README.md#what-it-does). `shadows` lists and extracts intact shadow copies; it does not carve deleted ones (C1). `undelete` reads deleted files from ReFS 3.x directory pages that survive (C5). amanecer does not cover B1 to B5, C3, C4, C6 or D2.

### Evidence per tool

The licence, last push and stars for every row come from the GitHub API, checked 25 November 2026.

| Tool | Licence | Last push | ★ | Relevant marks | Evidence (quoted) |
|---|---|---|---|---|---|
| [CGRLabs/openrecover](https://github.com/CGRLabs/openrecover) | MIT | 2026-11-04 | 0 | A1 NO | "VHDX containers are read the same way: the file identifier, both headers and region tables"; "Not implemented, by design: any write, repair…; E01/VMDK containers and differencing VHD/VHDX disks" |
| [libyal/libvhdi](https://github.com/libyal/libvhdi) | LGPL-3.0 | 2026-11-19 | 150 | A1 NO, C2 PARTIAL | "Read supported formats: VHD, VHDX"; reads differencing chains; no repair stated |
| [AltraMayor/f3](https://github.com/AltraMayor/f3) | GPL-3.0 | 2026-10-26 | 3476 | A2 detect only | f3probe needs a writable device; f3fix rewrites the partition table only |
| [simsong/bulk_extractor](https://github.com/simsong/bulk_extractor) | custom public-domain notice | 2026-10-12 | 1452 | B2 PARTIAL | `scan_ntfsmft.cpp`: "Find all MFT file record into one file" |
| [Lazza/RecuperaBit](https://github.com/Lazza/RecuperaBit) | GPL-3.0 | 2026-07-26 | 625 | B2 PARTIAL | "automatically determines the sectors from which partitions start"; tree reconstruction |
| [cyb3rfox/MFTEntryCarver](https://github.com/cyb3rfox/MFTEntryCarver) | none (README says MIT) | 2019-06-03 | 23 | B2 PARTIAL | "Carve files for MFT entries (eg. blkls output or memory dumps)" |
| [ANSSI-FR/bmc-tools](https://github.com/ANSSI-FR/bmc-tools) | CECILL-2.1 | 2026-04-27 | 702 | B3 decode YES | "-b Provide a collage bitmap aggregating all the tiles" |
| [BSI-Bund/RdpCacheStitcher](https://github.com/BSI-Bund/RdpCacheStitcher) | LGPL-3 (README; no licence file detected) | 2023-09-03 | 335 | B3 PARTIAL | "Show hints where a selected tile might fit best visually" |
| [mnrkbys/vss_carver](https://github.com/mnrkbys/vss_carver) | MIT | 2023-01-24 | 101 | C1 YES | "Carves and recreates VSS catalog and store from Windows disk image." |
| [SecurityRonin/vhdx-forensic](https://github.com/SecurityRonin/vhdx-forensic) | Apache-2.0 | 2026-08-20 | 0 | A1 NO | Integrity analyser for existing VHDX; in-memory header/region CRC repair; BAT checked, not rebuilt |
| [libyal/libvshadow](https://github.com/libyal/libvshadow) | LGPL-3.0 | 2026-11-25 | 121 | C1 PARTIAL | "library to access the Volume Shadow Snapshot (VSS) format" (intact stores) |
| [starson1/WinDedup_Extracter](https://github.com/starson1/WinDedup_Extracter) | none | 2023-08-13 | 0 | C4 PARTIAL | "Input File Path (E01 file)"; "-c, --carve … (Unsupported)" |
| [xbqt/forefst](https://github.com/xbqt/forefst) | GPL-3.0 | 2026-11-23 | 6 | C5 claims YES | "analysing ReFS volumes, including … deleted data" |
| [microsoft/openvmm](https://github.com/microsoft/openvmm) | MIT | 2026-11-26 | 1983 | C6 VMGS YES | source tree `vm/vmgs/vmgstool`, `vmgs_format` |
| [nikaiw/VMkatz](https://github.com/nikaiw/VMkatz) | MIT | 2026-11-23 | 1669 | C6 VMRS PARTIAL | Lists ".vmrs, Hyper-V 2016+, Tested" for credential extraction |
| [msuhanov/yarp](https://github.com/msuhanov/yarp) | GPL-3.0 | 2022-04-15 | 143 | B4 YES | `yarp-carver`, `yarp/RegistryCarve.py`, tests `Carving/FragRecon/*` |
| [williballenthin/EVTXtract](https://github.com/williballenthin/EVTXtract) | Apache-2.0 | 2025-03-12 | 212 | B5 YES | "recovers and reconstructs fragments of EVTX log files from raw binary data, including unallocated space" |
| [cyberark/White-Phoenix](https://github.com/cyberark/White-Phoenix) | Apache-2.0 | 2025-02-20 | 236 | D3 PARTIAL | "Currently supported filetypes include: 'pdf', … 'zip'"; "Virtual Machines Support" section |
| [Ki4nb/VSphereRansomwareRecovery](https://github.com/Ki4nb/VSphereRansomwareRecovery) | MIT | 2026-08-13 | 11 | D3 PARTIAL | "finds the transition by entropy… refines to the sector" (ESXi head-encryption only) |
| [enguerr/recover-vmdk-from-lockbit3.0](https://github.com/enguerr/recover-vmdk-from-lockbit3.0) | none | 2023-02-18 | 5 | D3 PARTIAL | LockBit-specific; needs a donor VMDK head |
| [robo3945/RaTS](https://github.com/robo3945/RaTS) | NOASSERTION | 2026-04-21 | 6 | D2 PARTIAL | entropy scanner (README not read directly) |
| [ironsightscyber/scancrypt](https://github.com/ironsightscyber/scancrypt) | none; "Source code is not public." | 2026-10-03 | 0 | D2/D3 closed | binaries only |

## Appendix B: commercial manuals

**Documented capabilities.** These come from vendor manuals and pages, unverified by testing:
- **R-Studio** loads VMDK/VHD/VHDX. For a damaged disk its documented approach is to load the file "as a byte-by-byte image and scan".
- **UFS Explorer / Recovery Explorer** opens VHD/VHDX and replays the log of dirty VHDX.
- **X-Ways** reads VHDX, with custom header signatures.
- **DMDE** reads VHD/VHDX/VMDK ("without compression / encryption").
- **ReclaiMe Pro** opens VHD/VHDX chains, even with missing members.
- **DiskInternals** makes generic "recover deleted VHD" claims.
- **None of them documents carving a deleted VHDX from free space plus a BAT rebuild, or any fake-capacity handling.**

**Manuals read in full (25 November 2026).** Six vendors' complete manuals were downloaded and searched in full: X-Ways, DMDE, R-Studio (134 help pages), UFS Explorer, ReclaiMe Pro and Hetman. Hetman's site blocked downloads, so it remains unverified.

| Tool | Opens VHDX/VMDK | VHDX as a raw-carve file type | Fragmented / BAT rebuild | Fake capacity |
|---|---|---|---|---|
| R-Studio | Yes ("R-Studio 9.3 and later can load VHD/VHDX") | **Yes.** The Known File Types list includes "Hyper-V virtual disk: .vhdx", .vmdk, .vhd, .qcow2 | **No.** "Using scan for Known File Types, R-Studio can successfully recover only un-fragmented files." A damaged VHDX is opened "as a byte-by-byte image" | Not documented |
| DMDE | Yes ("VHD / VHDX and VMDK formats are supported (without compression / encryption…)") | Not documented | **No.** "Raw recovery does not work properly for fragmented files (only the first file fragment is recovered correctly)" | Not documented |
| ReclaiMe Pro | VHD/VHDX of any type | Not documented | **No.** "Fragmentation is dangerous for carving because this approach allows you to extract only the first fragment." | Not documented |
| X-Ways | VMDK, VHD, VHDX, VDI ("Snapshot images can only be interpreted if the parent is available") | User-editable signatures (built-in list not obtainable) | Full text searched: no "BAT" / "block allocation" | Not documented |
| UFS Explorer | VMDK, VHD/VHDX, QCOW2, VDI… | Not documented | Full text searched: none | Not documented |
| Hetman | Reportedly mounts VHD/VHDX and AVHDX (search summary only) | Unverified | Unverified | Unverified |

By their own documentation, R-Studio, DMDE and ReclaiMe fail on fragmented files, so they find a deleted VHDX only when it is contiguous. None documents a BAT rebuild, fragmented-container reassembly or fake-capacity handling.

## Appendix C: capabilities that only closed tools offer

Survey of 27 November 2026, of capabilities next to amanecer's scope. The open-source column describes tools other than amanecer, except where a row names it. amanecer itself reads deleted files and deleted containers from ReFS 3.x directory pages that survive (row 2, in part).

Row 1 records libfsrefs as reading v1–v3 metadata, from its README on 27 November 2026. Row C5 of Appendix A, from the pass of 25 November, records v1 only. No test here ran libfsrefs.

Scope and method:
- **OSS state** was checked through the GitHub API (repo metadata, last push, README and file tree). Those rows are "verified": they rest on the README or tree itself. "Last push" is the `pushed_at` date, which is not always a code commit.
- **Closed-tool claims** come from general knowledge of vendor product lines. No vendor page was opened, so every closed-tool cell is **unverified**. Check each claim against the vendor's own page before relying on it.
- Several 2026 single-author repos with few or no stars turned up. Their READMEs are listed as claims only, without testing.

Verdicts: **ONLY-CLOSED**: no usable OSS. **OSS-PARTIAL**: OSS reads intact or healthy data, but nothing open repairs, recovers deleted data or reconstructs. **OSS-COVERED**: OSS is good enough for a responder.

| # | Capability | Closed tools (unverified) | Best OSS and its state | Verdict |
|---|---|---|---|---|
| 1 | ReFS: read intact volumes | R-Studio, UFS Explorer, ReclaiMe, DMDE, DiskInternals, X-Ways, Paragon | libyal/libfsrefs (pushed 2026-11-04; experimental, v1–v3 metadata); unsound/openrefs ("ReFS Linux kernel driver, FUSE driver and tools", pushed 2026-11-23); fox-it/dissect.refs is an empty placeholder (no README) | OSS-PARTIAL |
| 2 | ReFS: deleted or damaged-volume recovery (minstore B+ tree scan, old checkpoints, page carving) | ReclaiMe, R-Studio, UFS Explorer, DMDE, Klennet ReFS (unverified) | none found | **ONLY-CLOSED** |
| 3 | Storage Spaces / S2D pool reconstruction (simple, mirror, parity; slab map from SPACEDB) | ReclaiMe Pro, UFS Explorer RAID, R-Studio, Klennet Recovery, DiskInternals | none found. GitHub search "storage spaces" gives nothing relevant | **ONLY-CLOSED** |
| 4 | ZFS: deleted-file or lost-pool recovery (old uberblocks, txg rollback) | Klennet ZFS Recovery, UFS Explorer, ReclaiMe | openzfs/zfs (active, 2026-11-25): `zpool import -T/-F`, `zdb -R`; expert-only, no deleted-file carving; dissect.zfs is an empty placeholder | OSS-PARTIAL |
| 5 | Btrfs deleted-file recovery | UFS Explorer, R-Studio, ReclaiMe | `btrfs restore` / `btrfs-find-root` (upstream btrfs-progs, not checked here); fox-it/dissect.btrfs (2026-11-22) reads intact volumes | OSS-PARTIAL |
| 6 | APFS deleted-file or snapshot recovery | UFS Explorer, R-Studio, Disk Drill, EaseUS, iBoysoft | libyal/libfsapfs (2026-11-20), dissect.apfs (2026-06-18), sgan81/apfs-fuse (2024-08-13, stale): all read intact volumes and snapshots; none recovers deleted files through the checkpoint or object-map history | OSS-PARTIAL |
| 7 | HFS+ deleted-file recovery | most suites | libyal/libfshfs (2026-11-04) reads intact volumes; PhotoRec carves | OSS-PARTIAL |
| 8 | VMFS 5/6 read | DiskInternals VMFS Recovery, UFS Explorer, R-Studio, ReclaiMe | fox-it/dissect.vmfs (2026-03-24, VMFS5/6 parser); glandium/vmfs-tools (2016, abandoned, VMFS3/5 only) | OSS-COVERED for reading |
| 9 | VMFS deleted-VMDK or damaged-volume recovery | DiskInternals (deleted thick VMDK), UFS Explorer, ReclaiMe; services such as QueTek | none found | **ONLY-CLOSED** |
| 10 | Synology SHR / QNAP mdadm+LVM reassembly | UFS Explorer, ReclaiMe, R-Studio | mdadm + LVM (healthy members, assemble with known metadata); dissect.volume (LVM2, 2026-11-17) | OSS-COVERED when the md superblocks survive; OSS-PARTIAL when they are lost |
| 11 | Drobo BeyondRAID reconstruction | ReclaiMe Pro, UFS Explorer, R-Studio (claims vary, unverified) | none: GitHub search finds only management tools (petersilva/drobo-utils) | **ONLY-CLOSED** |
| 12 | Hardware RAID parameter detection (stripe size, order, parity rotation, delay) from raw members | ReclaiMe Free RAID, Runtime RAID Reconstructor, R-Studio, UFS Explorer, DiskInternals | none found as a maintained tool. GitHub searches returned nothing; scattered scripts exist but none was verified | **ONLY-CLOSED** |
| 13 | Exchange EDB: read intact | Stellar, Kernel, SysTools, Kroll PowerControls, Veeam Explorer for Exchange, DiskInternals | libyal/libesedb (2026-11-07) and dissect.database (ESE) read tables; no MAPI-level message export (MIME, attachments, folders); thecrazyufo/edb-converter-tool (0 stars, untested) | OSS-PARTIAL |
| 14 | Exchange EDB repair or dirty-shutdown recovery without eseutil; STM; export to PST | Stellar Repair for Exchange, Kernel, SysTools, DiskInternals | none | **ONLY-CLOSED** |
| 15 | MS SQL MDF/NDF: corrupt-file read and recovery, LDF log reading | Stellar Repair for MS SQL, Kernel, SysTools, ApexSQL, DiskInternals MSSQL | improvedk/OrcaMDF (C#, 2020-05-10, abandoned, SQL 2008-era formats); lobbenedesign/sql-recovery-phoenix (2026, 1 star, README says "Phase 0-3": page header, GAM/PFS, schema-less records); no OSS LDF reader found | OSS-PARTIAL (abandoned or experimental) |
| 16 | Access MDB/ACCDB repair (beyond Compact & Repair) | Stellar Repair for Access, Kernel, SysTools, DataNumen | mdbtools/mdbtools (2026-11-09) reads intact files; no repair or carving of damaged pages | OSS-PARTIAL |
| 17 | OLE/CFB (doc/xls/ppt) repair | Stellar Toolkit for File Repair, DataNumen, Kernel, OfficeRecovery | libyal/libolecf (2026-11-20), olefile, dissect.ole read intact files; LibreOffice salvages some files; no tool rebuilds a broken FAT or directory | OSS-PARTIAL |
| 18 | OOXML (docx/xlsx/pptx) repair | Stellar, DataNumen, Kernel | zip -FF / 7-Zip + manual XML fixes; LibreOffice tolerant import | OSS-PARTIAL (works in practice for ZIP-level damage) |
| 19 | MP4/MOV moov rebuild | Stellar Repair for Video, Grau Video Repair, Disk Drill | anthwlock/untrunc (2026-11-01, active; needs a reference file); ponchio/untrunc (2024-05) | OSS-COVERED (needs a reference file) |
| 20 | Photo/RAW repair (header transplant, partial JPEG) | Stellar Repair for Photo, JPEG-Repair (Hetman), PixRecovery | no maintained general tool found (searched "jpeg repair") | OSS-PARTIAL (ad-hoc scripts only, unverified) |
| 21 | QuickBooks QBW/QBB repair or extract | Stellar Repair for QuickBooks, QuickBooks File Doctor (free, closed), specialist services | Sigilweaver/OpenQBW (Apache-2.0 Rust reader, pushed 2026-11-27, new, untested); none for Sage | OSS-PARTIAL (QB) / **ONLY-CLOSED** (Sage) |
| 22 | Veeam VBK/VIB read | Veeam Explorers, Veeam Extract (free, closed) | dissect.archive `vbk.py` (in tree, 2026-11-16); GoToolSharing/vbkview (2026-07, unencrypted only) | OSS-PARTIAL: intact, unencrypted full backups; no VIB chain merge, no damaged-file repair, no encrypted backups |
| 23 | Acronis TIB/TIBX read | Acronis; UFS Explorer | TreadingTheTiber/acronis-tib-reader (README: sector-mode .tib, .tibx, v0.3.0); dissect.archive `tibx.py`; dennisss/acronis-tib (2018, stale) | OSS-PARTIAL (incrementals, encrypted backups and damaged files not covered) |
| 24 | Windows Server Backup (VHDX-based) + catalog | Windows itself; UFS Explorer | libvhdi / qemu read the VHDX; no OSS parser for the WSB catalogue (`GlobalCatalog`, `BackupSpecs.xml`) found | OSS-PARTIAL |
| 25 | BackupAssist, Macrium (mrimg), StorageCraft (spf) images | the vendors; UFS Explorer for some | none found | **ONLY-CLOSED** (not verified one by one) |
| 26 | BitLocker with known key | Passware, Elcomsoft, UFS Explorer, X-Ways | Aorimn/dislocker (2026-10-21), libyal/libbde (2026-11-01), dissect.fve | OSS-COVERED |
| 27 | BitLocker on a damaged volume (lost metadata, recover with key + FVEK from memory or a partial header) | Elcomsoft Forensic Disk Decryptor, Passware, UFS Explorer | dislocker accepts an FVEK file; no metadata-less reconstruction | OSS-PARTIAL |
| 28 | Hyper-V AVHDX chain merge | Hyper-V; UFS Explorer; R-Studio | qemu-img (VHDX differencing support is limited); libvhdi reads parent chains; dissect.hypervisor vhdx.py | OSS-PARTIAL. amanecer reads VHDX differencing chains and recovers a deleted AVHDX on its parent |
| 29 | Hyper-V VMRS/VSV/BIN memory state | Hyper-V, Magnet AXIOM, Belkasoft (memory conversion) | dissect.hypervisor `hyperv.py` parses the VMRS/VMCX key store; Volatility/vm2dmp-style conversion of VMRS is not open (unverified) | OSS-PARTIAL |
| 30 | VMware -delta / sesparse | VMware, UFS Explorer, DiskInternals | qemu vmdk.c; philippherkert/qemu-esxi8-sesparse (2026-10, patch for ESXi 8 reserved bits + journal replay, untested); libvmdk | OSS-PARTIAL |
| 31 | Lotus/HCL NSF | Stellar NSF to PST, Kernel, SysTools | libyal/libnsfdb (2026-11-12, experimental; libyal flags it as such) | OSS-PARTIAL |
| 32 | Thunderbird mbox / MBOX / EML recovery | many converters | Python `mailbox`, mb2md, PhotoRec carving | OSS-COVERED |
| 33 | OST → PST conversion | Stellar, Kernel, SysTools, Aspose | libpff / readpst export to mbox/EML; mkorthof/ost2pst is a wrapper around closed Aspose (README); pstfree (MIT) rebuilds and writes PST files, and OST-PST-Studio is built on it (not checked for OST → PST conversion) | OSS-PARTIAL. amanecer's `pst rebuild` writes PST headers and indexes; it does not convert OST to PST |
| 34 | VSS on ReFS volumes | Windows; UFS Explorer (unverified) | libvshadow (2026-11-26) handles VSS on NTFS; no ReFS-snapshot reader found | **ONLY-CLOSED** |
| 35 | Dropbox/OneDrive cache and sync DB recovery | Magnet AXIOM, Belkasoft, X-Ways | SQLite tools, dissect.target plugins, OneDriveExplorer (not checked here) | OSS-PARTIAL (unverified) |
| 36 | $LogFile / $UsnJrnl recovery | X-Ways, AXIOM, R-Studio | LogFileParser, MFTECmd, dissect.ntfs (2026-11-10) parse them | OSS-COVERED for parsing; **no OSS reconstructs file content from $LogFile redo records** (OSS-PARTIAL for that) |
| 37 | Ransomware decryptors | No More Ransom (free; mostly closed binaries from AV vendors), Emsisoft, Avast, Kaspersky | some families have OSS decryptors (for example per-family repos); no general framework | OSS-PARTIAL (family by family; not assessed) |
| 38 | Intermittently encrypted file salvage (LockBit/BlackCat-style) | Stellar/Disk Drill marketing only | amanecer `salvage` and `repair`; White Phoenix for PDF, Office and ZIP (Appendix A, D3). Catalogue of patterns: [intermittent-encryption.md](intermittent-encryption.md) | OSS-PARTIAL |
| 39 | E01/AFF4 | X-Ways, AXIOM, FTK | libewf, pyaff4 | OSS-COVERED |
| 40 | Klennet Carver-style fragmented JPEG/video carving | Klennet Carver, Belkasoft | PhotoRec (brute-force mode for fragmented JPEGs, [docs](https://www.cgsecurity.org/testdisk_doc/photorec.html)); Scalpel3 (arXiv 2608.20363) | OSS-PARTIAL |

### Notes on the closed-tool survey

- The large closed-only areas are **pool and RAID reconstruction**: Storage Spaces, Drobo, hardware RAID parameter detection, and lost SHR/mdadm metadata. The other is **recovering from damaged versions of modern copy-on-write file systems**: ReFS, VMFS deleted VMDKs, APFS, ZFS and VSS on ReFS. Open source reads healthy copies of all of these. It cannot recover deleted or damaged data from them.
- Database repair (EDB, MDF, ACCDB) is closed apart from abandoned or prototype readers. Exchange ESE pages are documented through libyal's reverse-engineered notes. SQL Server's page format is documented informally (OrcaMDF, community books).
- Backup formats are where most of the 2026 OSS activity is: dissect.archive (VBK, TIBX, VMA, WIM, XVA), acronis-tib-reader, vbkview. Coverage is limited to intact, unencrypted full backups.
- Unverified 2026 microrepos (SQL Phoenix, OpenQBW, edb-converter-tool, qemu-esxi8-sesparse, av200av/*) need testing before anyone relies on them. Some appear to target vendor-replacement SEO; av200av/* was not opened.

### Repositories opened for the closed-tool survey

GitHub API metadata, README or tree, 27 November 2026.

- https://github.com/libyal/libfsrefs, libfsapfs, libfshfs, libfsxfs, libfsext, libbde, libvslvm, libolecf, libnsfdb, libvmdk, libesedb, libvshadow, libregf
- https://github.com/unsound/openrefs (metadata only)
- https://github.com/fox-it (org listing); dissect.hypervisor, dissect.archive (file trees); dissect.database, dissect.vmfs, dissect.volume, dissect.fve, dissect.esedb (READMEs); dissect.refs and dissect.zfs (no README, i.e. placeholders)
- https://github.com/glandium/vmfs-tools, https://github.com/openzfs/zfs, https://github.com/sgan81/apfs-fuse, https://github.com/maharmstone/btrfs
- https://github.com/Aorimn/dislocker, https://github.com/anthwlock/untrunc, https://github.com/ponchio/untrunc
- https://github.com/mdbtools/mdbtools, https://github.com/improvedk/OrcaMDF, https://github.com/lobbenedesign/sql-recovery-phoenix (README)
- https://github.com/Sigilweaver/OpenQBW (README), https://github.com/TreadingTheTiber/acronis-tib-reader (README), https://github.com/dennisss/acronis-tib, https://github.com/GoToolSharing/vbkview
- https://github.com/mkorthof/ost2pst (README), https://github.com/philippherkert/qemu-esxi8-sesparse (README), https://github.com/petersilva/drobo-utils
- GitHub repository searches (sorted by stars) for: storage spaces, vmfs, drobo, raid reconstruct parameters, synology shr recovery, apfs/btrfs/zfs/hfs+ recovery, jpeg repair, office repair. Most returned nothing relevant.

Not opened: any vendor page. Every closed-tool attribution in Appendix C is unverified.
