# How each recovery works

## Deleted, fragmented virtual disks (`recover`)

**The problem.** A virtual disk file (VHDX, AVHDX, VHD, VMDK, qcow2 or VDI) deleted from a host NTFS volume leaves its bytes in free space. The record of where its pieces lay, the host MFT runlist, is often gone or overwritten. Parsers need an intact file. Carvers find the header but not the order of the pieces. DMDE's and ReclaiMe's manuals say their raw carving recovers only the first fragment of a fragmented file. The carvers that do reassemble fragments (PhotoRec's brute-force mode for JPEG, Scalpel3, Klennet Carver) target images, media, archives and documents, not virtual disk containers.

**The idea.** The guest's own file system knows where its metadata must be. Once the container's block table is read from the first fragment, part of the guest disk becomes readable. Its NTFS then supplies *anchors*: checks on the bytes at a known virtual-disk offset.

| Anchor | Check | Weight | Specific? |
|---|---|---|---|
| guest MFT record *n* | `FILE` magic and record number *n* | 1 | yes |
| `$MFTMirr` records 0–3 | same, from the mirror | 2 | yes |
| directory index block | `INDX` magic and the expected VCN | 2 | yes |
| boot sector and its backup | first 80 bytes equal | 5 | yes |
| first cluster of a guest file | file-type magic for its extension | 1.5 | yes |
| last bytes of a guest file | end marker for its type (`%%EOF`, ZIP end record, PNG `IEND`, JPEG `FF D9`, GIF `;`) | 1 | yes |
| each cluster of a text file | plausible text | 0.5 | **no** |

**Linux guests.** ext2/3/4 (`fs/ext4.py`) and XFS (`fs/xfs.py`) guests give anchors of the same kind. The layouts are from the kernel's ext4 on-disk format documentation (`Documentation/filesystems/ext4/`) and the *XFS Algorithms & Data Structures* document with xfsprogs' `libxfs/xfs_format.h`.

| Guest | Anchor | Check | Weight | Host-wide lookup |
|---|---|---|---|---|
| ext4 | superblock and each backup (groups 0, 1, powers of 3, 5, 7; or `s_backup_bgs`) | magic, UUID, `s_block_group_nr` | 5 | by group number |
| ext4 | backup group descriptor table | the fixed bitmap and inode-table locations | 2 | |
| ext4 | block and inode bitmaps | CRC-32C stored in the descriptor (`metadata_csum`) | 1.5 | |
| ext4 | inode *n* in its inode table | inode CRC-32C, which covers *n* and the generation | 1 | |
| ext4 | extent tree node (`0xF30A`) | magic, depth, tail CRC-32C bound to the owner inode | 2 | every `0xF30A` block, filtered by the CRC |
| ext4 | directory block | block 0: `.` names the directory's inode; others: leaf tail CRC-32C bound to it (htree index blocks give no evidence either way) | 2 | every leaf tail, filtered by the CRC |
| XFS | per-AG superblock, AGF, AGI | magic, UUID, AG number | 5, 3, 3 | AGF/AGI by AG number |
| XFS | inode B+tree and free-space B+tree blocks | magic, own disk address (`bb_blkno`), UUID, owner AG | 2 | by disk address |
| XFS | inode *n* in its chunk | `IN` magic, `di_ino` = *n* | 1 | by inode number |
| XFS | bmap B+tree block (`BMA3`) | own disk address, UUID, owner inode | 2 | by disk address |
| XFS | directory data, leaf, node and free blocks | own disk address and owner inode | 2 | |

File-content anchors (signature, end marker, text, ZIP/PDF/PNG structure) are the same for every guest file system. ext4 anchors that need checksums require `metadata_csum` (the mkfs default since e2fsprogs 1.43); XFS self-describing anchors require a v5 (CRC) file system (the default since xfsprogs 3.2.3).

**Older variants: ext2, ext3, ext4 without `metadata_csum`, XFS v4.** Without checksums, what is left are checks of self-consistency:

| Guest | Anchor | Check | Weight |
|---|---|---|---|
| ext2/3/4 | superblocks, backup descriptor tables | as above (they need no checksum) | 5, 2 |
| ext2/3/4 | directory block 0 | `.` names the directory's own inode | 2 |
| ext3/4 | journal superblock | magic `C03B3998`, superblock type, block size | 1.5 |
| ext2/3/4 | inode *n* in its table slot | in use, fields agree with each other, mode agrees with the type its directory entry records; extent header in `i_block` sane, or block pointers inside the volume | 0.25, weak |
| ext2/3/4 | extent node, indirect block, other directory blocks | header depth/entries; pointers inside the volume with no hole; `rec_len` chain tiles the block | 0.5, weak |
| XFS v4 | AG superblock, AGF, AGI | magic, AG number | 5, 3, 3 |
| XFS v4 | first directory data block | `.` entry names the directory's inode | 1.5 |
| XFS v4 | inode slot in an allocated chunk | `IN`, version, data-fork format fits the mode | 0.25, weak |
| XFS v4 | inode/free-space B+tree, bmap B+tree, other directory blocks | magic, level, record count, ascending chunk-aligned records; magic and entry chain | 0.5, weak |

*Weak* anchors pass for any structure of the same kind (any in-use inode, any directory block), so a placement on the wrong copy can satisfy them. Their total for one placement is capped at 2 (`Assembler.WEAK_CAP`), below the 2.5 needed to accept a voted placement and the 4 needed to confirm one. They also do not end or extend a fragment. They help choose among placements that other evidence supports; on their own they never make a file `intact`.

**FAT12, FAT16, FAT32 and exFAT guests** (`fs/fat.py`; Microsoft's FAT and exFAT specifications) go through the same guest interface: file list and extents from the FAT chains (exFAT `NoFatChain` files are contiguous), extraction, verdicts and anchors. The FAT type follows from the cluster count alone (under 4085 clusters FAT12, under 65525 FAT16, else FAT32), not from the label in the boot sector or the partition type. A FAT12/16 boot sector is accepted only when every BPB field holds a value the specification allows and each FAT is large enough for the cluster count. FAT12 entries are 12 bits (two in three bytes), FAT16 entries 16 bits, and the root directory is a fixed region between the FATs and cluster 2.

| Guest | Anchor | Check | Weight |
|---|---|---|---|
| FAT12/16 | boot sector | first 62 bytes equal (the Linux state byte 37 excepted) | 5 |
| FAT12/16 | each 4 KiB of either FAT copy | equals the other copy where that is readable | 1.5 |
| FAT12/16 | first cluster of a subdirectory | `.` with the directory's own first cluster, then `..` | 2 |
| FAT12/16 | fixed root directory region | well-formed entries; long-name checksums hold | 0.5, weak |
| FAT32 | boot sector and its backup (sector 6) | first 90 bytes equal (the Linux state byte 65 excepted) | 5 |
| FAT32 | FSInfo and its backup | `RRaA`, `rrAa`, `55 AA` | 2 |
| FAT32 | each 4 KiB of either FAT copy | equals the other copy where that is readable: the cluster chains | 1.5 |
| FAT32 | first cluster of a directory | `.` with the directory's own first cluster, then `..` | 2 |
| exFAT | main and backup boot regions | same boot sector, and the checksum sector repeats the boot checksum | 5 |
| exFAT | up-case table | its checksum from the root directory | 2 |
| exFAT | allocation bitmap | every cluster known to be in use is marked | 1.5 |
| FAT12/16/32, exFAT | other directory clusters | well-formed entries; long-name checksums (FAT) or entry-set checksums (exFAT) hold | 0.5, weak |

Through the container's block table, each anchor maps to an offset inside the container file. Placing a range of the file at a host offset is then testable: the anchors in that range either match or they don't.

Plausible-text checks are *not specific*: any text passes them, including text from other files. They can add to a placement's score, but they can't establish a placement on their own. A placement needs at least one specific anchor, unless it starts exactly at a host free-extent start, where the free-space map supplies the specific evidence.

**When the host still remembers the file.** If the host MFT still holds the deleted file's record, its runlist is exactly what an ordinary undelete uses. amanecer looks for records whose first extent starts at the located header, or at any alias of it on a wrapping drive. Several can: an older deleted file that once used the same clusters keeps its record. amanecer takes the one whose size and extension fit the container, and places every extent it lists. It then drops any extent that the guest's anchors contradict, for example where clusters were reused after deletion, and reassembles only what is left. `--no-mft-hint` turns this off.

**The loop** (`containers/common/assemble.py`, shared by every format):

1. Fragment 0 starts at the located header and runs as far as the host free extent allows. It is trimmed where anchors start to contradict it.
2. Find the first unmapped range of the container file. Candidate host positions come from three sources:
   - the starts of host free extents;
   - votes: a guest MFT record found anywhere on the host implies where its whole range lies, and likewise an `INDX` block by its VCN and a file-signature hit (searched at every sector, since a VHD's data blocks sit 512 bytes off the host's cluster grid);
   - the positions those votes imply.
3. Score each candidate: the matched weight minus the contradicted weight. Accept the best one that doesn't overlap an already placed fragment in host space. Its bounds come from the free extent it lands in, trimmed at contradictions.
4. If the best candidate overlaps earlier reassembled placements in host space, and every one of them scored lower, it displaces them. Their ranges become gaps again, and the displaced placement is not retried. This stops weak guesses, typically for overwritten ranges, from blocking the correct placement of a later range. The header, located pieces, MFT-record extents and seeds are never displaced.
5. Read the guest again through the larger map. That gives more anchors. Every reassembled placement is checked against them again and cut back before any sustained contradiction: a placement accepted early may meet inodes or directory blocks that only a later placement made known. The cut-off part becomes a gap, and the same placement is not retried there. A vote's base can be right for the tail of its range (a later true fragment) and wrong for its head, so a tail after the last contradiction is kept, from its first matching specific anchor on, when at least three such anchors match and none contradicts. Repeat until the file is mapped or nothing scores.

The record-number votes follow established practice: RecuperaBit (Lazzarotto, "RecuperaBit: Forensic File System Reconstruction Given Partially Corrupted Metadata", MSc thesis, Ca' Foscari University of Venice, 2016; https://github.com/Lazza/RecuperaBit) groups MFT records found on disk by the position of record 0 that each one's number implies (record x at offset p + x·record size), and matches `$INDEX_ALLOCATION` runlists against index records found on disk to infer the cluster base and the sectors per cluster, and RAID recovery orders stripe blocks by MFT record-number continuity (R-Studio, "Finding RAID parameters", https://www.r-studio.com/finding-raid-parameters.html). amanecer applies the same evidence through a container's block table to place the container's own host fragments.

**Evidence from inside files** (`fs/formats.py`). Where part of a guest file is already readable, its format says where its other parts must be:
- a ZIP or Office file's central directory gives every local header's offset and name;
- a PDF's xref table gives every object's offset;
- PNG chunks are length-prefixed and CRC-checked, so walking them predicts the next chunk header.

**Weighing evidence.**
- *Ambiguity.* A structural anchor that matches in several places on the host counts for less, divided by how many places match. Examples: a guest MFT record number found in the host's own MFT, in another VM, or in an old copy of the same disk. Votes are divided the same way.
- *Acceptance.* A voted placement needs at least 2.5 of net specific evidence, for instance a file's signature and its end marker.
- *Displacement.* A stronger placement may displace weaker ones it overlaps on the host.
- *Retries.* Gaps are retried in later passes, as more of the guest becomes readable.
- *Last resort.* Weaker placements (1.5), and, without a free-space map, plain continuations of a neighbouring fragment, are accepted only as a last resort. They are always reported as unconfirmed.

**Finding the container.** A VHDX is found by any surviving structure, each checked by its CRC-32C:
- the file identifier;
- either header;
- either region table.

A write after deletion that hits the first cluster does not hide it. A container that an in-use host MFT record still lists is a live file, and is skipped unless `--include-live` is given.

**ReFS hosts.** On a ReFS 3.x host (`fs/refs.py`) amanecer reads the metadata recovery needs and uses it as it uses NTFS's: a free-space map, a live-file check and runlist hints. Layouts of the volume header, superblock, checkpoint, ministore (B+-tree) pages and records, object table and directory records come from the libfsrefs documentation (J. Metz); the table list, container (band) translation and allocators are described by Prade, Gross and Dewald (*Forensic Analysis of the Resilient File System (ReFS) Version 3.4*, FSI: Digital Investigation 32, 2020) and Nordvik et al. (*Reverse engineering of ReFS*, Digital Investigation 30, 2019). Where those sources stop (3.14's container slot size, allocator row fields, file record header offsets, the 24-byte extent records and their sparse flag), the layout was read off ReFS volumes formatted and written by Windows 11 and every structure was checked against what Windows itself reported (see [research/validation.md](../research/validation.md)).
- *Addressing.* Metadata references and file extents hold virtual block numbers. The virtual space is cut into slots of twice the container size; slot *i* maps to the physical range in the container table's row *i* (slots 0 and 1 are identity-mapped). A page is accepted only if its header repeats the virtual address it was reached by.
- *Free-space map.* The medium allocator describes the whole volume in container-sized rows (a bitmap, or an all-free / all-used summary); ranges it hands to the container and small allocators (metadata bands), and rows flagged as reserved, count as used as a whole and are not refined: they never hold file data, and Windows' own volume bitmap reports them used. Every row's free count must equal its bitmap's zeros, every block must be described, and the pages of the current tables must come out allocated; otherwise the map is refused and recovery runs without one.
- *Live files.* All directory tables of the current checkpoint give each file's runlist; a container header at the start of a live file's first extent is skipped (`--include-live` keeps it).
- *Runlist hints and undelete.* ReFS writes a changed table page to a new place and frees the old one. Older versions of directory pages therefore survive in the metadata bands until reused, still listing files deleted since (name, size, runlist), and earlier states of files that grew. amanecer scans the metadata bands for pages whose table id is a directory's and whose header names the address it was found at, and offers each file found there as a runlist hint, the way an MFT record is offered on NTFS (the assembler picks the hint that fits and checks every extent). `amanecer undelete` reports these files on a ReFS volume, with the allocators' view of which of their blocks were reused since.
- *Not used:* checksums (CRC32C on superblock and checkpoint, CRC64 on pages) are not verified; the self-address check stands in. ReFS 1.x/2.x, the block reference count table (block cloning: a cloned range belongs to several files), the integrity-stream state and the log are not read.

**The host's free-space map.** It is used only if `$Bitmap` marks NTFS's own system files as in use. On a wrapping counterfeit drive it usually does not, and amanecer then works without it. Mapped ranges that the host has since reallocated are reported as unconfirmed.

**Where a fragment ends.** If anchors contradict a placement, the fragment ends just before the first *sustained* contradiction, meaning several in a row. The stretch between the last confirming anchor and that point has no evidence either way. Fragments are long, so it is assigned to the continuing fragment.

**Unconfirmed ranges.** Some ranges of the container file have no evidence fixing their placement:
- a boundary between two adjacent fragments that is not at a host free-extent edge and has no anchors near it;
- a whole placement whose net specific evidence is weak, under 4.

Other unconfirmed ranges come from the weighing rules above: ranges the host has since reallocated, ranges two parts claim on a wrapping drive, and last-resort placements. All of them are reported in `report.json` as `unconfirmed_file_ranges`. Content checks also verify PNG chunk CRCs and ZIP member CRCs over the whole file, so a file whose middle was overwritten is `damaged`, not `intact`. A guest file that touches one gets the status `unconfirmed` instead of `intact`, even if all its content checks pass. A file whose every byte is at a confirmed placement is `intact` only if a content check covering it ran and passed (start signature and end marker, or its internal checksums); with no such check for its type it is `complete (unchecked)`. In the test suite, no file amanecer labels `intact` is wrong (`false-intact 0` in every case); the "Results" table in the README gives the exact figures.

**When fragment 0 holds no guest file system.** A running guest allocates container blocks in the order it first writes them, so the guest's MFT can sit in any block of the file. If nothing guest-side is readable from fragment 0, the assembler seeds from host-wide searches of free space:
- A **GPT header** places virtual block 0 and supplies the partition starts and sizes.
- An **NTFS boot sector** places its block. It is matched to the GPT partition whose size fits the volume and whose start equals the boot sector's *hidden sectors* field, which Windows sets. Primary and backup boot sectors are identical, so both roles are tried.
- **MFT record 0** places its block. It must point to the boot sector's `$MFT` location.
- An **MBR**, when no GPT is found, is searched by the sector count of a partition that would fit a volume found below, which is far more specific than its `55 AA` signature.
- An **ext2/3/4 superblock** (magic at offset 56) places its block: `s_block_group_nr` says whether it is the primary (group 0, at volume offset 1024) or which group's backup. Backups must carry the primary's UUID. The descriptor table that follows each is then checked by the usual anchors.
- An **XFS superblock** (`XFSB`) places its AG's block; the AGF one sector later names the AG (`agf_seqno`), and secondary AGs must carry the primary's UUID.
- A **FAT32 or exFAT boot sector** places its block, at the partition whose size fits and whose start equals the recorded hidden sectors or `PartitionOffset` when these are set. A **FAT12/16 boot sector** is found by its label (`FAT12   ` or `FAT16   ` at offset 54) and accepted only when its BPB passes the checks above; it is placed the same way by its hidden sectors. Its FAT follows by continuation (the FAT search looks for FAT32-width entries).

Each combination is scored by the anchors the guest volume then confirms (weak anchors capped as above), and the best set per volume is kept. Fragment 0 is then bounded by anchors again. It is fixed only up to its last confirming specific anchor; beyond that, the host may hold other blocks of the same container (blocks out of virtual order), which contradict nothing, so the rest up to the first sustained contradiction is kept as a continuation that a stronger placement for the same host range displaces. Then the normal loop runs.

**Outputs** record, for every extent, where it came from and how many anchors confirmed or contradicted it.

### Formats

| Format | Located by | Block table | Notes |
|---|---|---|---|
| VHDX (MS-VHDX) | `vhdxfile` identifier with a valid header or region table | BAT payload entries; `PAYLOAD_BLOCK_ZERO` blocks read as zeros | a dirty log is replayed by default (see *VHDX log replay*); `--no-log-replay` turns it off |
| AVHDX / VHDX differencing (Hyper-V checkpoint) | as VHDX; `HasParent` in the file parameters | as VHDX, plus each chunk's sector bitmap block for `PARTIALLY_PRESENT` blocks (one bit per logical sector) | parent named by `parent_linkage` in the parent locator (2.6.2.6) = the parent's `DataWriteGuid`; merged (see *Differencing chains*) |
| VHD dynamic or differencing | footer copy at offset 0, then the `cxsparse` dynamic header (Virtual Hard Disk Image Format Specification) | big-endian BAT of sector offsets; data follows each block's sector bitmap | differencing: the bitmap (MSB first) says which sectors the child holds; parent named by Parent Unique Id = the parent footer's Unique Id |
| VHD fixed | `conectix` footer at the end of the file | identity: the file is the disk | LBA 0 is located as a partition table whose first partition holds a boot sector: directly before the footer, or where a host record of the deleted file puts it (the record must have the file's size and place the footer where it was found, and both must read through its extents), or at a cluster in free space |
| VMDK monolithic sparse (VMware Virtual Disk Format 1.1) | `KDMV` sparse extent header | grain directory → grain tables → 64 KiB grains; falls back to the redundant directory | delta links: `parentCID` in the descriptor = the parent's `CID`; GTE 1 is a zero grain when the zeroed-grain flag is set |
| VMDK stream-optimized, also inside an OVA | `KDMV` header with the compressed and markers flags (inside a tar, at a 512-byte boundary) | grain markers (LBA, size, zlib stream); grain directory in the header area (qemu-img) or at the end with a footer (VMware) | reassembled by following markers, see *Compressed blocks* |
| qcow2 v2 / v3 (QEMU docs/interop/qcow2.txt) | `QFI\xfb` header with a consistent L1 size | L1 → L2 tables; standard, zero-flagged and compressed clusters (deflate or zstd); extended L2 subcluster bitmaps | backing file named in the header (no identifier: matched by name, or by size if unique); refcounts read to warn where they and the L2 tables disagree, and to bound the file while L2 tables are unread; internal snapshots each readable as their own guest (`--snapshot`); legacy AES and LUKS1 encryption with a user key (see below) |
| VMDK descriptor sets: monolithicFlat, twoGbMaxExtentSparse, twoGbMaxExtentFlat, vmfs, vmfsThin, and delta links of these (VMware Virtual Disk Format 1.1, *The Descriptor File*) | the text descriptor (`# Disk DescriptorFile`), also resident in a host MFT record | the extents in descriptor order: FLAT/VMFS raw at their sector offset, SPARSE through each extent's own grain directory, ZERO as zeros | one *composite* file (see *VMDK descriptor sets*); the recovered set is written as descriptor plus extent files; VMFSSPARSE (COWD), SEsparse and raw device maps are recognised, not read |
| VDI (VirtualBox VDICore.h, header 1.1) | signature `0xBEDA107F` at 0x40 | u32 block map: stored block index, `~0` free, `~1` zero | differencing: `uuidLinkage` = the parent's `uuidCreate` |

A new format supplies only a `Layout`, meaning virtual block → file offset, and a header finder. See [adding-a-container.md](adding-a-container.md).

### qcow2 internal snapshots

`qemu-img snapshot -c` records each snapshot in the snapshot table (qcow2.txt, *Snapshot table*): its ID and name, date, VM clock, VM state size, virtual size, and the offset and size of its own L1 table. The snapshot's L1 maps the guest as it was; clusters are shared with the active state until either side writes them. `recover --snapshot ID|NAME|all` rebuilds each requested snapshot as its own output (`qcow2NN_<offset>-snapshot<ID>/`: rebuilt container, guest.raw, report, file verdicts), next to the active state; the report lists every snapshot's metadata (`format_details.snapshots`). The same assembler places the file's fragments, through the snapshot's L1 instead of the header's.

A snapshot taken after the image grew writes its table and L1 copy at the end of the file, often in a later fragment than the header. If that table does not follow the header on the host, host free space is searched cluster by cluster for a snapshot table that passes its structure check (cluster-aligned L1 large enough for the disk, sane extra-data and string sizes, printable ID); a single hit is taken as located, with the L1 tables beside it where they pass their own check. While the table is unread, the active state stands in, and the report says so if the snapshot was never found (`snapshot_not_found`), rather than passing the active guest off as the snapshot.

### qcow2 encryption

`crypt_method` 1 is QEMU's legacy AES: AES-128-CBC per 512-byte sector, the key the passphrase's first 16 bytes, the IV the *guest* sector number (plain64). `crypt_method` 2 is LUKS: a LUKS1 header inside the file, located by the header extension `0x0537be77`; each sector is encrypted with the IV of its *host-file* sector number. With `--passphrase-file`, the key slots are opened as LUKS1 specifies (PBKDF2, anti-forensic merge of the stripes, master key digest); legacy AES has no key check, so the key is accepted only if the first stored clusters decrypt to something structured (a zero run, a boot or partition signature). The readers use AES in XTS or CBC with plain, plain64 or ESSIV IVs. The Python reference uses the optional `cryptography` package from the `[crypto]` extra. The key is never printed or written to the report.

Encrypted clusters hold no guest anchors on the host. The layout gives the assembler a decryptor, and guest anchors are checked through it at every candidate placement (LUKS needs only the file offset; legacy AES the guest offset of the cluster the L2 table names there). Without a key, or with a wrong one, the container is still located and rebuilt from its own metadata, and the report says the guest is unreadable ciphertext: no guest volume, no file verdicts.

### VMDK descriptor sets

A set is a small text descriptor and the extent files it names. On NTFS the descriptor is usually resident: its text lies inside its MFT record, so it survives deletion as long as the record is not reused, and it is read with the record's update-sequence fixups applied. Each distinct descriptor found on the host is one candidate.

The shared assembler maps one file. A set becomes one *composite* file: extent k occupies composite offsets from k × stride, with the stride a power of two larger than the host image, so no placement can run from one extent into the next. The layout maps virtual blocks into that space (block size the GCD of extent sizes, flat offsets and grain sizes, at most 1 MiB). Then:
- **a flat extent 0** starts at the guest's sector 0, found in host free space: a GPT whose backup header is at the disk's last sector, or an MBR or boot sector whose partition holds a file system boot sector. Later flat extents are placed like any fragment, by guest anchors.
- **a sparse extent** starts at a `KDMV` header whose capacity is the extent's size. Split extents are mostly the same size, so several headers fit: a host MFT record (deleted, still present) whose file starts at the header and has the extent's name settles it. Otherwise each assignment (up to 24) is assembled and the one whose guest files verify best is kept, and the report says the order was inferred. A sparse extent that fits inside the host free extent holding its header, by its own grain tables read in place, is taken whole; else only its metadata.
- **delta links** name their parent by `parentCID`: sets chain with sets and with monolithic sparse parents, as other differencing disks do.

### Compressed blocks

qcow2 compressed clusters and stream-optimized VMDK grains are not at a fixed offset per block, and their bytes are not the guest's, so guest anchors cannot land in them. A `Layout` lists them separately (`compressed`), and every compressed block is its own piece of evidence: placed right, its bytes are **one complete stream** that inflates to exactly one block. "Complete" matters: garbage after a fragment boundary often keeps a deflate decoder going for a while, so a stream must reach its end, and a zlib stream's Adler-32 must match (`containers/common/codec.py`). A VMDK grain also carries its LBA in the marker before it, which is checked too.

**Stream-optimized VMDK** (`containers/vmdk/stream.py`) is reassembled by its own walker rather than the shared loop, because every grain identifies itself:
1. From the header, follow the stream marker by marker while each grain inflates (and, if the grain directory is readable, sits at the file offset the directory gives it).
2. Where the walk stops, a host fragment ended. Search the host for grain markers (a sector-aligned LBA and size followed by a zlib header) whose LBA continues the sequence.
3. If the grain at the stop point has a readable marker but its data runs past the boundary, join it from both sides: the split must fall on a host cluster boundary in both fragments, and the joined stream must inflate. Otherwise the boundary lies exactly at the grain start and the next fragment starts with a grain.
4. If neither works (the clusters were overwritten), continue at the next grain found anywhere by its LBA; the lost stretch is reported, and the grain directory, if readable, still gives the file offsets.

An OVA is a tar archive; its disk starts at a 512-byte boundary after its tar header and is found and handled the same way.

### Differencing chains (`containers/common/chain.py`)

A Hyper-V checkpoint (`.avhdx`), a VHD differencing disk, a VMDK delta link, a qcow2 overlay or a VDI differencing image holds only what the guest changed. `recover` reassembles every container on the host as usual, then, for each child:
1. finds its parent among the recovered containers and the files given with `--parent`, by the identifiers the formats record (VHDX `parent_linkage` = parent `DataWriteGuid`; VHD Parent Unique Id; VMDK `parentCID`; VDI `uuidLinkage`). qcow2 records only a file name: it is matched against host MFT names, else by virtual size when exactly one candidate fits, and such weak matches are reported as `name+size`;
2. reassembles the child again with the guest read through the parent, so its guest NTFS is complete and yields more anchors;
3. writes `chain-<child>/guest.raw`, the merged guest, and `chain.json`: the layers, how each was matched, bytes served by each layer, and per block of the child which layer it comes from (`child`, a parent, `zero`, `mixed` or `absent`).

The merge is per block, or per sector where the format keeps sector bitmaps (VHD, VHDX) or subcluster bitmaps (qcow2 extended L2). An explicit zero block in the child (VHDX `PAYLOAD_BLOCK_ZERO`, qcow2 zero flag, VMDK zero grain, VDI zero block) reads as zeros and hides the parent. Everything else falls through to the parent, recursively. Per-file verdicts on the merged guest use each layer's own mapping and unconfirmed ranges.

**Sector bitmaps come first.** Until the sector bitmap of a partially present VHDX block is read, which of the block's sectors the child holds is a guess (non-zero sectors are taken as the child's). Guest structures read through that guess match wherever the same structures lie on the host: another virtual disk made from the same template holds MFT records with the same numbers. A block placed there confirms itself, because the guest is then read through it. So anchors inside blocks whose bitmap is unread place nothing as long as something else can be placed; the bitmap block is placed by its own check (every partially present block has a bit set, absent blocks have none). Only when a pass places nothing are those anchors used. A placement dropped because nothing supports it any more is not tried again for the same file range, also when it began inside a larger gap.

**A bitmap that is not confirmed.** If the sector bitmap of a partially present block lies in a file range whose placement nothing confirms, the bitmap may be another file's, and so may the choice between child and parent for every sector of the block. Files with bytes in such a block are `unconfirmed`, whichever layer the bytes come from (VHDX).

### VHDX log replay (`containers/vhdx/log.py`)

A VHDX writer records metadata updates (and sometimes payload) in the log before applying them in place (MS-VHDX 2.3). If it stopped in between, the header's `LogGuid` is set and the file is inconsistent until the log is replayed. amanecer replays it by default:
1. find every entry in the log region with signature `loge`, a valid CRC-32C over the whole entry, and the header's log GUID, and check each descriptor's and data sector's sequence number;
2. take the active sequence: the valid entry with the highest sequence number, walked back to the entry its `Tail` field names, with consecutive sequence numbers in between;
3. apply its data descriptors (leading 8 bytes + 4084 data bytes + trailing 4 bytes = one 4 KiB sector) and zero descriptors, in order, as an overlay. The recovered file itself is not changed. The BAT and metadata are then read again through the overlay.

`recovered.vhdx` stays exactly as found. `recovered-replayed.vhdx` has the log applied and both headers rewritten with an empty log, so other tools open it without replaying. `report.json` (`format_details.log_replay`) lists the entries, sequence numbers, sectors written, bytes zeroed and the file offsets touched. `--no-log-replay` turns replay off; the dirty log is then only reported.

**Older versions.** When the header says the log is dirty but nothing could be applied (no complete active sequence survives because the log region was lost or overwritten, or `--no-log-replay` was given), the guest is a consistent earlier state of the disk and its last changes may be missing. Files that would otherwise be `intact` (including `intact (checksums)` and resident ones) are then reported `intact (older version)`: their bytes are a real, byte-exact earlier version, possibly not the last one. `report.json` names the reason (`format_details.newer_version_may_exist`). Limitation: when the header itself is gone (headerless recovery), amanecer cannot know a log existed, and such files are still called `intact`; the synthetic harness counts these apart (`older_version_unlabelled`).
## When the container's own metadata is gone (`recover --headerless`)

**The problem.** Writes after the deletion can destroy every copy of a container's header, its region tables and its block table, while most payload blocks still lie in host free space. Nothing then says which host bytes belong to which virtual block. `recover` finds no container. A carver finds guest files stored in one piece.

**The idea.** The assembler needs a *layout* (virtual block → container file offset) only to translate anchors. With the identity layout on the guest's virtual disk, every guest range is itself a "fragment" to be placed on the host, and the same anchor machinery places it. What the container would have said is replaced by the guest's own structures (`containers/common/guest.py`):

1. **Locate the guest.** Find NTFS boot sectors in host free space (the host's own excluded). Its *hidden sectors* field, or a GPT found in free space whose partition fits the volume, gives the volume's offset on the virtual disk.
   Other guests are found by the structures the container assembler already seeds a guest from when fragment 0 holds none: an ext2/3/4 primary superblock (`s_block_group_nr` 0), XFS's AG 0 superblock with the AGF after it naming AG 0, a FAT32 or FAT12/16 boot sector or an exFAT boot region. The volume's offset is a GPT partition found in free space that fits its size, the start the volume records (FAT hidden sectors, exFAT `PartitionOffset`), or 0.
2. **Seed it.** Find copies of MFT record 0 in free space whose `$DATA` runlist starts at the boot sector's MFT cluster, whose `$Bitmap` (record 6) has one bit per cluster of that volume, and which are followed by at least eight consecutively numbered records. That rejects `$MFTMirr` and other volumes' MFTs. Each such copy (an older copy of the same disk gives another) starts one reconstruction, with the boot sector, MFT records 0–7 and any GPT placed as small fixed seeds.
   For the other guests the seeds are the structures that name their own place in the volume, each cut to a 64 KiB window (the smallest container block): ext's primary superblock with its descriptor table, a backup superblock that carries the primary's UUID and names its group, and (without metadata_csum) the start of group 0's inode table, found by the root and `lost+found` directory inodes in their slots; each XFS AG's superblock copy whose AGF names the AG; the FAT12/16/32 or exFAT boot sector, the first FAT (FAT32 and exFAT: media descriptor and end-of-chain entries) and the exFAT root directory (its allocation-bitmap entry, whose length follows from the cluster count). Of the combinations for one volume, the one the guest's own specific anchors confirm best is kept; a volume that no combination makes readable is dropped. A FAT backup boot sector (sector 6 or 12 of the same volume) does not start a second reconstruction.
3. **Place the rest** with the normal loop. Candidates are votes, free-extent starts, a continuation of each neighbouring placement, and the *next block*: containers store only blocks that were written, one after another, so the block holding the first anchors of a gap is proposed right after the block of the placement before it (with or without a 512-byte VHD sector bitmap between). A placement must lie in host free space, and never runs across host space another placement holds.
4. **Infer the block size.** A first, unclipped pass gives anchor-confirmed spans. Data inside one span is host-contiguous, so a span crosses a container block boundary only where two consecutive blocks happen to be stored consecutively. The smallest power of two (64 KiB to 256 MiB) that no confirmed span crosses is taken, and the guest is assembled again with every placement clipped to one block. In practice this is often wrong: on containers written front to back nearly every span crosses block boundaries, so the result is too large (16 MiB for 64 KiB VMDK grains or 1 MiB VHDX blocks) or nothing.
5. **VHD sector bitmaps.** If most confirmed placements that start on a block boundary have a VHD sector bitmap (0xFF bytes, then zeros) in the 512 bytes before them on the host, the guest is assembled once more with continuations across a block boundary skipping those 512 bytes.
6. **Front-to-back layouts.** `qemu-img convert`, a VMDK filled grain by grain and most tools that create a container from a disk store every written block in virtual order, one after the other, and nothing for the others. The guest's allocation map says which blocks those are: a block that holds no allocated cluster holds no live file and is taken as not stored. The map is the guest's `$Bitmap` if it marks NTFS's own files and the clusters of nearly every file extent as in use; otherwise it is rebuilt from the clusters every in-use MFT record claims. For the other guests what matters is which blocks were ever written, since a container written front to back stores exactly the blocks that are not all zeros: ext's block bitmaps (checksum-verified with metadata_csum) without the unused part of each inode table, which mkfs allocates but leaves zero, plus the slots of in-use inodes; XFS's by-block free-space B+tree of each AG, inverted, except the internal log (64 MiB on volumes of 300 MiB or more, and zero beyond its last record header); the FAT boot sectors, the non-zero pieces of each FAT, and every cluster the FAT12/16/32 FAT marks in use or the exFAT allocation bitmap marks. To these are added every file extent, every anchor's range, and per kind the structures written at creation (ext's backup superblocks, descriptor and reserved descriptor blocks, bitmaps and journal; XFS's AG headers). Read through the true block table, this predicts the stored blocks exactly on 12 of the 14 Linux and FAT cases and with one extra block on the other two. With it, the container is modelled as a file of the needed blocks in order (with a 512-byte bitmap before each for VHD), and assembled like a container whose block table survived: fragments run to the ends of host free extents instead of block by block. Each likely block size is tried: the inferred one and the formats' defaults (64 KiB VMDK grains and qcow2 clusters, 1, 8, 16 and 32 MiB VHDX blocks, 2 MiB VHD blocks, with and without sector bitmaps). The assembly whose confirmed placements the guest's specific anchors agree with best (matches minus twice the contradictions) is kept, but only if it beats the block-by-block assembly by more than 5 %: where both explain the anchors about equally, the blocks may lie in any order (Hyper-V) and the front-to-back model would decide unanchored blocks on its own. Blocks of a front-to-back container that hold allocated but all-zero clusters are not stored either; each such block shifts the model by one block until the next anchor corrects it.
   For the other guests the maps are read through the block-by-block assembly, which may have left parts of them unplaced. The best front-to-back assembly therefore reads them again, and while that changes which blocks are stored, the guest is assembled once more with the new set (at most three times); the result must still beat block by block by the same margin.
7. **Clipping, for the other guests.** When no front-to-back layout wins, the block size placements are clipped to is chosen by the anchors as well: 1, 2 and 32 MiB are each tried against the current assembly (inferred size or unclipped), and the one with the best agreement is kept. A single unbounded continuation across a block boundary defeats the inference of step 4, and with blocks in random order that leaves most of the guest unplaced.

**Results** (`tests/run_cases.py`, headerless cells; container headers and block table overwritten, the container's MFT record wiped). The per-case counts are in the [recovery matrix](../research/validation.md#synthetic-recovery-matrix). Containers stored front to back in blocks of 1 MiB or more recover all or nearly all of their files; 64 KiB VMDK grains and blocks in random order recover few. No file is falsely `intact`. The weak cells have two causes. In 64 KiB VMDK grains the maps read through the first assembly do not say which grains are stored, and the front-to-back assembly then scores no better than block by block, so it is not chosen (read through the true block table, the same model places every grain: the prediction is exact). With blocks in random order every block must be placed by its own anchors, and text file data gives none.

Verdicts follow the same rules as `recover`. Mapped bytes that look random are also marked unconfirmed (see the next section). When the container block size is unknown and an ext guest has no metadata checksums, recovered file placements are unconfirmed. A file in an unconfirmed range can qualify as `intact (checksums)` if its own checksums cover it. The outputs are `guest.raw`, the report and the files. `recover` runs this automatically when it finds no container. `--headerless` runs it as well.

## Partly encrypted containers in place (`repair`)

**The problem.** Ransomware often encrypts only part of a large file: its head, fixed stripes of any size, a percentage spread over the file, a fixed number of chunks, or chunks at growing gaps ([research/intermittent-encryption.md](../research/intermittent-encryption.md) catalogues the layouts). A virtual disk hit this way keeps most of its payload, but its block table may be partly ciphertext, and so the map from virtual blocks to file offsets.

**Detection, without assuming a pattern.** Every structure is checked on its own terms (`containers/repair.py`):
- the file identifier, both headers and both region tables, by signature and CRC-32C. A region table whose CRC fails is still used if its BAT and metadata entries read sanely;
- the metadata table, by signature and items; if lost, it is searched for at 64 KiB steps;
- the BAT, if no region table says where it is, by searching 1 MiB steps for the most valid entries;
- each 8-byte BAT entry, by its reserved bits, its state, and its offset (inside the file, not shared with another entry).

The report gives the byte entropy next to each failed check, so ciphertext (about 8 bits per byte) can be told from zeroing. Entropy alone proves nothing: compressed payload is just as random. If the metadata is lost, the block size is taken from the spacing of the valid entries' offsets, or else inferred as above.

**Placement.** A failed entry is *unknown*, not absent. Blocks with valid entries are fixed pieces; blocks whose entries say "not present" are not needed. The payload slots no valid entry claims (a grid of the block size, its phase taken from the valid entries) stand in for host free space, and the guest loop of the previous section places the unknown blocks: by exact-match anchors, and by neighbour continuity (the block after a placed block, in the slot after its slot). If no entry survives to fix the grid, a first pass places blocks by anchors alone, its placements vote for the grid's phase, and the guest is assembled again on that grid.

**Verification.** Encryption also hits payload, where entropy cannot tell ciphertext from compressed data. Every mapped 4 KiB chunk that looks like ciphertext is marked unconfirmed (`core/entropy.py`): it does not compress; or it is mostly ASCII but holds a run of control or high bytes; or a random-looking 256-byte window sits next to text or zeros. A file touching such a range is `intact` only if its own checksums cover every byte and pass: a PNG whose CRC-checked chunks run exactly to its end, or a ZIP-based file (DOCX, XLSX, ...) whose members all pass their CRC-32 and tile the file up to a central directory that ends it. Such files get the status `intact (checksums)`; the same rule lifts `unconfirmed` files in `recover`.

`repair` writes `guest.raw`, the report (with the structure findings and the BAT entries recovered) and, with `--extract`, the files. With `--write-container` it also writes `repaired.vhdx`: a copy with the recovered BAT entries written back and, where they failed their checks, the file identifier, both headers, both region tables and the metadata region rebuilt (`containers/vhdx/rebuild.py`). Each value comes from the best surviving source: a structure that passes its CRC, the other copy (headers and region tables are kept twice), a metadata item whose table entry is still sane, and otherwise inference:
- BAT location: the region table, else the 1 MiB block with the most well-formed payload entries (log blocks, recognised by their `loge`/`data` signatures, are skipped: they may hold copies of BAT sectors);
- block size: the spacing of the payload offsets;
- virtual disk size: the guest's own structures, read through the BAT (GPT backup header LBA; a bare NTFS volume's sector count plus its backup boot sector; ext block count; XFS data blocks; MBR last partition end as a lower bound), else the last present block;
- logical sector 4096 if the guest's GPT header lies at byte 4096, else 512; physical sector 4096; a new page 83 GUID;
- the parent locator only from a surviving item (it cannot be inferred: a differencing disk whose locator is lost is written without one, and the report says so);
- headers rebuilt with an empty log (LogGuid zero), at the log offset a surviving or damaged header names, else a free 1 MiB slot.

The report (`container_rebuild`) lists what was rebuilt and where each metadata value came from. The tests damage each structure in turn, and all of them together, on two cases; every repaired copy passes `qemu-img check` and its guest mounts read-only.

For a Hyper-V checkpoint, `repair` reads the child's raw payload. It includes the physical bytes of partially present blocks and fills absent blocks with zeros. A rebuilt copy retains the surviving parent locator and sector bitmap. If the locator is lost, the rebuild report records its absence and the rebuilt copy remains a differencing disk. Use `recover --parent` to apply the checkpoint's bitmap and read the inherited sectors from its parent.

## Counterfeit capacity (`capacity`, `recover --capacity`)

**The problem.** A fake drive reports, say, 2 TB but holds 32 GB of flash. Writes past the real capacity *R* are either:
- **discarded:** they read back as zeros or a constant;
- **wrapped:** a write to *x* lands on *x mod R* and overwrites what was there.

Existing tools test a live device by writing to it. f3probe tells wrap from discard ("limbo") on a live device, and f3's documentation calls wraparound drives rare. After the fact, only an image is left.

**Detecting wrap.** For candidate periods *P* (powers of two and common marketing sizes):
1. Sample non-constant chunks past *P*.
2. Compare each with the chunk *P* bytes lower. A genuine drive matches by chance almost never; a wrapping drive matches nearly always.
3. Take the smallest period above 90% as *R*.

**Detecting discard.** Find where non-constant data ends. On its own that is ambiguous, because a half-empty disk looks the same. It counts as discard only if the host file system marks clusters past that point as allocated, meaning data was written there but not kept. The result is a lower bound: stored space that was never written looks the same as discarded space.

**Recovery.**
- **Discard:** the image is viewed through `CappedImage(mode="discard")`. Bytes past *R* read as zeros and give no anchor evidence either way, so they don't refute placements.
- **Wrap:** reads past *R* are taken modulo *R*. A search hit at physical offset *p* appears at every alias *p + kR*. All aliases read the same bytes, but only one of them is in a host free extent of the right size, so a placement must land in free space when the host's free-space map is known. On a wrapping medium the host's own metadata is often overwritten too. Without a free-space map, boundaries in anchor-free stretches can't be fixed and are reported as unconfirmed.

Per-file verdicts report the share of each file that was stored. In wrap mode, bytes past *R* may or may not have survived, and only the content checks can tell. Any slot, below *R* too, may also have been overwritten by a later write to one of its aliases, and a start and end check cannot see a changed middle. So in wrap mode a file is `intact` only when a checksum over its whole content holds (ZIP members, PNG chunks); every other complete file is `unconfirmed`.

## PST/OST with a destroyed head (`pst rebuild`, `pst export`)

**The problem.** The PST header holds the roots of two B-trees: the block index (BBT) and the node index (NBT). Lose the first few KiB and no reader can open the file, although most of the data may be intact. That happens with partial encryption, a partial overwrite or a truncated copy. libpff, libpst and Microsoft's outlook-pst all refuse a file with a bad header signature or CRC.

**Self-identifying structures** ([MS-PST] 2.2.2.7–2.2.2.8):
- Every data block ends in a 16-byte trailer: its size, a signature, a CRC-32 and its block ID. The signature binds the ID to the block's file offset.
- Every B-tree page ends in a trailer with its page type (twice), a signature, a CRC and its ID.

`rebuild` works in three steps:
1. Scan every 64-byte boundary for block trailers. Keep those whose signature matches their own offset and whose CRC is correct. The chance of a false hit is about 1 in 2^48.
2. Scan every 512-byte boundary for B-tree pages and collect the NBT leaf entries. When a node appears on several pages, the page with the highest ID, the newest, wins.
3. Write a new BBT built from the verified blocks, and a new NBT, after the end of the file. Then write a fresh header with valid CRCs.

libpff has a related scan for deleted items (`pffexport -m recovered`), but it runs only after the original header has been parsed, and it keeps its results in memory.

**When folder tables are lost too,** standard readers open the file but show empty folders, because they list a folder's messages from its contents table. `export` doesn't use those tables. It walks the NBT for every message node and decodes it, then finds its folder through the node's parent ID. It decodes:
- NDB blocks and data trees ([MS-PST] 2.2.2.8);
- the **permute and cyclic encodings**, with the table taken from [MS-PST] 5.1 and the algorithm from 5.2;
- the heap-on-node, BTree-on-heap and property context (2.3.1–2.3.3);
- the **table context** (2.3.4), for the recipient table;
- attachments from the message's subnodes, including **embedded messages**, which are written as nested `*.msg/` folders;
- **compressed RTF bodies**, decompressed per [MS-OXRTFCP]. When the RTF encapsulates HTML or plain text (`\fromhtml1`, `\fromtext`), the original is recovered per [MS-OXRTFEX].

RTF decompression and de-encapsulation are not new: compressed_rtf, RTFDE, libpff and outlook-pst implement them. They are here so that `export` needs no other tool.

### The 4 KiB-page format (Outlook 2013 and later)

Outlook 2013 introduced a third layout, mostly seen in OST files, with `wVer` 36 (libpff treats every value from 36 up as this format; amanecer accepts 36 and 37). **It is not in [MS-PST].** Everything amanecer assumes about it comes from libpff's documentation, "Personal Folder File (PFF) format" (J.B. Metz: "The 64-bit 4k page", "The 64-bit 4k page index B-tree node", "The 64-bit 4k page block", "64-bit 4k page table value reference"), and from the structure definitions in libpff's `pff_block.h` and `pff_index_node.h`. `amanecer/mail/pst/layout.py` lists each point:

| | 512-byte format ([MS-PST]) | 4 KiB format (libpff documentation) |
|---|---|---|
| B-tree page | 512 bytes; trailer at 496 | 4096 bytes; trailer at 4072, then 8 unknown bytes |
| B-tree entries | 488 bytes; 1-byte `cEnt`, `cEntMax` | 4056 bytes; 2-byte `cEnt`, `cEntMax` at 4056 |
| data block alignment | 64 bytes | 512 bytes |
| block trailer | 16 bytes: `cb`, `wSig`, CRC, BID | 24 bytes: the same, then 2 unknown bytes, `cbInflated`, 4 unknown bytes |
| compression | none | zlib stream where `cb` ≠ `cbInflated`; the BBT holds `cb` |
| HID | 11-bit index, block index from bit 16 | 14-bit index, block index from bit 19 |

The CRC covers the stored, compressed bytes. On reading, amanecer inflates first and then removes the permute or cyclic encoding, as libpff does. Entry formats, XBLOCKs, subnode trees and everything above the NDB layer are unchanged.

**Rebuilding without a header.** With the header gone, nothing says which layout a file uses. `rebuild` scans for both: 512-byte pages and 64-byte block ends, then 4 KiB pages and 512-byte block ends. It keeps the layout with more verified structures. A structure of one layout essentially never passes the other's signature and CRC checks, so the counts are far apart (`--layout` overrides this). The new header gets the detected layout's `wVer`, and the trees are written in 4 KiB pages.

**What was verified, and how.** No Outlook was available. `tests/gen/pstgen.py` is the project's own writer for both layouts. It writes a message store, a name-to-ID map, folders with hierarchy and contents tables, and messages with recipient and attachment tables, data trees, multi-block heaps and embedded messages. Because the writer and the reader share one reading of the documents, they could agree and both be wrong. So `tests/compare/libpff4k.py` cross-checks them with libpff (Ubuntu's pff-tools 20180714, run in a throwaway container with no network):
- libpff opens every generated file, 512-byte and 4 KiB, plain, permuted, cyclic, and with zlib-compressed blocks;
- `pffexport` exports every attachment byte-identical to the writer's manifest, and so does `amanecer pst export`;
- after the first 16 KiB (the header) is overwritten with random bytes, libpff refuses the file. `amanecer pst rebuild` detects the layout, and libpff then opens the rebuilt file and exports every attachment correctly again.

The exception: libpff 20180714 exports attachments empty when the leaf blocks of their data tree are compressed. amanecer reads them. Which of the two Outlook writes is unknown, so the generator can write either (`--compress single` or `all`).

## Restoring encrypted files from attachments (`match-attachments`)

**The problem.** Ransomware has encrypted a share. Many of its files were once sent or received by e-mail, so a mailbox (a PST/OST, possibly first rebuilt with `pst rebuild`) holds unencrypted copies. Ransomware typically:
- keeps the original name and appends an extension, e.g. `plan.xlsx` → `plan.xlsx.id-7.locked`;
- appends a trailer of fixed length, such as the wrapped file key and a marker.

So the encrypted file is longer than the original by the same number of bytes every time.

**Matching.** For each encrypted file of size *s*:
1. *Names.* The original-name guesses are the name itself, the name without each `--strip` suffix, and then the name with one trailing `.ext` part removed at a time.
2. *Trailer.* The trailer length *t* is either given (`--trailer`) or inferred. Inference takes, over all encrypted files, the most common difference *s* − *size* to an attachment whose name matches a guess. Each file votes once per difference. If no names match at all, the difference is taken over all pairs, and only accepted when it has at least two votes and twice as many as the runner-up.
3. *Candidates.* Attachments of exactly *s* − *t* bytes. Copies with identical content (the same SHA-256) count once.

| Confidence | Meaning | Written to |
|---|---|---|
| `name+size` | one content with a matching name and the exact size | `restored/` |
| `size-only` | no name matches; one content has the exact size | `size-only/` |
| `multiple candidates (…)` | several different contents fit | `ambiguous/<file>/candidate-N …` |
| `name only, size differs` | a name matches, but no size does: a different version, or a different trailer | nothing |
| `no match` | | nothing |

**Confirming.** For each match, the report counts the 4 KiB chunks of the candidate that are unchanged at the same offset in the encrypted file. Ransomware that encrypts only the start or parts of each file leaves the rest untouched, so a non-zero count confirms the match independently of name and size. Zero proves nothing: the whole file may have been encrypted.

**Safety.** Inputs are only read. The output folder must be new or empty and must not overlap any input. Files are created exclusively, so nothing is ever replaced.

**Limits.** An exact size is required. Encryption that pads the data to a cipher block size, or a trailer whose length varies, gives no exact match. A `size-only` match among many same-sized attachments is a guess. The report says which kind each match is.
## Forensic input images (`image`, and every command that takes an image)

The installed `amanecer` command reads images through the Rust `amanecer-io`
crate. The Python reference uses `core/image.py` and the reader modules below.
Both open images read-only and detect the format from the file's signature.
`--image-format` overrides detection. `amanecer image info|verify|convert`
shows what was found, recomputes the stored hashes, or writes a raw copy.

| Format | Reader | What is checked |
|---|---|---|
| EWF v1: `.E01`, `.E02`, ... (all v1 variants libewf writes, including SMART `.s01`) | `core/imageformats/ewf.py`. It reads the section chain, `volume`/`disk`, `table` (falling back to the `table2` mirror if the table's Adler-32 fails) and the zlib chunks. All segments of the set are read, in the order of the segment number in each file header. | section and table Adler-32s; Adler-32s of uncompressed chunks; `hash`/`digest` MD5 and SHA-1 against the recomputed media hash |
| EWF v2: `.Ex01`, ... (the v2 format) | Same module. It walks the descriptor chain backwards from the end of each segment and reads the device information and case data (zlib UTF-16 tables) and the sector tables (16-byte entries). Chunks may be deflate, bzip2, checksummed raw or pattern fill. | MD5 and SHA-1 hash sections |
| AFF4 | `core/imageformats/aff4.py`. It reads `information.turtle` (with a small Turtle parser), `aff4:ImageStream` bevies and their indexes, and `aff4:Map` with its `idx` targets. Chunks may be deflate, zlib, snappy, lz4 (pure Python) or stored. | hashes recorded in the turtle, when present |
| split raw: `.001`, `.002`, ... or `.aa`, `.ab`, ... | `core/imageformats/split.py` | - |
| VMDK sparse, VHD, VHDX as the *input* disk | `core/imageformats/vdisk.py`, using the same block-table parsers as `recover` | Blocks not stored read as zeros. A differencing disk's parent is not merged. |

If the native EWF reader fails and libewf's `pyewf` is installed, `pyewf` is used instead.

**Verified how** (`tests/forensic/run_forensic.py images`, `tests/test_images.py`). The test images were written by open-source tools in throwaway containers:
- ewfacquire 20140814: all its v1 format options (`-f encase2`, `encase6`, `ftk`, `smart`, `linen7`), including multi-segment sets;
- ewfacquire 20240506, built from source: Ex01 with deflate, bzip2, no compression and empty-block;
- pyaff4: snappy, lz4, zlib, stored, and a Map.

amanecer reads every one of them byte-identical to its source, and the MD5/SHA-1 it recomputes equal the stored ones. A 221 MiB recovery case was acquired as E01 (2 segments), Ex01, split raw, AFF4 and VHDX. Each gives exactly the same rebuilt container and per-file verdicts as the raw image. libewf 20140814 stores whole sectors only, so the test sources are sector-aligned.

Not tested: images written by commercial acquisition software, encrypted EWF2, AFF4 written by other tools, and AFF4 logical images.

## Volume Shadow Copies (`shadows list`, `shadows extract`, `recover`)

`fs/vss.py` parses the VSS structures of an NTFS volume as libvshadow's documentation describes them (J. Metz, "Volume Shadow Snapshot (VSS) format", github.com/libyal/libvshadow):
- the volume header at 0x1e00;
- the catalog, with its type 2 and type 3 entries;
- for each store: the store header, the block lists (32-byte block descriptors with forwarder and overlay flags), the block ranges and the store bitmap.

Each snapshot is exposed as an image. `ShadowImage` replaces the volume's range in the host image with the snapshot, so host offsets stay the same and every command works on it unchanged.

**Reading a snapshot.** A block is looked up in the snapshot's own store first. If it is not there, it is looked up in each newer store in turn (a forwarder passes the lookup on), and finally in the live volume. If the newest store's bitmap marks the block as not in use when the snapshot was taken, it reads as zeros. libvshadow applies the bitmap only for the newest store, and amanecer does the same. This comes from cross-checking against libvshadow, not from the documentation.

**`recover` and shadow copies** (default `--shadows auto`). For every snapshot of the host volume:
- If a deleted container's MFT record survives in a snapshot, it is added to the runlist hints for the current image. This recovers through the container's metadata.
- If a container is a live file in a snapshot but no longer in the current volume, it is rebuilt from that snapshot through its runlist. That gives an older, intact copy. The output goes to `shadowNN_<format>..`, and its notes say which snapshot it came from and when that snapshot was created.

**Verified how, and how far that goes.** No public shadow-copy sample image with a citable licence and provenance was found. Most of the test data therefore comes from the project's own writer (`tests/forensic/vsswriter.py`), checked against libvshadow, and one store was written by Windows 11:
- Every snapshot amanecer reads is byte-identical to what libvshadow 20190323 (pyvshadow) reads from the same file. This holds for both bitmap polarities and for multi-store chains.
- A host volume was built with ntfs-3g in three states. Every block that was in use when a snapshot was taken equals the true earlier state.
- A VHDX was deleted and its space overwritten after the snapshot. `recover` rebuilds it byte-identical to the original, with 30 of 30 guest files matching their SHA-256. Without shadow copies, the same image gives 30 files with the status `unconfirmed`.
- The [differential oracle](../oracle/vss_views.py) exercises forwarder and overlay descriptors in a synthetic store.
- On a store created by Windows 11 with `vssadmin` and WMI, the snapshots amanecer reads match what libvshadow extracts ([results](../research/validation.md#disks-written-by-windows)).

## Salvage of partly encrypted files (`salvage`)

**The problem.** Much ransomware encrypts only part of each file: the head, fixed stripes, a percentage spread over the file, a fixed number of chunks, or chunks with growing gaps. research/intermittent-encryption.md catalogues the published layouts. Everything outside those regions is still plaintext, but readers refuse the file because its header, index or a checksum is broken.

**Prior work.** CyberArk's White Phoenix (https://github.com/cyberark/White-Phoenix, Apache-2.0) recovers content from intermittently encrypted PDF, Office, OpenDocument and ZIP files, and carves unencrypted files out of `vmdk` and `vmem` files. `salvage` covers further formats (PNG, JPEG, SQLite, PST/OST, text) and writes each result as a new, valid file of its format.

**Generic detection.** Ciphertext looks like uniform random bytes. In text, an 8-byte window that is neither printable ASCII nor valid UTF-8 marks ciphertext, so damage is located to within 8 bytes. Compressed content (ZIP members, JPEG scans, Flate streams) also looks random, so for those formats only the format's own checks can show which bytes are good. `regions.classify` then names the layout: full, head-only, head-percent, fixed-stripe, head+stripe, percent-spread, fixed-count, size-tiered skip, growing-gap, or irregular. No single pattern is assumed.

**Per format.** Each format keeps only what its own checks verify, and writes a new, valid file:
- **ZIP / OOXML / ODF:** every member whose data inflates and matches its CRC-32. Members are found by their local headers, or through the central directory when a local header is encrypted. A new archive is written in the original order, with ODF's stored `mimetype` kept first.
- **PDF:** objects with clean syntax, and FlateDecode streams that inflate completely. If the page-tree root or the catalog is lost, it is rebuilt from the surviving pages. A new xref and trailer are written.
- **PNG:** CRC-valid chunks. A damaged image is cut to the rows decoded from CRC-valid data.
- **JPEG:** the marker segments, and the scan up to the last restart marker at least 8 KiB before the first marker-rule violation. JPEG has no checksum, so this is weaker evidence, and the 8 KiB margin is a probabilistic safety distance.
- **SQLite:**
  - pages are kept when their b-tree layout, record headers and TEXT values all parse; pages holding random-looking 64-byte windows are rejected;
  - when the next page is damaged, a cell in a page's last 64 bytes is withheld, because ciphertext starting there could change a number without any check noticing;
  - the schema comes from page 1, and rows that no surviving b-tree path reaches go to the table `amanecer_lost_and_found`.
- **PST/OST:** the existing `pst rebuild`, after an appended trailer is cut back to a multiple of 512 bytes.
- **Plain text:** damaged runs are replaced by a marker line, by zeros, or by nothing (`--fill`).

The report gives:
- the surviving fraction;
- what was lost, and why;
- any bytes after the format's own end, which are an appended footer (catalogued footer sizes are named);
- the pattern.

**Metadata the encrypting software added.**
- A known 1024-byte prepended header is stripped before parsing.
- Trailer markers and appended footers are reported. A footer whose fields give the encrypted positions is parsed, and the footer and any padding are stripped.

**`--identify`** reports which layout in the [catalogue](../research/intermittent-encryption.md) a file fits, with a confidence. The family names are the rows of that catalogue's summary table.

| Confidence | Evidence | Families |
|---|---|---|
| high | an exact marker | Cuba (prepended `FIDEL.CA` header), Cactus, Lynx, Ryuk, Mallox v12 |
| high | a footer whose fields agree with the file | Medusa |
| medium | a footer of a catalogued size | RansomHub, Rhysida, LockBit 3.0, Lynx, DarkSide, BlackMatter |
| low | the shape of the damaged regions | Black Basta, LockFile, RansomHub, Play, Hive (Go), Lynx, MedusaLocker, Interlock, Rhysida, BlackCat/ALPHV, Mallox v1, Royal, LockBit 2.0, DarkSide, BlackMatter, REvil, Qilin, Cuba |

- Several families share a damage shape. A low-confidence match is a list of candidates, not an answer.
- Stripe sizes that a family's builder can configure are measured from the file. A family's published default is named only when the measured values equal it.
- One footer gives the encrypted blocks exactly: the Medusa layout, 4096-byte blocks, the first of every cycle of N and the last of the final cycle. The source paper's figure with the field offsets could not be read, so the footer is recognised by content: an integer equal to the original size, allowing for padding, with N next to it, confirmed when the predicted blocks look random and the others do not.
- Identification locates ciphertext so that `salvage` keeps the rest. amanecer recovers no keys and implements no published key-recovery weakness.

With `--identify`, no salvaged files are written.

**Keystream reuse.** Some builds XOR every chunk with the same keystream. Plaintext zeros then expose the keystream: the same 64 random bytes appear several times. amanecer extends that stretch for as long as all occurrences agree, applies it to the other chunks, and runs the ZIP or PNG salvage again. A member or chunk counts as recovered this way only if its CRC-32 verifies, and the report lists those separately.

**Verified how** (`tests/test_salvage.py`). Generated ZIP, ODF, PDF, PNG, JPEG, SQLite, PST-like and text files are each encrypted with every pattern class in the catalogue, scaled to test sizes:
- head-only and head-percent;
- fixed stripes of 64/128 and 16/16 bytes;
- head plus stripe, and grouped chunks;
- percent-spread, fixed count at computed offsets, size-tiered skip, growing gap, and random;
- threshold full encryption, adaptive, and full.

Each pattern is applied twice: from the start of the file, and starting a third of the way in, so that the head survives. The files are also tested with appended footers (58 B, 0x40C B, a marker trailer), a prepended 1024 B header, the Medusa layout, the MedusaLocker v3 stripe, and keystream reuse.

Results:
- every output opens as its format;
- nothing kept differs from the original;
- for ZIP, every member the encryption did not touch is recovered.

JPEG outputs are checked for structure only, because the generated JPEG scans are random bytes, not decodable pictures.

### Deleted and superseded SQLite rows

**The problem.** With `secure_delete` off, a deleted row stays in the file until its space is reused, and an updated row leaves its older version behind. No reader shows them: no b-tree points at them. Forensic SQLite recovery (NIST CFTT SQLite Data Recovery specification) is measured on finding these rows, their rowids and the file each one is in.

**Prior work.** Recovering such rows is established: bring2lite (Meng and Baier, "bring2lite: A structural concept and tool for forensic data analysis and recovery of deleted SQLite records", Digital Investigation 29 (DFRWS USA 2019) S31–S41, doi:10.1016/j.diin.2019.04.017); FQLite (https://github.com/pawlaszczyk/fqlite, Apache-2.0), which reads freelist pages, freeblocks, unallocated space, WAL files and rollback journals; and, for database files in general, DBCarver (Wagner, Rasin and Grier, "Database forensic analysis through internal structure carving", Digital Investigation 14 (DFRWS USA 2015) S106–S115, doi:10.1016/j.diin.2015.05.013).

**Where they are** (SQLite file format, sqlite.org/fileformat2.html). For every SQLite input, `salvage` reads the database and, beside it, `NAME-journal` and `NAME-wal` when they exist (`amanecer_lost_and_found` and the salvaged copy are unchanged):
- **page versions:** the current state is the database with the committed WAL frames applied (frames up to the last commit frame of the prefix whose salts and cumulative checksums hold). Every other page image is an older version: database pages a committed frame replaces, earlier frames of a page, frames after the last commit, frames of an older WAL generation, and every rollback journal record. In PERSIST mode the journal header is zeroed after each commit, so the sector size where records start is the candidate whose records agree on one nonce longest, and records run until a page number is out of range; records of earlier, longer transactions behind the last one are read too;
- **cells:** the cells of every table leaf page image, through its cell pointer array;
- **freeblocks** (section 1.6): a freed cell's first 4 bytes hold the freeblock header (next freeblock, size), which overwrote its payload size and rowid and, for short cells, its record header length and first serial type. The record is read from the bytes that follow, for each possible length of the two lost varints and each table: the lost header length is what the serial types imply, a lost first serial type is 0 only for an `INTEGER PRIMARY KEY` column (the rowid alias, always stored as NULL), and the payload size the record implies must fit the lost bytes. A reading is kept only when exactly one value set results. Cells after it in a merged freeblock start where it ends, or where a whole cell starts inside it; a cell whose tail a newer cell overwrote keeps the values before the freeblock end;
- **unallocated space** between the cell pointer array and the cell content area, of leaf and interior table pages (an interior page that was a leaf keeps its old cells), and **free pages** (section 1.5): freelist leaf pages keep their old content; the part of a trunk page after its leaf list is searched as well. Whole cells are searched at every offset; a cell that another cell starts inside keeps only the values before that start;
- **overflow pages** (section 1.6), followed from the same page version (the journal's copy of a page, or the WAL snapshot of the frame), only when the chain ends exactly on the page that completes the payload: the pages of a freed row are reused, and a chain that ends early or runs on gives nothing.

**Which table.** The table that owns a page in the current b-trees; for a page no table owns, the live schema (`sqlite_master`) by column count, serial types against each column's declared affinity, and NOT NULL. A remnant that fits several tables is reported with the table `unknown`. The rowid alias column is filled from the rowid when the rowid is known.

**Which rows are reported.** A row whose rowid is known is `deleted` when its table has no live row with that rowid, `superseded` when the live row differs (an older version), and left out when the live row is the same. A row without rowid is left out when a live row or a reported row holds the same values, otherwise it is `not live`. Rows found in several places are reported once, with the strongest place and the number of copies.

**Verified how** (`tests/test_sqlite_rows.py`, `oracle/salvage_sqlite_rows.py`). Databases built with Python's sqlite3, `secure_delete` off, then one transaction that deletes a fifth of the rows and updates a tenth:
- PERSIST journal, WAL (with and without a checkpoint before the changes), overflow rows, 512-byte pages: every deleted and updated rowid is recovered, from the journal records or the WAL frames (`intact (checksums)`) or, after a checkpoint, from the database pages the WAL replaces;
- DELETE and TRUNCATE journals (the journal is gone after the commit): the rows whose cells survive in freeblocks, mostly without rowid, and those with an intact copy in unallocated space or on free pages; after `VACUUM`, nothing;
- every recovered value equals the value written, and no rowid that was not deleted or updated is reported.

On the NIST CFTT SQLite Data Recovery files (Chinook `invoice_items`, 100 rows deleted and 100 updated), scored with the AutoDFBench SFT-03 (rowids) and SFT-04 (source file) scorer: in PERSIST mode (Android and iOS) all 200 rowids, from the `-journal`, with no false positive; in WAL mode 112 of 200 (all 100 deleted rows and 12 older versions), from the database file, with no false positive. In the WAL case the updates were checkpointed into the database before the deletes, so the older versions exist only where the update freed them: of the 88 not found by rowid, 34 survive in freeblocks without rowid (reported as `not live`, each equal to the updated row before the change) and 54 are not in the files: newer cells overwrote them.

**Limits.** Index b-trees, `WITHOUT ROWID` tables and the schemas of dropped tables are not searched. A freed cell's rowid is in its lost 4 bytes, so a row found only in a freeblock has no rowid. Text is checked for valid encoding and the absence of control characters, but carved values are not verified: they are `complete (unchecked)` at best. After `VACUUM` nothing remains.

## Deleted files (`undelete`, `recover --deleted`)

`amanecer undelete IMAGE -o DIR` finds every supported volume on the image (whole disk, MBR or GPT) and writes `deleted-<offset>.csv`, `deleted.json` and the files under `deleted-<offset>/` at their recovered paths. `recover --deleted` does the same for each reassembled guest. Code: `fs/deleted/` (one module per file system; verdicts and extraction in `__init__.py`).

**Evidence per file system.**
- **NTFS:** FILE records whose in-use flag is clear (or that `$MFT:$BITMAP` marks free) but that still hold `$FILE_NAME` and `$DATA`: name, parent, size, and the resident content or the runlist. Extension records (base reference set) continue the runlist. `$I30` INDX slack (past each block's in-use mark) holds index entries of removed files; when their MFT record was reused, only the name, size and parent are left (`name_only`, status `lost`). A parent whose sequence number no longer matches puts the file under `$Orphan/`.
- **ext2/3/4:** free inode slots that still hold a regular-file inode with a usable block map (ext2/3; ext4 after a crash or debugfs). A kernel unlink on ext4 truncates first (size and extent count zeroed), and current kernels also wipe the name in the directory block, so the jbd2 journal is the evidence: descriptor blocks map logged blocks to file-system blocks; logged inode-table blocks give the file's last inode with its size and extents; logged extent-tree blocks resolve deeper trees; logged directory blocks give names. When one inode number was used by several files, the name is chosen by the content's signature, then by nanosecond directory and inode times.
  - Names: every block of every live directory is read, live entries and the `rec_len` slack after each (a removed entry is merged into the one before it). A block other than a directory's first must hold a whole, consistent record chain. A deleted directory whose inode still has a size and a block map (ext2/3) is read the same way, at most 256 blocks. The ext2 driver clears the inode number of every entry it removes, and ext3/4 clear it for the first entry of a block: such a name (printable, valid UTF-8, with a file type other than directory) is reported on its own, `lost`, with id `inode:0` and no size. A name whose inode is free but holds no block map (ext3/4 clear it on unlink) is reported `lost` with that inode's size and times. `$Orphan/inode-N` is used only when no directory entry names the inode; inode and name are never paired by guesswork.
  - ext2/3 mounted by the current ext4 driver: unlink zeroes the inode's size and block pointers too, and without a journal (ext2) nothing older is kept. What may survive is the freed indirect block, whose pointers are not cleared. A free block that reads as a pointer list (ascending, inside the volume, pointing at mostly free blocks; a double indirect block when each pointer names such a list) gives the file from logical block 12 on. The 12 direct blocks are taken to be the 12 free blocks just before the first pointer only when all of them are free, otherwise they stay unlocated. Name, inode and size are not recorded: the file goes under `$Orphan/indirect-<block>`, its size is the mapped blocks with trailing zero bytes trimmed, the placement is marked assumed, and the verdict is at best `complete (unchecked)`. A file of 12 blocks or fewer has no indirect block and leaves nothing to find; its name is not recoverable either when the directory slack was zeroed.
- **XFS:** current kernels zero a freed inode's data fork, so the metadata log is the evidence. Inode log items (`XFS_LI_INODE`) hold the inode core and its extent list; short-form directories (`XFS_ILOG_DDATA`) and logged directory data blocks (`XFS_LI_BUF`, owner in the v5 header) give names. Log records are read with their cycle-stamped words restored. Freed inodes whose fork still holds extents (older kernels) are read too, with the size rebuilt from the extents and cut to the content's own length by the carving validators (`assumed`).
- **FAT12, FAT16, FAT32:** 0xE5 short entries keep the rest of the short name, the first cluster and the size. The long name (UTF-16, surrogate pairs included) is accepted only when some first character makes the short name's checksum equal the one in the long-name entries. The FAT chain is freed, so the clusters are **assumed contiguous** (flagged). FAT12/16 entries have no high word of the first cluster (offset 20 holds 0 or an OS/2 extended-attribute handle, and is ignored); the fixed root directory region is searched like any directory.
- **exFAT:** entry sets with the InUse bit cleared, accepted when the set checksum holds with the bit restored. The name is the first NameLength UTF-16 code units of the name entries (a character outside the Basic Multilingual Plane takes two). NoFatChain gives exact placement; otherwise the FAT chain is used if it is still present with the right length, else contiguity is assumed.
- **ReFS 3.x:** older versions of directory-table pages that copy-on-write left in the metadata bands (see "ReFS hosts" above): a file listed there whose name no longer exists in that directory is reported with the name, size and runlist of the newest page that lists it (older versions are counted in its notes). The placement is recorded, not assumed; the content is not checksummed (ReFS data checksums exist only with integrity streams, which are not read), so a fully located file comes out `complete (unchecked)` unless its own format checks it. On Windows-made hosts this found every deleted container and 18 of 36 deleted plain files byte-exact; the rest had their directory pages reused.

**Verdicts.** The volume's current allocation (NTFS `$Bitmap`, ext4 block bitmaps, the XFS by-block free-space B+tree, the FAT, the exFAT bitmap, the ReFS medium allocator) is compared with the recovered placement. Bytes in clusters marked in use again are `overwritten`. The statuses are those of live files, with stricter rules:
- any byte overwritten or unlocated: `partial`, or `damaged` when a content check fails. `intact (checksums)` only when the file's own checksums (PNG, ZIP-based) cover every byte and pass;
- placement assumed (FAT contiguity, a rebuilt size): never `intact` without such checksums; at best `complete (unchecked)`;
- content stored in the metadata record (NTFS resident `$DATA`, ext4 inline data): the record is the evidence. `intact (resident)` needs the record's own whole-record check to pass (the update sequence number at the end of every sector of the FILE record; the ext4 inode checksum) and the record not to be allocated again. A torn record is `damaged` (`record-check`); a record that the `$MFT` bitmap marks in use while its in-use flag is clear is held for another file and counts as all overwritten (`partial`); inline data without an inode checksum is `complete (unchecked)`;
- otherwise as for live files (start signature and end marker, or internal checksums).

**Report fields.** Besides the verdict, each row gives the file's extents (byte offset from the volume start and length, and the same range in the address unit TSK's `istat` reports: sectors on FAT32 and exFAT, blocks on ext and XFS, clusters on NTFS and ReFS) and every timestamp the file system records for it, ISO 8601 with the raw on-disk bytes, its resolution and its zone. FAT32 times are local with no recorded offset and are not converted; exFAT times are converted to UTC only where the entry's offset is marked valid; a field a record does not have is listed with a note instead of a value. The full field list is in [docs/reference.md](reference.md).

**Compared** (`tests/compare/undelete_compare.py`, 27 November 2026). Five file systems made in Docker, files deleted by the Linux kernel (ntfs-3g for NTFS), some fragmented into holes, then new data written over part of the freed space. 13 deleted originals each, byte-exact by SHA-256. The generator is random, so the figures move a little between runs:

| | amanecer | TSK `fls -d` + `icat` | ntfsundelete | extundelete | ext4magic |
|---|---|---|---|---|---|
| NTFS | 11 (the 2 others overwritten, reported `damaged`) | 10 | 2 | | |
| ext4 | 9 to 12 (the others overwritten) | 0 | | 0 to 3 | 0 to 7 |
| XFS | 13 | no XFS support | | | |
| FAT32 | 13 | 13 | | | |
| exFAT | 13 | 13 | | | |

False success (`intact` but not byte-exact): 0 in every run. The original path is recovered for every byte-exact file except, at times, a file whose directory was itself deleted.

**Limits.**
- ext4 and XFS recovery after a kernel delete depends on the journal or log still holding the copies. They wrap, so on a busy volume the copies are gone within minutes.
- A deleted FAT file that was fragmented comes out `damaged` or `complete (unchecked)`, with the wrong bytes after its first fragment (contiguity is the only guess made).
- NTFS attribute lists split over records whose base record was reused are not joined.
- XFS chunks whose 64 inodes were all freed are not searched. XFS v4 logged directory blocks carry no owner and give no names.

## Signature carving (`carve`, `recover --carve`)

`amanecer carve IMAGE -o DIR` writes `carved/<type>/<offset>.<ext>` and `carved.csv` (offset, length, type, status, check level, fragments, source extents, embedded metadata). `recover --carve` carves the unallocated clusters of each guest into `carved-<offset>/`. Code: `carve/signatures.py` (the table), `carve/validators.py`, `carve/carver.py`.

**Search space.** When a supported file system is found on the image, only its free clusters (and the space outside every volume) are carved; `--all-space` carves everything. The free ranges are concatenated into one stream, so a deleted file whose neighbours are still allocated is contiguous in the stream even when it is fragmented on disk. Header patterns are searched with the `core.native` `find_all` when the image is a raw file and the extension is built, with `bytes.find` otherwise. A V7 tar header has no magic, so every sector is also tested for one (octal fields and a matching checksum). Headers are taken at 512-byte boundaries of the image and, for the binary families whose validator checks a structure (images, audio and video containers, archives, office containers, PDF, SQLite, executables), at any other byte offset too: files inside other files, unaligned archive members, memory and swap images, media with other sector sizes. Text, mail, certificate and PST headers are taken at sector boundaries only. A header off a sector boundary is skipped inside any earlier output (including partial and fragmented ones, so an Exif thumbnail is not carved apart from its photo), its fragments are searched only when its walk verified bytes past the header, and it is kept only as a whole file (`checked` or `structure`); a broken one is dropped, and the bytes its walk verified still count as its own. `--aligned-only` takes sector-aligned headers only.

**Signature table.** One data row per family: header patterns (with their offset in the file), validator, maximum size, and whether fragment search applies. Families:
- images: JPEG, PNG, GIF, BMP, TIFF and the TIFF-based raw formats (CR2, NEF, ARW, DNG), WebP, HEIC/AVIF, PCX;
- audio and video: RIFF (WAV, AVI), ISO BMFF (MP4, MOV, 3GP, M4A), Matroska/WebM, ASF (WMA, WMV), MPEG program streams (MPG, VOB), MP3, FLAC, Sun AU;
- archives: ZIP (and DOCX/XLSX/PPTX, ODF, JAR, EPUB, APK, told apart by member names), 7z, RAR 4 and 5, gzip, bzip2, xz, tar (ustar and V7), WIM;
- documents, mail and databases: OLE/CFB (DOC, XLS, PPT, MSG), PDF, PST/OST, EML, mbox, SQLite;
- executables: PE, ELF, Mach-O;
- text: HTML, XML/SVG, JSON, and plain-text runs that no signature claims (`--no-text` skips them);
- certificates and keys: PEM, DER certificates;
- virtual disks (VHD, VHDX, VMDK, qcow2, VDI): listed as `handoff`, since `amanecer recover` reassembles them through their own tables.

**Validators** walk each format's structure to its true end, following the specification cited in each function: the ZIP end-of-central-directory record whose directory lies right before it; the PDF `startxref` chain and xref entries; PNG chunks; ISO BMFF boxes; JPEG markers and the restart cycle; TIFF IFDs (strips, tiles, SubIFDs); the OLE FAT; RIFF chunks; the EBML segment size; the ASF header, data packets and index objects; MPEG program stream packs and packets; MPEG audio frames and the ID3v1 tag; FLAC frames; the Sun AU data size; tar headers; the WIM header and lookup table ranges; PCX scan lines; RAR blocks; PE sections and certificate table; ELF and Mach-O tables; the SQLite in-header size. Each reports a level:
- `checked`: a check over every byte passed (PNG chunk CRCs, ZIP member CRCs over a directory that ends the file, gzip CRC-32 and ISIZE, the bzip2 and xz checks, a non-zero PE checksum). Status `intact`.
- `structure`: the framing gives a consistent end; the content is not verified. Status `complete (unchecked)`. JPEG, PDF, MP4 and the other families without a whole-content check are never `intact`.
- `partial`: a valid start whose walk breaks. Written up to the last good offset (at least 4 KiB). Status `partial`.

Names found inside the file go into the report: OOXML/ODF title and creator, PDF `/Title`, Exif make and model, TIFF text tags, PNG `tEXt`, ID3 and Vorbis titles, e-mail subject, HTML title.

**Fragments.** For PNG, ZIP-based files, gzip, JPEG, FLV and PDF, a broken walk triggers bifragment gap carving (Garfinkel, "Carving contiguous and fragmented files with fast object validation", DFRWS 2007): every split at a cluster boundary between the last good offset and the failure, with every gap of 1 to `--max-gap` clusters (default 256); the first join the validator accepts wins. With no recognised file system the unit is a 512-byte sector, and joins on 4 KiB boundaries are tried first. A join is accepted on a whole-content check (CRC); for JPEG, only when the restart marker after the split continues the RST0-7 cycle of the one before it and the restart interval holding the split Huffman-decodes to exactly its MCU count with 1-bit padding (T.81 F.1.2.3; baseline and extended sequential only); for FLV, when the PreviousTagSize chain runs through the split to the end; for PDF, when every classic xref entry names its object, the bytes outside streams read as PDF syntax and every FlateDecode stream inflates to its end (zlib's Adler-32). A ZIP whose central directory, or a PDF whose xref table or linearized length, sits `g` bytes later than it says gives `g` directly. When another file that validates on its own starts inside the broken range, its length (rounded to sectors) is tried first as the gap, as PhotoRec does for a file interrupted by another one. For PNG, ZIP, FLV and JPEG the search goes on to three and four pieces: a join that walks on past the split (the next chunk CRC, member CRC, tag, or decoded restart interval) is kept and the next break searched the same way. QuickTime and MP4 files whose `moov` follows `mdat` are joined when `moov` is found whole sectors later: every chunk in the `stco`/`co64` tables of a track with a recognisable sample start (MPEG-4 Part 2, AVC, H.263, motion JPEG, MPEG audio) must lie at its offset before the split and `gap` bytes later after it; among the sector boundaries left, one where another file's header starts is taken, otherwise the latest, and the report says the split is uncertain. These joins are `complete (unchecked)`, never `intact`, unless a CRC covers the whole file. Splits and gaps are whole clusters of the image, so a file whose first byte is off a sector boundary is joined where it breaks on a cluster boundary. Each broken candidate's search stops after a fixed number of tries (4096 for two pieces, 6000 for three and four) or when its work budget is spent, never on time: every join the validator runs on is charged 1 MiB plus the furthest of the split, the last good offset, the failure and the accepted length, and `--search-budget` (default 1024 MiB) bounds the sum, for the two-piece search and again for the three- and four-piece one. The same image and options therefore give the same files on any machine and under any load, and the Python and Rust implementations stop at the same join. In JPEG scan data, 4 KiB of zeros counts as a break.

Prior work for these joins: the gap search is Garfinkel's Bifragment Gap Carving (DFRWS 2007, §5.2.1), whose JPEG validator also decodes the Huffman data (§4.1.3) and whose validators use self-referential structures in ZIP and Office files to give a structure's offset in the file (§4.2). Joining JPEG fragments at restart markers follows Karresand and Shahmehri, "Reassembly of fragmented JPEG images containing restart markers", EC2ND 2008, pp. 25–32, doi:10.1109/EC2ND.2008.10.

**Foreign sectors inside a file.** A file cut into sector-aligned fragments with other data between them can still walk to a consistent end when that data breaks none of its structure: text has no `0xFF` byte to end JPEG scan data, and the stated size of a BMP, TIFF or HEIF file says nothing about what lies inside it. For JPEG, PNG, GIF, BMP, TIFF and HEIF (`carve/gapfill`), whole sectors inside the carved span that are foreign by evidence of their own are gap candidates: one byte repeated (unwritten or wiped space), or ASCII text (printable characters, tabs and line ends only, with a space, tab, CR or LF at least once in 80 bytes, the separators a carved text run needs). The sector holding the header and, for JPEG, everything before the scan data (APPn segments hold XMP text) are never candidates. Candidate runs are removed only when the file then passes a check of its family that it fails with them in place: the first JPEG scan Huffman-decodes to exactly the MCU count its frame gives (T.81 A.2), every restart interval to DRI MCUs with 1-bit padding (baseline and extended sequential only); every PNG chunk CRC-32 holds; every GIF image's LZW code stream decodes to exactly width x height pixels; TIFF IFD0 names the image size and a strip or tile table that lies in the file, every ASCII value stored outside its entry ends with NUL, an XMP packet starts with `<` and an ICC profile holds `acsp` at byte 36; every HEIF `hvc1` item placed by `iloc` is a chain of 4-byte-length NAL units that ends exactly at the end of its extents. An uncompressed BMP with row padding passes when every padding byte is zero. One without padding has no such check, so it is judged join by join: a run is removed only when the row of bytes after it differs from the row above (sum of absolute byte differences, at most 64 KiB) less than half as much as the run itself does; a uniform image fits a run of its own samples no worse than anything after it, so it is never cut. A file that passes its check with the sectors in place, or whose family has no check that applies (progressive JPEG, compressed BMP, movies), is never cut. The runs are tried all together, then without the first, without the first two, and so on (at most 16 runs). Removing runs moves the end of a file whose header states its size; the bytes that come into the span are searched for more runs, which are removed too as long as the file still passes (at most 8 walks). A TIFF whose first IFD lies past a gap does not parse at all; its span is then searched up to that IFD offset. Up to three gaps (four fragments) have been verified. The search is charged to the file's `--search-budget`: every sector looked at, 1 MiB plus the bytes walked for every walk, and 1 MiB plus the file's length for every check. The output lists the pieces in `fragments` and `extents` and is `complete (unchecked)`, as any join that no checksum covers. The text between the pieces is not covered by the file and is carved as text when text carving is on.

Prior work: PhotoRec's brute-force mode ("Enable bruteforce if you want to recover more fragmented JPEG files", https://www.cgsecurity.org/testdisk_doc/photorec.html) "tries to determine which data block is foreign to the picture" (C. Grenier, https://forum.cgsecurity.org/phpBB3/viewtopic.php?p=5242); Garfinkel's Bifragment Gap Carving (DFRWS 2007, §5.2.1) removes a gap between two fragments and validates the result; Scalpel3 (Waguespack et al., arXiv 2608.20363, 2026, §6.2, §7.3.1) searches across gaps in JPEGs with a Huffman-decoding validator. The BMP row test is a form of the pixel-continuity matching of Memon and Pal, "Automated reassembly of file fragmented images using greedy algorithms", IEEE Transactions on Image Processing 15(2):385–393, 2006, doi:10.1109/TIP.2005.863054, and of Pal, Sencar and Memon, "Detecting file fragmentation point using sequential hypothesis testing", Digital Investigation 5 (DFRWS 2008), S2–S13, doi:10.1016/j.diin.2008.05.015. What is specific here is that a run is removed only when it is foreign by its own content and its removal makes the file pass a check it fails otherwise.

**Gaps of any content inside a file.** When the data between fragments is binary (random or encrypted bytes, compressed streams, part of another file), nothing in it marks it as foreign, so for JPEG, GIF, BMP and TIFF (`carve/gapsearch`, tried when `carve/gapfill` finds nothing to remove) the file's own format locates the break and the place where the file resumes. JPEG: the first scan is Huffman-decoded (T.81 F.2.2; baseline and extended sequential) until a code no table holds, a DC size above 11, a block past 63 coefficients or a marker inside an MCU. GIF: every image's LZW code stream is decoded through its data sub-blocks until a code past the table, a pixel past width x height, a sub-block after a shorter one (a sub-block shorter than the image's first is its last), or a block that is no extension, image or trailer. From the byte where the walk fails, every split at a cluster boundary up to 8 clusters back (for JPEG also the 4 bytes the failing symbol may have read) is tried with every gap of 1 to `--max-gap` clusters, as in bifragment gap carving (Garfinkel, DFRWS 2007, §5.2.1). Each join is decoded on from the state of the walk at its split (JPEG: the last MCU start before it; GIF: the decoder state at the split byte), at most 4 KiB past the split; the joins that hold furthest are followed (4 of them, each with an equal share of the work left, smallest gap first among equals) and the next break is searched the same way, for at most four pieces. When the run as one piece walked to an end marker, the joins that hold beyond those followed are decoded on to that end, with a quarter of the work left, for one whose whole scan passes. TIFF: IFD0 is read at its stated offset or whole clusters past it, as far as three times `--max-gap` (writers such as Pillow place it after the image data, so gaps move it); it must have 1 to 999 entries in strictly ascending tag order with known types, the image size, strips (not tiles) and one sample plane. Each Deflate strip must inflate to exactly the bytes its rows hold, with zlib's Adler-32 and nothing after the stream, and each LZW strip (TIFF 6.0 §13) must decode to exactly those bytes before its end code. A strip that fails is joined at the smallest whole-cluster shift at which it or one of the next 8 strips decodes, with the split the first cluster boundary at which the strips between then decode; a gap between the last strip and IFD0 is placed at the first cluster boundary after the last strip. BMP (uncompressed, 8 to 32 bits per pixel) and uncompressed TIFF (strips that follow one another, IFD0 at its stated offset) are judged by their rows (the pixel-continuity matching of Memon and Pal, and of Pal, Sencar and Memon, cited above): each cluster of the pixel array is compared with the bytes one row above it (sum of absolute differences), and a cluster that differs at least twice as much as the one before it is a possible break. The gap taken there is the one after which the next cluster differs least from the row above the break; it is kept only when that difference is less than half the difference of every removed cluster from the row above where it would lie, and the whole row after the join (at most 64 KiB) differs from the row above less than half as much as the removed bytes there do. When a join one cluster later resumes elsewhere and its removed bytes fit the row above at least twice as much worse, relative to its join, that join is taken instead (the cluster at the first break was the file's own).

A file is kept only when the whole of it then validates and passes its format's check, which it failed as one run: the JPEG scan decodes to exactly its MCU count, every GIF image to exactly its pixels, every TIFF strip to its rows' bytes, every BMP row padding byte is zero; a BMP without padding and an uncompressed TIFF pass the row test at every join. A file that passes as one run is never cut. Splits and gaps are whole clusters (512-byte sectors with no recognised file system). The search is charged to the file's `--search-budget`: 1 KiB plus the bytes decoded for every join tried, the bytes compared for every row test, 1 KiB plus the strip for every strip decoded, 1 KiB for every IFD0 position read, and 1 MiB plus the file's length for every whole-file check. The same image and options give the same files on any machine, and the Python and Rust implementations take the same joins. The output lists the pieces in `fragments` and `extents` and is `complete (unchecked)`.

What it does not do: a gap holding JPEG scan data coded with the same Huffman tables and sampling decodes as well as the file's own data, so only the MCU count at the end of the scan tells the joins apart; that is reached within the budget for two fragments whose end marker the run walked to, not in general. A JPEG fragment shorter than the 4 KiB looked at past a split ranks with the joins that hold only by chance. A TIFF fragment that holds no whole strip (two splits between two strips that decode) is not joined. A BMP or uncompressed TIFF break inside the first row of pixels, a gap whose bytes continue the rows (another bitmap with the same row length, or a gap of whole rows of the image itself) and a gap that starts where the rows already break are not found; HEIF, compressed BMP and progressive JPEG have no walk here.

**Fragments in any order.** Before the gap search, two formats are placed from their own structure, so fragments may lie in any order, interleaved with other files, or far apart. A ZIP-based file (`carve/zipfrag`) is placed from its central directory: the end-of-central-directory records within 64 MiB on either side of the first local header are tried nearest first (at most 16); the directory before the record must list a member at offset 0 matching that header. Each member's local header is then looked for in the same window at a position that keeps it on a sector-aligned fragment (image offset minus file offset a multiple of 512); members found at one displacement share a fragment, and between two displacements the boundary is the sector at which every member in between inflates to its stated CRC-32 and size. A member that spans three fragments gets a middle fragment starting at the sector-rounded end of a fragment already placed. A PNG (`carve/pngfrag`) is walked chunk by chunk; where a chunk fails at sector boundary s, the continuation is back-solved from chunk headers (types seen so far, IDAT, IEND): a header at position p that is the failing chunk's own or the next one implies the continuation's displacement, which must be a multiple of 512. The 64 nearest displacements within 64 MiB are tried with every split, and the join is kept only when exactly one (split, displacement) lets the chunk pass its CRC-32. When none does and the chunk's header is whole, the chunk may span three fragments: CRC-32 is linear, so with crc32 prefix values at every sector boundary of the window the CRC of any sector-aligned stretch [i, i+L) is P[i+L] xor shift(L, P[i]), shift being the `crc32_combine` operator. For each middle length L, the CRC the middle piece must have follows from the stored CRC, the first piece and the third piece implied by a following header, and is looked up among all stretches of that length; the join is kept only when exactly one (split, middle piece, header) passes. A chunk over four or more fragments is not searched: one CRC-32 cannot single out two unknown pieces. Both are validated whole afterwards and are `intact` only when the CRCs cover every byte; a file missing a fragment stays partial. Search cost is bounded by bytes checked: 4 GiB of member data per ZIP end record and 1 GiB of chunk data per PNG, each check charged its full length, and 16,777,216 stretch CRCs per PNG for three-fragment chunks. A file reassembled this way and verified by its checksums holds its extents: no other file is carved starting inside them, including files met earlier in the image.

Prior work: the three-fragment PNG join by CRC-32 linearity over GF(2) is the same method as Scalpel3's PNG carving (Waguespack et al., "Scalpel3: A High-Performance Data Carving Architecture for Recovery of Fragmented Files", arXiv 2608.20363, 2026, §6.1), which selects blocks "by solving for the required contribution rather than testing assemblies". Carving PNGs from their chunk syntax is also the subject of Hilgert, Lambertz, Rybalka and Schell, "Syntactical carving of PNGs and automated generation of reproducible datasets", Digital Investigation 29 (2019) S22–S30, doi:10.1016/j.diin.2019.04.014. Placing ZIP pieces from the structure's own offsets follows Garfinkel (DFRWS 2007, §4.2), whose ZIP validator checks the end and central directory records.

**Claims.** A file whose structure gives an end claims its bytes, and headers inside them are skipped (thumbnails, archive members). For BMP and GIF, whose body is image samples, another file that validates whole at a sector boundary inside the claim cuts it: the outer file is written as `partial` up to that boundary and the inner one is carved. A QuickTime or MP4 file whose top-level boxes add up is `partial` when a chunk offset in its `stco`/`co64` tables does not hold a sample start of its track's format (the media data is interrupted or missing); it is written up to the last chunk that does. A text run is kept only when at least one byte in 80 is a space, tab, CR or LF (valid UTF-8 whose bytes are mostly above 0x7F, as in CJK text, needs none) and, when it is not valid UTF-8, at most 30% of its bytes are above 0x7F, so image samples and compressed data are not written as text. A JPEG whose header declares no restart interval is joined only across another file that starts inside it.

**Compared** (`tests/gen/carve_image.py`, `tests/compare/carve_inside.sh`, `tests/compare/score_carve.py`, 30 November 2026). A synthetic image holds 880 generated files (20 of each of 44 samples; 842 distinct), 50 of them in two fragments, with zero or random filler between them. The 256 MB run is the same image followed by 230 MB of random bytes.

The samples come from `tests/gen/carve_samples.py`, written from the same specifications the validators read, not by real applications. That favours amanecer: the other tools may reject synthetic files that a real application would have written differently. PhotoRec, for instance, misses all the synthetic FLAC, TIFF, ELF and Mach-O samples. The deleted-file table below is the fairer comparison.

| | byte-exact, of 842 | outputs matching no original (25 MB / 256 MB) | time, 25 MB / 256 MB |
|---|---|---|---|
| amanecer | 842 | 0 / 0 | 0.3 s / 1.2 s |
| PhotoRec 7.1 | 542 | 179 / 179 | 0.2 s / 0.5 s |
| foremost 1.5.7 | 149 | 171 / 171 | 0.3 s / 2.1 s |
| scalpel (every shipped rule enabled) | 20 | 1896 / 3074 | 3.1 s / 10.2 s |

- amanecer ran natively on macOS arm64; the other tools ran in a Linux arm64 container on the same machine. The Python reference gives the same output in 1.3 s and 11.1 s.
- amanecer writes a file only when a format walk reaches a consistent end, so random bytes yield no output. Of its 880 outputs, 180 are `intact` and 700 are `complete (unchecked)`. No `intact` file differs from its original.
- scalpel ships with every rule commented out. With all of them enabled it writes each header hit up to the rule's maximum size, which is the source of its count.

On the deleted-file images above, carving unallocated space only (text carving on), byte-exact deleted files out of 13:

| | amanecer | PhotoRec | foremost | scalpel |
|---|---|---|---|---|
| NTFS | 9 | 8 | 6 | 1 |
| FAT32 | 11 | 9 | 8 | 1 |
| ext4 | 6 | 5 | 6 | 1 |

The misses were overwritten or fragmented into more than two pieces.

**Independent benchmark: the DFRWS 2006 and 2007 carving challenges** (`tests/compare/dfrws/`, 27 November 2026). The images and answer keys are public and come from DFRWS, not from this project. Scored against the published answer keys by MD5: the 32 original files of 2006, and the 83 files of 2007 whose every sector the published layout places in the image. "+prefix" counts outputs that hold the whole file followed by extra bytes. PhotoRec ran in paranoid mode twice, without and with brute force (`paranoid` and `paranoid_bf`; the brute-force run of 1 December 2026, capped at 60 minutes per image), scalpel with every rule enabled and its output capped at 4 GB.

| | 2006: exact (+prefix) of 32 | outputs | 2007: exact (+prefix) of 83 | outputs |
|---|---|---|---|---|
| amanecer `carve` | **17** (+1) | 82 | **13** (+1) | 525 |
| PhotoRec 7.1, paranoid, brute force off | 15 | 24 | 10 (+1) | 457 |
| PhotoRec 7.1, paranoid, brute force on | **17** | 28 | 10 (+1) | 473 (stopped at 60 minutes) |
| foremost 1.5.7 | 6 (+2) | 25 | 3 (+1) | 618 |
| scalpel 1.60 | 0 (+8) | 6589 | 0 | 3397 (stopped at 4 GB) |

amanecer recovered more exact files than PhotoRec without brute force on both images. With brute force, PhotoRec matched amanecer's 17 on 2006 in 4 seconds, with a different set: it adds 3f.jpg and 3j.jpg, which amanecer does not recover. On 2007, brute force had found no further exact file when the run reached its 60-minute cap. In 2006, amanecer recovered every file PhotoRec without brute force recovered except the Word file with a JPEG between its fragments (2d). It also recovered 3d.jpg (two fragments with text between, joined by its restart interval), 4b.html and 4c.zip. In 2007 it recovered all ten of PhotoRec's files and three more. It used linearized length, xref offsets and stream and syntax checks for 2.pdf and 13.pdf, and chunk tables for 3.mov. amanecer labelled three files `intact`, all 2006 ZIPs whose hashes matched. Its fragment joins on these images are `complete (unchecked)`. Most extra outputs are text runs. amanecer combines adjacent runs and skips those shorter than 1024 bytes by default. Use `--keep-small-text` to include them. Output counts exclude manifests and reports. None of the targets in three or more pieces was recovered. Those targets include out-of-order fragments, JPEGs without restart markers and interleaved MP3 and MPEG streams.

**Licence boundary.** amanecer is GPL-3.0-or-later. The signature table, every validator (including FLV, QuickTime files that start with `mdat`, `moov`, `wide`, `pnot`, `free` or `skip`, and the linearized-PDF `/L` length with its trailer check), the JPEG interval and scan decoders, the GIF LZW count, the chunk-table join for QuickTime/MP4 and the fragment search are original code written from the format specifications; no code from another carving tool is included. PhotoRec is run as an external program: as a comparator in Docker, and as the optional `--engine photorec` backend, which runs an installed `photorec` and re-checks what it writes with amanecer's validators.

**Limits.**
- Carving runs at about 25 MB/s in Python; the native `find_all` speeds up only the header search.
- Fragment search handles three and four pieces only for PNG, ZIP, FLV and JPEG, in on-disk order (a piece stored before the one it follows is not found); PDF, QuickTime and MP4 joins are two pieces. JPEG joins need restart markers; progressive JPEG intervals are not decoded, so their joins rest on the restart cycle alone. MP3, MPEG, AVI, OLE and mail files are not joined.
- A QuickTime/MP4 split can only be placed to within the chunks around it; when no file header marks it, the latest consistent sector is taken and the report says so.
- Text runs end at the first NUL or non-text block.
- A file inside another one is carved separately only when the outer file is not carved (an unsupported container, or a compressed one): a JPEG stored in an archive that was not recovered is its own output. ZIP and PNG files that start off a sector boundary are joined by the gap search only, not by the structure-guided placement, which assumes sector-aligned displacements.
