# amanecer

amanecer recovers data from containers that are themselves damaged or deleted: a deleted
virtual disk on a host drive, a virtual disk that ransomware partly encrypted, an image of a
counterfeit-capacity drive, a PST file with a destroyed header.

It reads disk images. It never writes to its input.

Status: 0.2.0-alpha.1, an alpha. Read [Limits](#limits) before you rely on it.

## What it does

| Command | Use it when |
|---|---|
| `recover` | A virtual disk (VHDX, VHD, VMDK, qcow2, VDI) was deleted from a host drive. Rebuilds the container from the host's free space, including fragmented files and parent/child chains, and extracts the guest's files. |
| `repair` | A virtual disk file is present but partly encrypted or has damaged headers. |
| `undelete` | Files were deleted from NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT or ReFS. |
| `carve` | No file system is left. Finds files by signature. |
| `salvage` | A file (JPEG, PNG, ZIP-based, PDF, SQLite, text, PST) is partly encrypted. Recovers the intact parts. |
| `capacity` | A drive may report more capacity than it has. Detects the real size and whether it discards or wraps writes. |
| `pst rebuild` | A PST or OST has a destroyed header. Rebuilds it from surviving pages. |
| `shadows` | An NTFS volume has shadow copies. Lists and extracts them. |
| `image` | Inspect, verify or convert an image (raw, split raw, E01/Ex01, AFF4, or a virtual disk). |
| `probe`, `scan` | Find out what an image contains before you choose a command. |

`recover`, `undelete`, `carve` and `image` also open BitLocker and LUKS volumes when you supply
the key. amanecer does not guess or brute-force keys.

## Why it exists

No general tool found documents reassembling a fragmented, deleted VM container across formats;
open-source PST rebuilders need the file's header; counterfeit-drive tools need the live device.
This is based on their manuals and source code.

**A deleted virtual disk in fragments.** Open-source readers (libvhdi, libvmdk, qemu-img, The
Sleuth Kit) open an intact virtual disk. None of them finds a deleted one in free space or
puts its pieces in order. PhotoRec has a signature for VMDK headers and none for VHD or VHDX.
The commercial tools that document their limits say the same thing: DMDE recovers "only the
first file fragment" correctly, ReclaiMe Pro's carving extracts "only the first fragment", and
R-Studio "can successfully recover only un-fragmented files". amanecer orders the fragments
by checking each candidate position against the guest file system inside the disk.

**An image of a counterfeit-capacity drive.** f3 tells you the real capacity, and whether the
drive wraps or discards writes, but it needs the live device and writes to it. No tool
found works from an image and says which files survived. amanecer does both. For a drive
that discards writes it can only give a lower bound on the capacity.

**A PST or OST with a destroyed header.** libpff, libpst and Microsoft's outlook-pst check the
header first and refuse the file. pstfree rebuilds a PST's B-trees from surviving pages, but it
also refuses a file without its `!BDN` header signature. Commercial repair tools claim to handle severe corruption
and do not say how. amanecer scans for the surviving pages and blocks, rebuilds the index and
writes a file that standard readers open.

These claims rest on the manuals and source code listed below, not on testing every product.
If a tool does one of these things, open an issue.

### Sources

- DMDE manual, full scan: <https://dmde.com/manual/fullscan.html>
- ReclaiMe Pro manual, carving: <https://www.reclaime-pro.com/manual/carving.aspx>
- R-Studio help manual, read offline; the quoted sentence is not online.
- qemu VHDX driver, which reports block-table errors and repairs none:
  <https://github.com/qemu/qemu/blob/master/block/vhdx.c>
- PhotoRec VMDK signature: <https://github.com/cgsecurity/testdisk/blob/master/src/file_vmdk.c>
- libvhdi: <https://github.com/libyal/libvhdi>
- Jimenez Haro, "Forensic Tool to Study and Carve Virtual Machine Hard Disk Files", MSc thesis,
  TalTech, 2019. It locates VMDK structures in unallocated space for manual carving:
  <https://digikogu.taltech.ee/en/Download/10640497-04bf-4311-a6b0-cf79aaefc46b>
- f3 usage: <https://fight-flash-fraud.readthedocs.io/en/latest/usage.html>
- libpff header check:
  <https://github.com/libyal/libpff/blob/main/libpff/libpff_file_header.c>
- libpst: <https://raw.githubusercontent.com/pst-format/libpst/master/src/libpst.c>
- Microsoft outlook-pst: <https://github.com/microsoft/outlook-pst-rs>
- pstfree, header check in `src/ndb.rs`: <https://github.com/sp00nznet/pstfree>
- Format specifications implemented: [MS-VHDX], the VHD Image Format Specification, the VMware
  Virtual Disk Format 1.1, the QEMU qcow2 specification, [MS-PST].

The full comparison tables, about 90 sources, which ones could not be opened, and how the survey
was done: [research/part1-writeup.md](research/part1-writeup.md).

## Install

The tool is one executable with no dependencies. Copy it anywhere and run it.

The [releases page](https://github.com/jacobike/amanecer/releases) has executables for macOS,
Linux and Windows, each with a `SHA256SUMS` file. They are unsigned: macOS and Windows warn
before the first run.

Or build it from a checkout with Rust 1.100.1 and a C compiler:

```sh
cargo build --release --locked --manifest-path rust/Cargo.toml -p amanecer-cli
rust/target/release/amanecer --version
```

`pip install --pre amanecer` installs the same executable and the Python reference
implementation (`python -m amanecer`) from PyPI. Where no prebuilt wheel fits the system, pip
builds from source and needs Rust and a C compiler. See [docs/install.md](docs/install.md).

## Use

Work on an image of the evidence, not the original device. Write output to a different disk.

```sh
# What is in this image?
amanecer probe disk.img

# Recover deleted virtual disks and extract their files
amanecer recover disk.img -o /mnt/out/recovered --extract

# The drive may be counterfeit: detect its real capacity first
amanecer recover disk.img -o /mnt/out/recovered --extract --capacity auto

# Recover deleted files from a file system
amanecer undelete disk.img -o /mnt/out/undeleted

# Repair a partly encrypted virtual disk
amanecer repair damaged.vhdx -o /mnt/out/repaired

# Salvage partly encrypted files
amanecer salvage damaged.docx photo.jpg -o /mnt/out/salvaged
```

Every command takes `--help` and `--json`.

## Output

`recover` writes, for each container it finds:

- `recovered.<format>`: the rebuilt container.
- `guest.raw`: the guest disk as a raw image.
- `report.json`: where each piece was found and what confirmed it.
- `files-<offset>.csv`: one row per guest file, with a status.
- `files-<offset>/`: the files themselves, with `--extract`.

File statuses:

| Status | Meaning |
|---|---|
| `intact` | Every byte is at a confirmed location and a check covering the whole file passed. |
| `complete (unchecked)` | Every byte is at a confirmed location. No check exists for this file type. |
| `unconfirmed` | The bytes are present, but nothing confirms part of their placement. |
| `partial`, `damaged` | Part of the file is missing or failed a check. |
| `lost` | Nothing recoverable. |

amanecer does not call a file `intact` on a guess.

Each run writes a manifest, `amanecer-run.json`, with SHA-256 hashes of the inputs and outputs
and the exact options used. `amanecer verify-output` rechecks the outputs against it.

Recovered files are untrusted. amanecer does not open or execute them, and
`output-safety.json` lists the ones that can carry code. See
[docs/handling-recovered-files.md](docs/handling-recovered-files.md).

## Automation

Every operation has a JSON schema, and `generated/utcp-manual.json` describes the operations
for UTCP clients.

### MCP server

`amanecer mcp` is a Model Context Protocol server on stdin and stdout. It opens no network
port. Point a client at it like this:

```json
{
  "mcpServers": {
    "amanecer": {
      "command": "/path/to/amanecer",
      "args": ["mcp", "--case", "/path/to/case-folder"]
    }
  }
}
```

- It offers 19 tools: `probe`, `scan`, `image.info`, `image.verify`, `capacity`,
  `shadows.list`, `plan`, `run`, `verify-output`, the tool catalogue and adapter checks.
- It is read-only by default. Tools that write files (`recover`, `undelete`, `image.convert`
  and the rest) are not listed and cannot be called.
- `--allow-writes` enables them (30 tools in all). A large write or a step that needs a key still stops until a
  person approves it at a terminal with `amanecer approve`.
- Every call that reads evidence is logged in the case folder with a hash-chained step log.
  `amanecer replay` re-runs the log and compares the results.
- Keys and passphrases cannot be passed through MCP. They are read from a file.

It speaks protocol revision 2026-07-28 and accepts clients that open with the older
`initialize` handshake. It does not implement resources, prompts, elicitation or Tasks. The
tests drive it with the official Python MCP client.

### Tool index and adapters

`amanecer tools list` searches an index of 873 other forensic tools. It is a lookup aid, not a
set of integrations:

- 841 entries are a name and a link, imported from seven public lists (KapeFiles, the NIST
  Computer Forensics Tool Catalog, three "awesome" lists, Forensics Wiki page names and Google
  Turbinia). They carry no description, their licence is unverified and their maintenance
  status is unknown.
- 32 entries are curated, with a description of what the tool does.
- 7 tools run through `amanecer adapter`, under version and hash pins: qemu-img, libewf, The
  Sleuth Kit, libvshadow, libpff, PhotoRec and bulk_extractor. Adapters are tested on Linux
  ARM64 only.

The sources and their licences are credited in [NOTICE](NOTICE). See
[docs/interfaces.md](docs/interfaces.md).

## How it was tested

The repository holds two implementations: the Rust CLI and a Python reference. Tests run both
on the same input and compare every output file.

- 50 synthetic cases in 200 variants (plain host, file record wiped, two kinds of counterfeit
  drive). Both implementations produce identical output on all 200.
- Disks written by Windows 11: ReFS hosts with 4 KiB and 64 KiB clusters, a Dev Drive, and an
  NTFS volume with a shadow copy.
- A Hyper-V host: three deleted disks made by `New-VHD` and a deleted checkpoint chain.
- 160,000 damaged ZIP archives for the ZIP checker.

Results, including what failed: [research/validation.md](research/validation.md).

## Limits

- Alpha. The release executables are unsigned. Nobody outside the project has tested it.
- The Windows executable is cross-built on another system and is not run on Windows before
  release. On Windows, CI runs the Rust tests and the `image` comparison only.
- Most test data is synthetic. Real-software data covers one Windows 11 build under emulation and one Hyper-V host.
- Tested on one Hyper-V host. Of 120 files in a deleted checkpoint chain it recovered 112; the 8
  changed after the checkpoint came back `unconfirmed` or `damaged`. Not tested on VMware.
- It cannot recover a virtual disk whose header was overwritten when only the host's file
  record survives. One Windows Dev Drive case fails for this reason.
- It does not read the ReFS log. Deleted ReFS files whose directory pages were reused are not
  found.
- VMware COWD and SEsparse extents are not read.
- Headerless recovery cannot know that a VHDX log existed. It can return an earlier version
  of a file without saying so.
- `complete (unchecked)` means the structure is consistent, not that the content is right. A
  carved video whose index says the media data is N bytes long gets that status even when the
  last part of those N bytes is other data. In one test, 3 of 12 QuickTime files cut to 70%
  came back `complete (unchecked)` at full length.
- Recovery scores vary from one generated test disk to the next. Do not compare counts across
  reports.

The full list is in [docs/reference.md](docs/reference.md#limits-read-before-relying-on-it).

## Documentation

- [docs/reference.md](docs/reference.md): every command, output and limit in detail.
- [docs/methods.md](docs/methods.md): how recovery works.
- [docs/forensic-use.md](docs/forensic-use.md): manifests, hashes and evidence handling.
- [docs/encrypted-volumes.md](docs/encrypted-volumes.md): BitLocker and LUKS.
- [docs/architecture.md](docs/architecture.md) and [CONTRIBUTING.md](CONTRIBUTING.md): the code.
- [research/](research/): comparisons with other tools and validation results.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
