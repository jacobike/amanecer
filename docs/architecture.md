# Architecture

amanecer is organised in layers. Each layer only talks to the ones below it, through small interfaces, so a contributor can add a container format, a file system or a mail format without touching the rest.

Installing the 0.2 preview with pip installs the standalone Rust binary as
`amanecer`. The Rust workspace contains the CLI and native implementations and
uses the shared schemas and catalogue. Run `python -m amanecer` to exercise the
Python reference described below. [Rust workspace](design/0.2-architecture.md#2-rust-workspace-layout) · [Rust preview](../rust/README.md)

```
                 cli.py   (collects subcommands from each package)
                    |
   +----------------+-------------------+---------------------+
   |                |                   |                     |
containers/      core/cli.py        mail/pst/             (your package)
  cli.py         `capacity`           cli.py  `pst ...`
  `scan`,`recover`
   |
   |  plugin.py per format: find(), reconstruct() -> Reconstruction, file_layout()
   v
containers/vhdx/ vhd/ vmdk/ qcow2/ vdi/   format.py (spec parsing) + plugin.py (Layout, header search)
                                   vhdx/log.py (log replay), vmdk/stream.py (stream-optimized walker)
containers/common/                 layout.py  assemble.py (the shared reassembly loop)  export.py
                                   codec.py (compressed blocks)  chain.py (differencing chains)
                                   guest.py (the loop on the guest disk itself, when the block table is unknown)
   |
   |  uses guest-side knowledge through fs/, and host access through core/
   v
fs/        guest.py  ntfs.py  ext4.py  xfs.py  fat.py  refs.py  partitions.py  anchors.py  files.py
           vss.py (shadow copies)  cli.py (`shadows`)
           deleted/ (ntfs, ext4, xfs, fat: deleted files; cli.py `undelete`)
carve/     signatures.py (the table)  validators.py  carver.py  cli.py (`carve`)
core/      image.py (opens every input format)  imageformats/ (ewf, aff4, split, vdisk)
           mapping.py  capacity.py  host.py  signatures.py  reconstruction.py  entropy.py  crc.py
crypto/    bitlocker.py  luks.py  unlock.py (UnlockedImage)  keys.py (Secret)  primitives.py
salvage/   core.py  regions.py  families.py  keystream.py  zipfmt.py  pdf.py  images.py  sqlite.py  cli.py
```

## The packages

| Package | What lives there | Depends on |
|---|---|---|
| `core/` | Things true of any recovery: read-only image access (`image.py`), the map from container file offsets to host offsets (`mapping.py`), counterfeit-capacity detection (`capacity.py`), host file-system helpers (`host.py`), file-type signatures (`signatures.py`), ciphertext-like byte ranges (`entropy.py`), CRC-32C (`crc.py`), and the `Reconstruction` interface (`reconstruction.py`). | nothing else in amanecer, apart from `host.py`, which uses `fs/ntfs.py` |
| `fs/` | Guest-side and host-side file-system knowledge: the guest interface (`guest.py`), NTFS (`ntfs.py`), ext2/3/4 (`ext4.py`), XFS (`xfs.py`), FAT12/16/32 and exFAT (`fat.py`) parsing, ReFS 3.x host metadata (`refs.py`: free-space map, live files, older table copies), finding volumes on a disk (`partitions.py`), turning a guest volume into *anchors* (`anchors.py`), per-file verdicts and extraction (`files.py`), and Volume Shadow Copies (`vss.py`). | `core/` |
| `containers/` | One subpackage per container format, each with a `plugin.py`. `common/` holds what all formats share: the `Layout` (virtual block → file offset), the reassembly loop, the outputs, and `guest.py`, which runs the same loop on an identity layout of the guest disk when the block table is lost (headerless recovery) or partly encrypted (`repair.py`). `containers/__init__.py` lists the plugins; `containers/cli.py` runs `scan` and `recover` over all of them. | `core/`, `fs/` |
| `fs/deleted/` | Deleted-file recovery: per file system, `allocation(vol)` (what is in use now) and `deleted(vol)` (stale metadata: free MFT records, journal/log copies, 0xE5 entries); verdicts and extraction; `undelete`, `recover --deleted`. | `fs/`, `core/`, `carve/validators.py` (XFS sizes) |
| `carve/` | Signature carving: a data table of families, structure-walking validators, the carver (free-space streams, bifragment gap carving, ZIP and PNG placement in any order); `carve`, `recover --carve`. | `core/`, `fs/deleted` (allocation maps) |
| `mail/` | Mail stores. `mail/pst/` contains:<br>• `layout.py`: the 512-byte and 4 KiB page layouts;<br>• `rebuild.py`: rebuilds a damaged PST/OST's index and header;<br>• `reader.py`: reads messages, recipients and attachments without folder tables;<br>• `crypt.py`: the [MS-PST] encodings;<br>• `rtf.py`: compressed RTF and HTML de-encapsulation.<br>`mail/match.py`: `match-attachments`, restoring encrypted files from attachments. | nothing else in amanecer |
| `core/imageformats/` | Readers for input images: EWF v1/v2, AFF4, split raw, and VMDK/VHD/VHDX/qcow2/VDI used as the input disk. `core.image.Image(path)` picks one from the file's signature. Each is a `BaseImage` with `size`, `read`, `find_all`, `info` and `verify`. | `core/`; `vdisk.py` also uses the container format parsers |
| `crypto/` | Encrypted volumes opened with a key the user supplies: BitLocker (`bitlocker.py`), LUKS1/2 (`luks.py`). `unlock.UnlockedImage` is a `BaseImage` over the plaintext; `core.image.Image()` returns it for an input registered with `--unlock` (`core.image.set_unlock`), so every command reads decrypted volumes unchanged. Keys are `keys.Secret` objects that never print. Ciphers from the optional `cryptography` package. | `core/` |
| `core/quarantine.py`, `core/outputsafety.py` | Output safety around every command with `--output` (hooked in `cli.py`): the same-device check before (`safepath.same_device`), and after: modes 0644/0444, danger flags, ClamAV, quarantine ZIP, `output-safety.json`. Touches only an output the run created. | `core/` |
| `salvage/` | `amanecer salvage`:<br>• `regions.py`: finds the damage and names the pattern;<br>• `families.py`: the catalogued layouts, and `--identify`;<br>• `keystream.py`: keystream reuse;<br>• one module per format. | `mail/pst`, for PST |
| `cli.py` | Builds the `amanecer` command from each package's `register(subparsers)`. | the packages it lists |

## The two interfaces that matter

### `Reconstruction` (`core/reconstruction.py`)

Every container plugin returns one of these. Everything downstream (file verdicts, extraction, reports) uses only this:

```python
class Reconstruction(ABC):
    kind: str                      # "vhdx"
    virtual_size: int
    guest_volumes: list[int]       # byte offsets of guest file systems on the virtual disk
    notes: list[str]

    def virtual_reader(self) -> Callable[[int, int], bytes]: ...
    def host_ranges(self, voffset, length) -> list[tuple[int, int, int | None]]: ...
    def unconfirmed_bytes(self, voffset, length) -> int: ...   # placement not fixed by evidence
    def write(self, outdir, extra=None) -> dict: ...
```

`host_ranges` is what lets `fs/files.py` say, per guest file, how much of it was mapped and how much of that lay within a counterfeit medium's real capacity, without knowing anything about BATs or grain tables.

### Container plugin (`containers/<name>/plugin.py`)

```python
NAME = "vhdx"
DESCRIPTION = "..."
def find(image) -> list[tuple[int, str]]                       # candidate headers: (host offset, summary)
def reconstruct(image, offset, host_free, cluster, log, host_limit=None, hint=(), base=None, **kw) -> Reconstruction
#   base: the parent's virtual reader for a differencing disk; kw: format options (log_replay for VHDX)
def file_layout(read, size) -> Layout                          # an intact file's layout (oracle, tools)
```

Most plugins implement `reconstruct` in one line, using `containers.common.assemble.Assembler` with their own `layout(read)` function.

`containers/common/chain.py` builds a `ChainResult`, itself a `Reconstruction`, from a child and its parents (each a `Result`), so verdicts and extraction work on a merged checkpoint chain unchanged.

See [adding-a-container.md](adding-a-container.md).

### Guest file system (`fs/guest.py`)

The assembler and `fs/files.py` see a guest volume only through this:

```python
vol = open_volume(vread, offset)       # ntfs.GuestVolume | ext4.Volume | xfs.Volume | fat.Volume
vol.kind, vol.cluster, vol.volume_size
vol.files()  -> [GuestFile(path, size, extents=[(file_offset, length, voffset | None)], resident)]
vol.anchors(vread, max_records, vmapped) -> [Anchor]
```

An `Anchor` may carry `index=(signature, signature_offset, key_offset, struct_format, alignment)` and a `key`: the assembler then looks the structure up host-wide by its key (an XFS inode by `di_ino`, an XFS B+tree block by its disk address). With no key it takes every copy of the signature and keeps those where the anchor's own check passes (an ext4 extent block whose CRC binds it to its inode). An anchor with `weak=True` is a consistency check no checksum backs; the assembler caps what such anchors add to one placement, so they never confirm one alone. A new guest file system implements these three members and adds itself to `guest.probe` and `guest.open_volume`.

## Conventions

- **Read-only input.** Every image is opened read-only through `core.image.Image`; raw images use `mmap`. Reads past the end return zeros. No module may write next to an input.
- **Untrusted outputs.** Files written out of evidence never get an execute bit (`safepath.open_new` sets 0644; the after-pass sets every output's mode) and are never opened.
- **Keys.** A key is read from a file or stdin, held in a `crypto.keys.Secret`, and never logged, printed, pickled or written to a report.
- **No required dependencies.** The standard library only. Optional accelerators (numpy for the PST scan, the `amanecer_native` kernels) must have a pure-Python fallback that gives the same answer.
- **Hostile input.** Every parser treats its input as hostile: sizes and counts from a header are bounded before anything is allocated or looped over, trees are walked with a visited set, and a malformed structure raises the module's own error (`ValueError`, `PstError`), never `IndexError`/`struct.error`. `tests/fuzz/` checks this.
- **Evidence over guesses.** A placement is accepted because anchors confirm it, and every output carries the evidence behind it (`report.json`, `files-*.csv`). When something is unknown, say so; don't fill it with zeros silently. A file is only called `intact` when no unconfirmed range touches it and a content check covering it (start signature and end marker, or its own checksums) passed; fully placed files with no such check are `complete (unchecked)`. The end-to-end suite counts *false-intact* files, and that count must stay 0.
- **Seeds.** For a guest unreadable from fragment 0, `Assembler._seeds` asks one `_seed_<fs>` method per file system for candidate (volume start, placements) sets; a new guest file system adds one there.
- **Synthetic test data only.** No real disk images, mailboxes or personal data in the repository, issues or test fixtures.
- **Linux first.** Most development and CI run on Linux. The Rust CLI also builds and runs on macOS and Windows; recovery is tested least on Windows. [Installation guide](install.md)

## Compiled kernels

`core/native.py` loads the optional `amanecer_native` extension (`native/`, Rust + PyO3) and hands
it to the few loops that scan bytes; `AMANECER_NATIVE=0` turns it off. Every kernel mirrors a Python
function exactly (`tests/test_native.py` compares them), and where Python's own semantics cannot be
reproduced bit for bit (float summation order in the entropy test, `str.isprintable` for non-ASCII
text), the kernel answers "undecided" for that window and the Python version decides it.

Throughput on one Linux container (aarch64, Python 3.11; `tests/bench/bench.py`; synthetic data;
"python" is the pure-Python path, with numpy for the PST scan where noted):

| Kernel | Python MB/s | Native MB/s | Speedup |
|---|---:|---:|---:|
| CRC-32C | 24 | 12,700 | 520x |
| VHDX BAT search (`repair._find_bat`) | 71 | 12,600 | 177x |
| LZ4 block decode | 63 | 9,100 | 145x |
| Snappy decode | 401 | 6,500 | 16x |
| salvage random windows (64 B) | 12 | 278 | 23x |
| salvage text damage (8 B) | 25 | 197 | 8x |
| signature search, 7 needles over 2.7 GB | 4,200 | 66,700 | 16x |
| PST scan 512 / 4K, no numpy | 547 / 1,316 | 28,600 / 6,200 | 52x / 4.7x |
| PST scan 512 / 4K, with numpy | 1,758 / 2,051 | 28,600 / 6,200 | 16x / 3x |
| ciphertext chunks (`entropy.flagged`), text | 74 | 259 | 3.5x |
| ciphertext chunks over a whole host image | 276 | 285 | 1.0x (zlib bound) |

End to end, `recover` on the 2.7 GB `real-1` host image (outputs byte-identical): 5.4 s to 1.8 s;
with `--no-mft-hint` 9.8 s to 4.8 s; the wrapped counterfeit variant 23.4 s to 11.1 s; headerless
26.0 s to 16.7 s. What remains is Python object work in `containers/common/assemble.py` (anchor
scoring, many small reads) and the deflate test, which must stay on CPython's zlib because its
verdict depends on the exact compressed size.
