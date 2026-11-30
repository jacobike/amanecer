# Adding a container format

This walks through adding a format. The examples use qcow2, which is implemented (`amanecer/containers/qcow2/`), so you can read the finished version next to this guide. The VDI plugin (`amanecer/containers/vdi/`) is the smallest complete example; VHD, VHDX and VMDK follow the same pattern.

You do **not** write reassembly logic. Every format shares one assembler (`containers/common/assemble.py`): fragment 0 placement, guest anchors, candidate votes, wrap-medium aliases, seeding and unconfirmed-range reporting. A format supplies only two things: how to find its header, and how to turn its block table into a `Layout`.

## 1. Create the package

```
amanecer/containers/qcow2/
  __init__.py      one-line docstring
  format.py        parse headers and tables from a read(offset, n) callable; no other I/O
  plugin.py        NAME, DESCRIPTION, find(), reconstruct(), file_layout()
```

Keep `format.py` free of recovery logic. It should parse an intact or partly readable container and report in `warnings` what it could not read, so others can reuse it. Cite the specification and its section numbers in docstrings.

## 2. Return a `Layout`

```python
from ..common.layout import Layout

def layout(read) -> Layout | None:
    info = format.parse(read)              # read() is the container FILE, as far as it is mapped
    if not info.valid:
        return None
    return Layout(
        kind="qcow2",
        virtual_size=info.size,
        block_size=info.cluster_size,      # granularity of the block table
        blocks={vblock: file_offset, ...}, # only blocks stored in this file
        file_size=...,                     # end of the furthest block or table
        warnings=info.warnings,
        details={...},                     # format facts for report.json
        metadata_end=...,                  # end of headers and tables
    )
```

If the file *is* the disk (a fixed or flat format), pass `identity=True` and leave `blocks` empty.

The other `Layout` fields are optional; fill those your format has:

| Field | For | Example |
|---|---|---|
| `compressed` | block → `(file_offset, length, codec[, prefix])` for blocks stored compressed. `length` may be an upper bound (trailing bytes are ignored); `prefix` is bytes stored right before the stream, checked and searched for | qcow2 compressed clusters (`"deflate"`, `"zstd"`), VMDK grains (`"vmdk-grain"`) |
| `zero` | blocks that read as zeros *and hide a parent* | VHDX `PAYLOAD_BLOCK_ZERO`, qcow2 zero flag |
| `partial` | block → `[(a, b)]` byte ranges within the block that this file holds; the rest falls through to the parent | VHD/VHDX sector bitmaps, qcow2 subclusters |
| `parent` | a differencing disk: `dict(match={id_name: value or [values]}, name=...)` | VHDX `{"vhdx_data_write_guid": [...]}` |
| `ids` | identifiers by which a child names this file as its parent | `{"vhd_uuid": ...}` |
| `reparse` | block tables may lie outside the mapped part: the assembler parses again as fragments are placed, and at the end | qcow2 L2 tables not yet readable |
| `overlay` | `(file_offset, bytes)` patches read over the file | the replayed VHDX log |
| `checks` | `(file_offset, length, check(bytes) -> True/False/None, weight, kind)`: the format's own structural evidence, used like guest anchors | a qcow2 snapshot table not read yet |
| `tables` | `(file_offset, length)` of metadata that must be mapped too | VHDX sector bitmaps, qcow2 snapshot L1 tables and LUKS header |
| `decrypt`, `decrypt_file` | `decrypt(file_offset, virtual_offset, bytes)` for stored blocks, 512-byte aligned, and the same by file offset alone (used to check guest anchors at candidate placements) | encrypted qcow2 |
| `details["pending"]` | a count of structures still unread: a re-read that lowers it is adopted even with no more blocks | qcow2 snapshot tables |

A format made of several files (a VMDK descriptor and its extents) can present them as one composite file: see `vmdk/extentset.py`.

Compressed blocks get their own evidence for free: the shared assembler checks that a candidate placement turns each one into a complete stream (`common/codec.py`). Add a codec there if your format needs one.

### Differencing disks

You do not write merge logic either. Give the child a `parent` and the parent `ids`; `common/chain.py` finds parents among recovered containers and `--parent` files, reassembles the child with the guest read through the parent (the `base` argument the assembler takes), and writes the merged guest with per-block attribution. Make `reconstruct` accept `base=None, **kw` and pass `base` on to `Assembler`.

### When the shared assembler does not fit

A format whose blocks identify themselves can follow them instead. The stream-optimized VMDK walker (`vmdk/stream.py`) is an example: it returns the same `Result` (a `FileMap` and a `Layout`), so reports, guest files and chains work unchanged.

## 3. The plugin

```python
NAME = "qcow2"
DESCRIPTION = "QEMU copy-on-write v2/v3"

def find(image):                         # [(host_offset, one-line summary)]
    return [(h, "...") for h in image.find_all(b"QFI\xfb", align=512) if format.header_ok(image.read(h, 512))]

def reconstruct(image, offset, host_free=None, cluster=4096, log=print, host_limit=None, hint=(), base=None, **kw):
    return Assembler(image, offset, layout, host_free or [], cluster, log=log, host_limit=host_limit,
                     hint=hint, base=base).run()

def file_layout(read, size):             # layout of an intact file (used by the oracle in tests)
    return layout(read)
```

Two other options are available:
- If the format's header sits somewhere other than file offset 0, locate the start yourself. The fixed-VHD plugin does this: it finds a partition table, and passes structures found independently as `known=[(file_offset, length, host_offset)]`.
- `Assembler` accepts any `parse(read) -> Layout`.

## 4. Register

Add the plugin's module path to `PLUGINS` in `amanecer/containers/__init__.py`. `amanecer scan` and `amanecer recover` then pick it up, along with `--format <NAME>`.

## 5. Test

- **Unit tests** in `tests/test_unit.py`. Build headers in memory from the specification; don't commit binary fixtures larger than a few KiB. `TestContainerFormats` has examples.
- **An end-to-end case** in `tests/run_cases.py`:
  - extend `tests/gen/make_case.py`, which runs inside the test container, to produce your format, for example `qemu-img convert -O qcow2`;
  - add a line to `CASES` and to `PLUGIN`;
  - for a differencing format, `--chain` puts a parent and a child on the host; formats qemu-img cannot write as children are written by `tests/gen/diffgen.py` from the specification, and cross-checked in the generator with an independent reader where one exists (libvhdi for VHD/VHDX, qemu's log replay for VHDX logs).

  The generator records the true host runlist before deletion, so the oracle stays exact.
- Report the oracle table in your pull request: before and after, every variant, including the cases that get worse, and the `false-intact` column. It must stay 0.

## Ideas that would help every format

These belong in `common/` or `fs/`, not in a plugin:
- more specific anchors (for example ZIP local headers with CRCs, or metadata of a guest file system that has no `fs/` reader);
- better use of the host's free-space map when it is damaged;
- support for several old copies of the same container on one host.
