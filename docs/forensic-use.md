# Using results as evidence

amanecer records every run so that someone else can later check what was read, what was written,
with which software, and whether the outputs are still the ones the run produced. This page covers
what is logged, how to check it, what the statuses mean, chain-of-custody guidance, and the limits.

## The run manifest: `amanecer-run.json`

Every command that reads evidence (`scan`, `capacity`, `recover`, `undelete`, `carve`, `repair`,
`shadows list|extract`, `image info|verify|convert`, `pst rebuild|export`, `salvage`,
`match-attachments`) writes one manifest, created exclusively (an existing file is never replaced):

| command output         | manifest location                                         |
|------------------------|-----------------------------------------------------------|
| an output folder (`-o`)| `OUTPUT/amanecer-run.json`                                |
| an output file         | `OUTPUT.amanecer-run.json` next to it                     |
| stdout only            | only with `--log FILE`                                    |

`--log FILE` puts the manifest at FILE for any command. It is refused if FILE exists or is an input.
Next to the manifest goes a human-readable `amanecer-run.txt` (or `FILE.txt`); `--no-run-summary`
turns it off. If the output folder is refused (not new or empty, or overlapping an input), no
manifest is written into it and the command stops. `salvage` follows the same rule.

The manifest has three parts:

- `deterministic`: everything that depends only on the inputs, the options and the software. Keys
  are sorted and the encoding is fixed, so two identical runs give byte-identical content.
  - `software`: amanecer version, implementation and platform, with the git
    commit and Python runtime or extension versions where available.
  - `argv`, the full command line, and `options`, the parsed values including the defaults.
  - `inputs`: for each input, its absolute path, type (regular file, block device, directory, ...),
    size and SHA-256. With `--extra-hashes` it also has MD5 and SHA-1. A directory input lists every
    file in it with the same fields. For a disk image, it also lists every segment file (split raw,
    E01 segments, VMDK extents), the format, the media size and the hashes stored in an E01/AFF4.
    `stored_hashes_verified` is `true`/`false` once they were recomputed (`--verify-stored-hash`, or
    the `image verify` command, whose full result is under `facts`). Otherwise it is
    `not checked`. With `--no-hash-inputs` the inputs are not read for hashing, which helps with
    huge inputs, and each one records `"hash": "skipped (--no-hash-inputs)"`.
  - `outputs`: every file the run wrote, with path (relative to `output_root`), size and SHA-256.
  - `stdout`: byte count and SHA-256 of what was printed, so a saved transcript can be matched.
  - `stderr` lines, `warnings` (the `note:` and `damaged:` lines), `errors` and `exit_code`.
- `deterministic_sha256`: SHA-256 of the canonical serialisation of `deterministic`.
- `timing`: start and end in UTC and the duration. These are kept apart because they differ
  between runs.

Inputs are hashed before the command runs, by streaming reads of the file opened read-only.

## Hashes in the per-command reports

| report | per recovered item |
|---|---|
| `report.json` (recover, repair) | SHA-256 of `recovered.<format>`, `guest.raw`, replayed container |
| `files-<offset>.csv` | per guest file: status, mapped/stored/unconfirmed shares; with `--extract` also `extracted_as`, `extracted_size`, `sha256` |
| `files-<offset>-extracted.json` (`--extract`) | per written file: status, size, SHA-256, and the extents (file offset, length, virtual-disk offset) it was read from |
| `salvage-report.json` | per input: format, damaged runs and bytes, survived fraction, what verified it, `output`, `output_size`, `output_sha256`; for SQLite, `recovered_rows` (count, states, the two files below) |
| `NAME.recovered-rows.json`, `.csv` (salvage, SQLite) | size and SHA-256 of the database, `-journal` and `-wal` read; per row not in the current state: table, rowid, state, status, file, byte offset, page, journal record or WAL frame, how it was found, values |
| `match-report.csv` | per encrypted file: confidence, `restored_as`, `restored_sha256` |
| `export-index.csv` (pst export) | every exported file: message folder, size, SHA-256 |
| `shadows.json` | per shadow image: size, shadow copy IDs and creation time |

## Checking outputs later: `amanecer verify-output`

```
amanecer verify-output out/                      # folder holding amanecer-run.json
amanecer verify-output rebuilt.pst.amanecer-run.json
```

This rehashes every listed output. It reports files that were `modified` (different size or hash),
`missing`, or `extra` (in the output folder but not in the manifest). It also checks that the
manifest itself still matches its `deterministic_sha256`. The exit code is 0 when everything
matches and 1 otherwise. You can move or copy an output folder and still verify it, because paths
are relative to it.

`deterministic_sha256` detects accidental changes to the manifest only. Anyone who edits it can
recompute the hash. To fix the manifest in time, hash it or the `.txt` into your case notes, sign
it, or store it in write-once storage.

## What the statuses mean

Per guest file (`files-*.csv`):

- `intact`: every byte is at a confirmed placement and a content check that covers the whole file
  passed. `intact (checksums)` means the file's own checksums cover every byte. `intact (resident)`
  means the content sits in the file's metadata record.
- `intact (older version)`: as intact, but newer content may have existed and could not be applied.
- `complete (unchecked)`: every byte is placed and no check failed, but no check covers this type.
- `unconfirmed`: some bytes are placed only by inference, without anchor evidence.
- `partial` and `damaged`: some bytes are missing, or a content check failed.
- `lost`: nothing usable.

Per recovered SQLite row (`*.recovered-rows.json` and `.csv`):

- `state`: `deleted` (no live row has its rowid in its table), `superseded` (the live row with its
  rowid holds other values: this is an older version), `not live` (rowid unknown, and no live row
  holds these values), `uncommitted` (only in WAL frames after the last commit).
- `status`: `intact (checksums)` only for a cell in a WAL frame whose salts and checksum chain
  hold, since that checksum covers the whole page; `complete (unchecked)` for a whole cell whose
  record exactly fills its payload size (journal pages, database pages, carved cells); `partial`
  when bytes are lost: a freed cell whose first 4 bytes the freeblock header overwrote (its payload
  size and rowid, and for short cells its record header length, are gone), values overwritten by a
  newer cell, or an overflow chain that does not end where the payload does. Lost values are
  `null` with the type `lost`.
- `copies`: how many places held the same row; `file`, `offset`, `page` and `record` give the
  strongest one (a checksum-verified WAL frame, then a cell reached through a page's cell pointers,
  then the database before the journal and the WAL).

A row's rowid is reported only when the bytes give it. A freed cell's rowid is in the 4 bytes the
freeblock header overwrites, so such a row has no rowid unless an intact copy exists elsewhere (a
journal page, a WAL frame, a free page, or the unallocated space of a page).

Only `intact*` results are verified content. Report the others as reconstructions, along with the
fraction the CSV gives. In `match-report.csv`, only `name+size` with a single candidate is a safe
match. `size-only` and `multiple candidates` are leads. Salvaged files contain only the regions
their format verified; everything else is marked, zeroed or dropped as `--fill` says.

## Chain of custody

1. Image the medium first, with a write blocker and a tool of record. Hash the image when you
   acquire it (E01/AFF4 store this).
2. Work on a copy. Keep the original and record its hash. Run `image verify` or pass
   `--verify-stored-hash` so the manifest shows the stored hash was rechecked.
3. amanecer never writes to its inputs. Inputs are opened read-only. Every command refuses an
   output that is, contains or lies inside an input. Output files are created exclusively and
   output folders must be new or empty. The manifest records the input hashes taken at the start,
   and you can rehash the inputs after the run to show they did not change.
4. Keep the output folder with its `amanecer-run.json` and `.txt` together. Record
   `deterministic_sha256` (or the manifest's own SHA-256) in your notes. Run `verify-output` before
   you hand results over.
5. Another examiner can rerun the same `argv` with the same version on the same inputs and compare
   the `deterministic` sections. They should be identical, apart from paths if a different output
   folder was used.

## Limits

- Results are reconstructions from what survives. A status describes the evidence amanecer found
  and is not a certainty about the original. Read the README's "Limits" section.
- A disk image's input SHA-256 covers the container file(s) as stored. For E01/AFF4, the media
  hash is the stored one, recomputed only when you ask.
- The manifest is not signed, and `deterministic_sha256` does not stop deliberate tampering.
- A block device is hashed as it reads at the time of the run.
- `--no-hash-inputs` leaves the inputs unidentified, apart from path and size.
- The outputs of a run that was interrupted are listed as they stood at that moment (the exit
  code shows the interruption). Treat them as incomplete.
- Absolute paths and the platform string appear in the manifest. Redact them before you publish
  one.
