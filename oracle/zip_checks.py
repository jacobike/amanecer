#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the Rust ZIP checksum verdicts with the Python reference on damaged archives.

Needs the amanecer_engine extension. Every input must get a verdict from both, and the same one.
"""
import argparse
import io
import random
import struct
import sys
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.fs.files import checksums_cover_file, internal_checksums_ok  # noqa: E402
from amanecer_engine import check_file_extents  # noqa: E402

METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
NAMES = ("a.txt", "dir/b.bin", "dir/", "café.xml", "日本.txt", "a.txt", "x" * 90)


class Unseekable(io.RawIOBase):
    """A sink that makes zipfile write data descriptors."""

    def __init__(self):
        self.buffer = io.BytesIO()

    def writable(self):
        return True

    def write(self, data):
        return self.buffer.write(data)


def archive(rng):
    sink = Unseekable() if rng.random() < 0.25 else io.BytesIO()
    method = rng.choice(METHODS)
    with zipfile.ZipFile(sink, "w", method) as out:
        for _ in range(rng.choice((0, 1, 1, 2, 3, 6))):
            name = rng.choice(NAMES)
            body = (rng.randbytes(rng.choice((0, 1, 40, 700))) if rng.random() < 0.5
                    else b"line of text\n" * rng.choice((0, 3, 500, 120000)))
            with out.open(name, "w", force_zip64=rng.random() < 0.1) as member:
                member.write(body)
        if rng.random() < 0.15:
            out.comment = b"comment" * rng.randrange(1, 20)
    raw = sink.buffer.getvalue() if isinstance(sink, Unseekable) else sink.getvalue()
    return bytes(raw)


def damage(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice((0, 1, 1, 1, 2, 3))):
        if not data:
            break
        kind = rng.randrange(8)
        at = rng.randrange(len(data))
        if kind == 0:
            data[at] ^= 1 << rng.randrange(8)
        elif kind == 1:
            data[at:at + rng.randrange(1, 64)] = bytes(rng.randrange(1, 64))
        elif kind == 2:
            del data[at:]
        elif kind == 3:
            data += rng.randbytes(rng.randrange(1, 80))
        elif kind == 4:
            data[:0] = rng.randbytes(rng.randrange(1, 80))
        elif kind == 5:
            del data[at:at + rng.randrange(1, 40)]
        else:
            # a field of one of the records, set to a boundary value
            marks = [i for i in range(len(data) - 3) if data[i:i + 2] == b"PK" and data[i + 2] in (1, 3, 5, 6)]
            if marks:
                at = rng.choice(marks) + rng.randrange(4, 46)
                width = rng.choice((2, 4))
                value = rng.choice((0, 1, 8, 0x20, 0x40, 0x800, 99, 0xffff, 0xffffffff, len(data), rng.randrange(1 << 16)))
                data[at:at + width] = struct.pack("<Q", value)[:width]
    return bytes(data)


def reference(data):
    valid = internal_checksums_ok("zip", data)
    try:
        return valid, valid and checksums_cover_file("zip", data)
    except Exception:
        return valid, False


def native(data):
    def read(offset, length):
        return data[offset:offset + length].ljust(length, b"\0")
    return check_file_extents(read, [(0, len(data), 0)], len(data), False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", type=Path, help="write mismatching inputs here")
    args = parser.parse_args()
    warnings.simplefilter("ignore")
    rng = random.Random(args.seed)
    mismatches, verdicts = [], {}
    base = [archive(rng) for _ in range(300)]
    for index in range(args.count):
        data = rng.choice(base)
        if index >= len(base):
            data = damage(rng, data)
        else:
            data = base[index]
        expected = reference(data)
        try:
            actual = native(data)
        except Exception as error:
            actual = repr(error)
        actual = tuple(actual) if isinstance(actual, (tuple, list)) else actual
        verdicts[expected] = verdicts.get(expected, 0) + 1
        if actual != expected:
            mismatches.append((index, expected, actual))
            if args.keep and len(mismatches) <= 20:
                args.keep.mkdir(parents=True, exist_ok=True)
                (args.keep / f"{index}.zip").write_bytes(data)
    for row in mismatches[:15]:
        print("MISMATCH input %d: reference %s, rust %s" % row)
    print(f"{args.count - len(mismatches)}/{args.count} verdicts matched; reference verdicts {verdicts}")
    return int(bool(mismatches))


if __name__ == "__main__":
    sys.exit(main())
