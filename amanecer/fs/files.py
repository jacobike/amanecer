"""Per-file verdicts and direct extraction for a guest volume (NTFS, ext2/3/4, XFS) inside any
reconstructed container (see core.reconstruction.Reconstruction).

For every file it reports which share of its bytes is:
  mapped      - located on the host through the reassembled container map
  stored      - mapped AND within the medium's real capacity (fake drives)
  unconfirmed - mapped, but at a fragment edge that no evidence fixes
and which content checks ran and whether they passed: file-type signature at the start, end marker,
text plausibility of the start, and internal checksums over the whole content (PNG chunk CRCs, ZIP
member CRCs; streamed, any size). Status:
  intact               every byte stored at a confirmed placement AND a content check covering the
                       file ran and passed: both its start signature and its end marker, or its own
                       internal checksums. An empty file is intact. "intact (resident)": the content
                       is stored inside the file's metadata record itself (NTFS resident, ext4 inline).
  intact (older version)
                       as intact, but the container says newer content may exist that was not
                       applied (a dirty VHDX log that was lost or not replayed): an exact earlier state
  intact (checksums)   some bytes lie at an unconfirmed fragment edge, but the file's own checksums
                       cover every byte and pass (PNG, ZIP-based), whatever its placement evidence
  complete (unchecked) every byte stored at a confirmed placement and no check failed, but no content
                       check covering the file exists for its type (no signature + end marker pair, no
                       internal checksums): the bytes are where the file system says; nothing confirms
                       what they hold
  unconfirmed          as intact or complete, but some bytes lie at an unconfirmed fragment edge (or,
                       on a wrapping counterfeit medium, no whole-content checksum confirms them)
  partial              some bytes not stored or not mapped, no failed check; also a file whose claimed
                       size far exceeds the data it has a location for (extracted truncated)
  damaged              a content check failed (signature, end marker, text, or internal checksums)
  lost                 nothing stored
"""
from __future__ import annotations

import bisect
import csv
import io
from itertools import chain, islice
import os
import struct
import zipfile
import zlib
from dataclasses import dataclass

from ..core.signatures import MAGIC, TAIL, TEXT, is_text, signature_check
from . import ntfs

DECODE_LIMIT = 256 << 20         # NTFS-compressed files up to this size are decoded for checks and extraction
from .guest import open_volume


@dataclass
class FileVerdict:
    path: str
    size: int
    mapped: float
    stored: float
    checks_failed: list
    status: str
    unconfirmed: float = 0.0


_paths = lambda vol, recs: ntfs.record_paths(recs)   # older name

ZERO_SLACK = 64 << 20       # unlocated bytes tolerated (written as holes) beyond the located data


def write_csv_report(path, header, rows):
    native = None
    if os.environ.get("AMANECER_IMPL") == "rust" and os.environ.get("AMANECER_NATIVE") != "0":
        try:
            from amanecer_engine import recovery_csv as native
        except ImportError:
            pass
    if native is None:
        with open(path, "x", newline="", encoding="utf-8") as output:
            csv.writer(output).writerows(chain((header,), rows))
        return
    remaining = chain((header,), rows)
    with open(path, "xb") as output:
        while batch := list(islice(remaining, 1024)):
            output.write(native([["" if field is None else str(field) for field in row]
                                 for row in batch]))


def _as_file(data):
    return io.BytesIO(data) if isinstance(data, (bytes, bytearray, memoryview)) else data


def _size_of(f) -> int:
    end = f.seek(0, os.SEEK_END)
    f.seek(0)
    return end


def _png_walk(f, size: int):
    """Yield (offset, length, type, crc_ok) per PNG chunk, streaming the CRC; crc_ok is None for a
    chunk that does not fit. Stops after IEND."""
    pos = 8
    while pos + 12 <= size:
        f.seek(pos)
        ln, typ = struct.unpack(">I4s", f.read(8))
        if pos + 12 + ln > size:
            yield pos, ln, typ, None
            return
        crc, left = zlib.crc32(typ), ln
        while left:
            b = f.read(min(left, 8 << 20))
            if not b:
                yield pos, ln, typ, None
                return
            crc = zlib.crc32(b, crc)
            left -= len(b)
        stored = struct.unpack(">I", f.read(4))[0]
        yield pos, ln, typ, stored == crc & 0xFFFFFFFF
        if typ == b"IEND":
            return
        pos += 12 + ln


def internal_checksums_ok(ext: str, data) -> bool:
    """Check a whole file (bytes, or a seekable binary file object) against its own checksums: every
    PNG chunk's CRC-32, every ZIP member's CRC-32 (DOCX/XLSX/PPTX are ZIP). Streamed, so any size.
    A file whose middle was overwritten fails here even when its start and end look right."""
    f = _as_file(data)
    try:
        if ext == "png":
            for _pos, _ln, typ, ok in _png_walk(f, _size_of(f)):
                if not ok:
                    return False
                if typ == b"IEND":
                    return True
            return False
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            return z.testzip() is None
    except Exception:
        return False


def checksums_cover_file(ext: str, data) -> bool:
    """True if the file's own checksums cover every byte of it and all pass: a PNG whose chunks run
    exactly to the end of the file, or a ZIP (DOCX/XLSX/...) whose members all pass their CRC-32 and
    whose central directory ends exactly at the end of the file. Such a file is byte-exact whatever
    its placement evidence; anything else (text, PDF, opaque data) is not self-verifying."""
    if not internal_checksums_ok(ext, data):
        return False
    f = _as_file(data)
    size = _size_of(f)
    if ext == "png":
        for pos, ln, typ, _ok in _png_walk(f, size):
            if typ == b"IEND":
                return pos + 12 + ln == size
        return False
    e = size - 22
    if e < 0:
        return False
    f.seek(e)
    eocd = f.read(22)
    if eocd[:4] != b"PK\x05\x06" or struct.unpack_from("<H", eocd, 20)[0] != 0:
        return False
    n, cd_size, cd_off = struct.unpack_from("<HII", eocd, 10)
    if cd_off + cd_size != e:
        return False
    # members must tile the file up to the central directory: each local header + name + extra + data
    f.seek(0)
    with zipfile.ZipFile(f) as z:
        infos = sorted(z.infolist(), key=lambda i: i.header_offset)
    pos = 0
    for i in infos:
        f.seek(pos)
        lh = f.read(30)
        if i.header_offset != pos or lh[:4] != b"PK\x03\x04":
            return False
        nl, xl = struct.unpack_from("<HH", lh, 26)
        pos += 30 + nl + xl + i.compress_size
        if i.flag_bits & 8:                        # data descriptor
            f.seek(pos)
            pos += 16 if f.read(4) == b"PK\x07\x08" else 12
    return pos == cd_off and len(infos) == n


def extent_checksums(vread, extents, size, extension, coverage=True):
    """Return the two checksum facts used by live and deleted recovery."""
    if ntfs.rust_selected():
        from amanecer_engine import check_file_extents
        try:
            checked = check_file_extents(vread, extents, size, extension == "png")
        except Exception:
            checked = None
        if checked is not None:
            valid, whole = checked
            return valid, coverage and whole
    body = ExtentFile(vread, extents, size)
    valid = internal_checksums_ok(extension, body)
    return valid, valid and coverage and checksums_cover_file(extension, body)


def newer_version_may_exist(res) -> str | None:
    """Why the guest view of `res` (a Result or a chain) may predate the container's last writes."""
    layers = [x[0] for x in getattr(res, "layers", None) or [(res,)]]
    for r in layers:
        why = (getattr(getattr(r, "layout", None), "details", None) or {}).get("newer_version_may_exist")
        if why:
            return why
    return None


class ExtentFile(io.RawIOBase):
    """Seekable read-only file object over a guest file's extents in the virtual disk (no copy)."""

    def __init__(self, vread, exts, size: int):
        super().__init__()
        self.vread, self.size, self.pos = vread, size, 0
        self.exts = sorted((vb, max(0, min(ln, size - vb)), vh) for vb, ln, vh in exts)
        self.starts = [e[0] for e in self.exts]

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        end = self.pos + max(0, min(n, self.size - self.pos))
        out, pos = [], self.pos
        while pos < end:
            i = bisect.bisect_right(self.starts, pos) - 1
            if i >= 0 and pos < self.exts[i][0] + self.exts[i][1]:
                vb, ln, vh = self.exts[i]
                k = min(end, vb + ln) - pos
                out.append(self.vread(vh + pos - vb, k) if vh is not None else bytes(k))
            else:
                nxt = self.starts[i + 1] if i + 1 < len(self.starts) else end
                k = min(end, nxt) - pos
                out.append(bytes(k))
            pos += k
        self.pos = end
        return b"".join(out)

    def readinto(self, b):
        d = self.read(len(b))
        b[:len(d)] = d
        return len(d)


def _tiles(exts, size: int) -> bool:
    """True if extents that have a location cover [0, size) without gaps."""
    pos = 0
    for vb, ln, vh in sorted(exts, key=lambda e: e[0]):
        ln = max(0, min(ln, size - vb))
        if ln == 0:
            continue
        if vh is None or vb > pos:
            return False
        pos = max(pos, vb + ln)
    return pos >= size


def _located(size: int, exts) -> int:
    return sum(max(0, min(ln, size - vb)) for vb, ln, vh in exts if vh is not None)


def overclaimed(size: int, exts) -> bool:
    """A file whose claimed size far exceeds the bytes it has a location for (more than ZERO_SLACK
    unlocated bytes, and more unlocated than located). A corrupt or hostile size field can claim
    terabytes; extracting such a file whole would mean writing mostly zeros."""
    missing = size - _located(size, exts)
    return missing > ZERO_SLACK and missing > size - missing


def verdicts(res, vol_offset: int, capacity=None) -> list[FileVerdict]:
    stale = newer_version_may_exist(res)
    wrap = capacity is not None and capacity.mode == "wrap"
    if wrap:
        # Bytes past the capacity may have survived (modulo); content checks decide. But on a wrapping
        # medium any slot, below the capacity too, may have been overwritten by a later write to one of
        # its aliases, and a start and end check cannot see a changed middle. So there a file is only
        # 'intact' when a checksum over its whole content (ZIP members, PNG chunks) holds.
        capacity = None
    vread = res.virtual_reader()
    vol = open_volume(vread, vol_offset)
    use_rust = ntfs.rust_selected()
    if use_rust:
        from amanecer_engine import choose_guest_verdict, recovery_content
    out = []
    for gf in vol.files():
        name, size, exts = gf.path, gf.size, gf.extents
        if gf.resident is not None:
            out.append(FileVerdict(name, size, 1.0, 1.0, [], "intact (older version)" if stale else "intact (resident)"))
            continue
        if overclaimed(size, exts):
            loc = _located(size, exts)
            frac = round(loc / size, 4)
            out.append(FileVerdict(name, size, frac, frac, ["size-exceeds-data"], "partial" if loc else "lost"))
            continue
        total = mapped = stored = unconf = 0
        cap = None if capacity is None else capacity.real_capacity
        for vbyte, length, vhost in exts:
            length = max(0, min(length, size - vbyte))
            if vhost is None or length == 0:
                continue
            unconf += res.unconfirmed_bytes(vhost, length)
            for _v, n, host in res.host_ranges(vhost, length):
                total += n
                if host is None:
                    continue
                mapped += n
                stored += n if cap is None else max(0, min(host + n, cap) - host)
        fails = []
        head_checked = tail_checked = False
        ext = name.rsplit(".", 1)[-1].lower() if "." in name.rsplit("/", 1)[-1] else ""
        # Content checks look at the content: an NTFS-compressed file is decoded first; EFS
        # ciphertext has no content check at all.
        cread, codec = vread, getattr(gf, "codec", None)
        if codec and codec[0] == "efs":
            ext = ""
        elif codec and codec[0] == "lznt1":
            decoded = None
            if size <= DECODE_LIMIT:
                try:
                    decoded = ntfs.decode_compressed(vread, exts, size, codec[1])
                except ValueError:
                    fails.append("decompression")
            if decoded is None:
                ext = ""
            else:
                cread, exts = (lambda o, n, d=decoded: d[o:o + n]), [(0, size, 0)]
        checks = None
        if use_rust:
            try:
                checks = recovery_content(cread, exts, size, ext, True)
            except Exception:
                pass
        if checks is not None:
            head_checked, tail_checked, whole_ok, self_verified, rejected = checks
            fails.extend(rejected)
        else:
            first = next((h for v, ln, h in exts if v == 0 and h is not None), None)
            if first is not None and size:
                head = cread(first, 512)
                sig = signature_check(ext, head[:min(512, size)])
                if sig is not None:
                    head_checked = True
                    if not sig:
                        fails.append("signature")
                if ext in TEXT and not is_text(head[:min(512, size)]):
                    fails.append("text")
            self_verified = whole_ok = False
            if ext in ("png", "zip", "docx", "xlsx", "pptx", "odt", "jar") and size and _tiles(exts, size):
                whole_ok, self_verified = extent_checksums(cread, exts, size, ext, coverage=bool(unconf))
                if not whole_ok:
                    fails.append("checksum")
            if ext in TAIL and size > TAIL[ext][0]:
                win, marker = TAIL[ext]
                endv = size - win
                for vbyte, length, vhost in exts:
                    if vhost is not None and vbyte <= endv < vbyte + length:
                        tail_checked = True
                        if marker not in cread(vhost + endv - vbyte, win):
                            fails.append("end-marker")
                        break
        frac_m = mapped / total if total else 1.0
        frac_s = stored / total if total else 1.0
        if use_rust and 0 <= size <= (1 << 64) - 1:
            st = choose_guest_verdict(frac_s, bool(unconf), wrap, bool(stale), size,
                                      (head_checked, tail_checked, whole_ok, self_verified, bool(fails)))
        elif frac_s >= 1.0 and not fails:
            if unconf:
                # placement unconfirmed, but the file's own checksums cover all of it and pass
                st = "intact (checksums)" if self_verified else "unconfirmed"
            elif wrap and not whole_ok:
                st = "unconfirmed"
            elif whole_ok or (head_checked and tail_checked) or size == 0:
                st = "intact"
            else:
                st = "complete (unchecked)"   # every byte where the file system says; nothing checks them
            if stale and st.startswith("intact"):
                st = "intact (older version)"
        elif frac_s == 0:
            st = "lost"
        else:
            st = "damaged" if fails else "partial"
        out.append(FileVerdict(name, size, round(frac_m, 4), round(frac_s, 4), fails, st,
                               round(unconf / total, 4) if total else 0.0))
    return sorted(out, key=lambda v: v.path)


def _parent_dir(outdir: str, parts: list, dirmap: dict) -> str:
    """Create (or reuse) the folder for parts[:-1] under outdir. A component that clashes with a file
    already written there (file "x", then "x/y") gets a deterministic " (2)", " (3)" ... suffix, and
    the choice is remembered so the rest of that folder follows it."""
    cur = outdir
    for i, comp in enumerate(parts[:-1]):
        key = tuple(parts[:i + 1])
        if key in dirmap:
            cur = dirmap[key]
            continue
        k, cand = 1, os.path.join(cur, comp)
        while True:
            try:
                os.makedirs(cand, exist_ok=True)
                if os.path.isdir(cand):
                    break
            except (FileExistsError, NotADirectoryError):
                pass
            k += 1
            cand = os.path.join(cur, f"{comp} ({k})")
        dirmap[key] = cur = cand
    return cur


FREE_MARGIN = 64 << 20


def copy_mapped_runs(output, vread, runs, length):
    """Write mapped bytes to an already reserved output and leave holes sparse."""
    if ntfs.rust_selected():
        from amanecer_engine import copy_file_extents
        try:
            copied = copy_file_extents(vread, output, runs, length)
        except OverflowError:
            copied = False
        if copied:
            output.truncate(length)
            return
    for vbyte, size, vhost in sorted(runs, key=lambda run: run[0]):
        size = min(size, length - vbyte)
        if size <= 0 or vhost is None:
            continue
        output.seek(vbyte)
        pos = 0
        while pos < size:
            step = min(8 << 20, size - pos)
            output.write(vread(vhost + pos, step))
            pos += step
    output.truncate(length)


def extract(res, vol_offset: int, outdir: str, capacity=None,
            include=("intact", "complete", "unconfirmed", "partial", "damaged")) -> list[dict]:
    """Write guest files directly from the reconstructed volume (no mount needed).

    Names from the volume are sanitised (core.safepath) and every file is created exclusively: a clash
    (duplicates, names equal after sanitising or on a case-insensitive output file system, a file "x"
    next to a folder "x") gets a deterministic " (2)" suffix, never an overwrite. A file that cannot be
    written is listed with its "error" and the others continue. Unmapped ranges are holes (sparse,
    read as zeros); a file whose claimed size far exceeds its located data is written only up to its
    last located byte ("truncated": true). Free space is checked before each file."""
    import shutil
    from ..core.safepath import open_new, safe_parts
    want = {v.path: v for v in verdicts(res, vol_offset, capacity) if v.status.split()[0] in include}
    vread = res.virtual_reader()
    vol = open_volume(vread, vol_offset)
    os.makedirs(outdir, exist_ok=True)
    out, dirmap = [], {}
    for gf in sorted(vol.files(), key=lambda g: g.path):
        v = want.get(gf.path)
        if v is None:
            continue
        rec = dict(path=gf.path, file=None, size=gf.size, status=v.status, stored=v.stored)
        try:
            parts = safe_parts(gf.path, seps="/")
            runs = None
            content = gf.resident
            codec = getattr(gf, "codec", None)
            if content is None and codec and codec[0] == "lznt1":
                if gf.size > DECODE_LIMIT:
                    raise ValueError(f"NTFS-compressed file over {DECODE_LIMIT >> 20} MiB: not decoded")
                content = ntfs.decode_compressed(vread, gf.extents, gf.size, codec[1])
                rec["decoded"] = "lznt1"
            if content is not None:
                length = need = len(content)
            else:
                runs = sorted((vb, max(0, min(ln, gf.size - vb)), vh) for vb, ln, vh in gf.extents)
                runs = [r for r in runs if r[1] > 0]
                length = gf.size
                if overclaimed(gf.size, gf.extents):
                    length = max([vb + ln for vb, ln, vh in runs if vh is not None] or [0])
                    rec["truncated"] = True
                need = sum(min(ln, length - vb) for vb, ln, vh in runs if vh is not None and vb < length)
            free = shutil.disk_usage(outdir).free
            if need + FREE_MARGIN > free:
                raise OSError(f"not enough free space on the output for {need} bytes ({free} free)")
            f, dst = open_new(os.path.join(_parent_dir(outdir, parts, dirmap), parts[-1]))
            rec["file"] = dst
            with f:
                if runs is None:
                    f.write(content)
                else:
                    copy_mapped_runs(f, vread, runs, length)
            rec["extents"] = [] if runs is None else \
                [dict(file_offset=vb, length=min(ln, length - vb), virtual_offset=vh)
                 for vb, ln, vh in runs if vb < length]
            if runs is None:
                rec["resident"] = True
            from ..core.provenance import hash_file
            h = hash_file(dst)
            rec["written_size"], rec["sha256"] = h["bytes_hashed"], h["sha256"]
        except (OSError, ValueError) as e:
            rec["error"] = f"{type(e).__name__}: {e}"
        out.append(rec)
    return out
