"""Deleted files on NTFS.

Evidence used (layout from the NTFS documentation of the Linux-NTFS project and [MS-FSCC]):
  * FILE records whose header flag "in use" (0x0001) is clear, or which $MFT's $BITMAP marks free,
    but which still carry $FILE_NAME and $DATA: the name, parent reference, size and either the
    resident content or the runlist. Extension records (base reference != 0) contribute $DATA
    attributes that continue the runlist (start VCN > 0).
  * $I30 index slack: the bytes of each INDX block past its "bytes in use" mark still hold index
    entries (an MFT reference plus a $FILE_NAME copy) of files removed from that directory. When the
    referenced record has been reused, these are the only trace: a name, size and parent with no
    content (`name_only`).
  * $Bitmap now: clusters of a deleted file's runlist that are marked in use again were reallocated
    (to another file or to metadata), so those bytes are counted as overwritten.
Paths follow the $FILE_NAME parent references; a parent whose sequence number no longer matches
(the directory record was reused) puts the file under "$Orphan/".

Resident content is the record's own bytes, so the record is its evidence: a record whose update
sequence does not match in every sector was not written whole ("torn"), and a record that the
$MFT bitmap marks in use again (its in-use flag still clear) is being reused by another file
("reallocated"). Either keeps the content from `intact (resident)`.

Timestamps: the four of $STANDARD_INFORMATION and the four of the $FILE_NAME the name comes from
(for index slack, the $FILE_NAME copy in the index entry).
"""
from __future__ import annotations

import struct

from .. import ntfs as N
from . import Allocation, DeletedFile, times as T

FILETIME_MIN, FILETIME_MAX = 119600064000000000, 159725664000000000     # 1980 .. 2107


def allocation(vol) -> Allocation | None:
    bm = vol._bitmap()
    if bm is None or not vol.bitmap_consistent():
        return None
    nclus = vol.boot.total_sectors // vol.boot.sectors_per_cluster
    return Allocation(vol.base, vol.boot.cluster, bm, nclus)


def _records(vol):
    """{n: (FileRecord, sequence number)} for every record with a FILE header."""
    out = {}
    rs = vol.boot.record_size
    for vb, ln, h in N.runs_to_extents(vol.mft_runs, vol.boot.cluster, vol.base):
        if h is None:
            continue
        first, nrec = vb // rs, min(ln // rs, vol.mft_record_count() - vb // rs)
        step = max(1, (4 << 20) // rs)
        for k in range(0, max(0, nrec), step):
            cnt = min(step, nrec - k)
            offset = h + k * rs
            buf = vol.read_src(offset, cnt * rs)
            for i, record, sequence in N.parse_record_batch(buf, offset, rs, vol.boot.bytes_per_sector):
                out[first + k + i] = (record, sequence)
    return out


def _fn_attrs(r):
    """[(parent number, parent seq, name, namespace, real size, value)] from $FILE_NAME."""
    out = []
    for a in r.attrs:
        if a.type == N.AT_FILE_NAME and a.resident and len(a.value) >= 66:
            v = a.value
            ref = int.from_bytes(v[0:8], "little")
            nl = v[64]
            out.append((ref & 0xFFFFFFFFFFFF, ref >> 48, v[66:66 + 2 * nl].decode("utf-16-le", "replace"), v[65],
                        struct.unpack_from("<Q", v, 48)[0], v))
    return out


def record_times(r, fn) -> list:
    """$STANDARD_INFORMATION times of record r, then those of its $FILE_NAME fn."""
    si = next((a for a in r.attrs if a.type == N.AT_STANDARD_INFORMATION and a.resident), None)
    if si is None:
        out = [T.absent("$STANDARD_INFORMATION", k, "not recorded: no $STANDARD_INFORMATION attribute")
               for k in T.NTFS_FIELDS]
    else:
        out = T.ntfs("$STANDARD_INFORMATION", si.value, 0)
    return out + T.ntfs("$FILE_NAME", fn[5], 8)


def _pick(fns):
    if not fns:
        return None
    return max(fns, key=lambda x: (x[3] != 2, len(x[2])))        # prefer Win32/POSIX over DOS 8.3


def _pather(recs, in_use, extra_names=None):
    cache = {}

    def path(n, depth=0):
        if n == 5:
            return ""
        if n in cache:
            return cache[n]
        if depth > 64 or n not in recs:
            return "$Orphan"
        r, _seq = recs[n]
        fn = _pick(_fn_attrs(r))
        if fn is None:
            return "$Orphan"
        par, pseq, name, _ns, _sz, _v = fn
        p = _parent_path(par, pseq, depth)
        cache[n] = p + "/" + name
        return cache[n]

    def _parent_path(par, pseq, depth=0):
        if par == 5:
            return ""
        if par not in recs:
            return "/$Orphan"
        pr, cur = recs[par]
        live = par in in_use
        if cur == pseq or (not live and cur == (pseq + 1) & 0xFFFF) or not pseq:
            return path(par, depth + 1)
        return "/$Orphan"
    path.parent = _parent_path
    return path


def _data_runs(n, r, ext_by_base):
    """(data size, runs, resident bytes or None, notes) for the unnamed $DATA of record n."""
    attrs = [a for a in r.attrs if a.type == N.AT_DATA and a.name == ""]
    for e in ext_by_base.get(n, ()):
        attrs += [a for a in e.attrs if a.type == N.AT_DATA and a.name == ""]
    if not attrs:
        return None
    first = next((a for a in attrs if a.resident or a.start_vcn == 0), None)
    if first is None:
        return 0, [], None, ["no $DATA with start VCN 0 (attribute list record lost)"]
    if first.resident:
        return first.data_size, [], first.value[:first.data_size], []
    runs, notes, vcn = [], [], 0
    for a in sorted((a for a in attrs if not a.resident), key=lambda a: a.start_vcn):
        if a.start_vcn != vcn:
            if a.start_vcn > vcn:
                runs.append((a.start_vcn - vcn, None))
                notes.append(f"runlist gap at VCN {vcn}")
            else:
                continue
        runs += a.runs
        vcn = a.start_vcn + sum(ln for ln, _ in a.runs)
    return first.data_size, runs, None, notes


def _i30_slack(vol, n, r):
    """Index entries found past the in-use mark of each INDX block of directory record n:
    [(mft number, seq, name, real size, $FILE_NAME value)]."""
    a = next((x for x in r.attrs if x.type == N.AT_INDEX_ALLOCATION and x.name == "$I30" and not x.resident), None)
    if a is None:
        return []
    isz, out = vol.boot.index_size, []
    total = 0
    for _vb, ln, h in N.runs_to_extents(a.runs, vol.boot.cluster, vol.base):
        if h is None:
            continue
        for k in range(0, ln, isz):
            total += 1
            if total > 1 << 16:
                return out
            blk = bytearray(vol.read_src(h + k, isz))
            if blk[:4] != b"INDX":
                continue
            N.apply_fixups(blk, vol.boot.bytes_per_sector)
            eoff, used, alloc = struct.unpack_from("<III", blk, 0x18)
            lo, hi = 0x18 + used, min(0x18 + alloc, isz)
            p = (lo + 7) & ~7
            while p + 82 <= hi:
                e = _entry(blk, p, n)
                if e is None:
                    p += 8
                    continue
                out.append(e[:4] + e[5:])
                p += max(8, e[4])
    return out


def _entry(b, p, parent):
    ref = int.from_bytes(b[p:p + 8], "little")
    elen, klen = struct.unpack_from("<HH", b, p + 8)
    k = p + 16
    if klen < 66 or k + klen > len(b):
        return None
    v = b[k:k + klen]
    if int.from_bytes(v[0:6], "little") != parent:
        return None
    nl, ns = v[64], v[65]
    if not nl or ns > 3 or 66 + 2 * nl > klen:
        return None
    for t in range(4):
        ft = struct.unpack_from("<Q", v, 8 + 8 * t)[0]
        if not FILETIME_MIN <= ft <= FILETIME_MAX:
            return None
    try:
        name = bytes(v[66:66 + 2 * nl]).decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 for c in name):
        return None
    flags = struct.unpack_from("<I", v, 56)[0]
    if flags & 0x10000000:                     # a directory's index entry: not a file
        return None
    return (ref & 0xFFFFFFFFFFFF, ref >> 48, name, struct.unpack_from("<Q", v, 48)[0],
            (elen + 7) & ~7 if elen >= 82 else 8, bytes(v))


STAMP_KEYS = ("source", "field", "value", "zone", "raw", "resolution", "note")


def scan_native(vol):
    from amanecer_engine import discover_ntfs_deleted
    scan = discover_ntfs_deleted(vol.read_src, vol.base)
    if scan is None:
        return None
    batch, layout = scan
    alloc = None
    if layout is not None:
        unit, n, bitmap = layout
        alloc = Allocation(vol.base, unit, bitmap, n)
    return [
        DeletedFile(path, size, extents, resident, "i30-slack" if name_only else "mft",
                    f"mft:{number}", notes, name_only=name_only,
                    times=[dict(zip(STAMP_KEYS, t)) for t in stamps], resident_state=state)
        for number, path, size, extents, resident, notes, name_only, stamps, state in batch
    ], alloc


def deleted(vol, alloc=None) -> list[DeletedFile]:
    recs = _records(vol)
    bm = vol.mft_in_use()
    in_use = {n for n, (r, _s) in recs.items() if r.in_use and (bm is None or n in bm)}
    ext_by_base = {}
    for n, (r, _s) in recs.items():
        if r.base_ref and r.base_ref != n:
            ext_by_base.setdefault(r.base_ref, []).append(r)
    path = _pather(recs, in_use)
    out, seen, paths = [], set(), set()
    nrec = vol.mft_record_count()
    for n, (r, seq) in sorted(recs.items()):
        if n < 16 or n in in_use or r.base_ref or r.is_dir:
            continue
        fn = _pick(_fn_attrs(r))
        d = _data_runs(n, r, ext_by_base)
        if fn is None or d is None:
            continue
        size, runs, res, notes = d
        if r.torn:
            notes = notes + ["record torn (update sequence mismatch)"]
        p = path(n)
        seen.add((n, fn[2]))
        paths.add(p)
        stamps = record_times(r, fn)
        if res is not None:
            state = "torn" if r.torn else "reallocated" if bm is not None and n in bm else ""
            out.append(DeletedFile(p, size, [], res, "mft", f"mft:{n}", notes, times=stamps, resident_state=state))
        else:
            out.append(DeletedFile(p, size, N.runs_to_extents(runs, vol.boot.cluster, vol.base), None, "mft",
                                   f"mft:{n}", notes, times=stamps))
    # names only: index slack entries whose record is gone or reused
    for n, (r, _s) in sorted(recs.items()):
        if not r.is_dir:
            continue
        for ref, rseq, name, size, value in _i30_slack(vol, n, r):
            if (ref, name) in seen or ref >= nrec:
                continue
            cur = recs.get(ref)
            if cur is not None and cur[1] == rseq and ref in in_use:
                continue                         # a stale copy of a live file's entry
            if cur is not None and ref not in in_use and any(x[2] == name for x in _fn_attrs(cur[0])):
                continue                         # the deleted record itself is reported above
            seen.add((ref, name))
            dirp = path(n) if n != 5 else ""
            if f"{dirp}/{name}" in paths:
                continue                         # an older entry of a deleted file reported above
            paths.add(f"{dirp}/{name}")
            out.append(DeletedFile(f"{dirp}/{name}", size, [], None, "i30-slack", f"mft:{ref}",
                                   ["name from $I30 index slack; MFT record reused or gone"], name_only=True,
                                   times=T.ntfs("$FILE_NAME", value, 8)))
    return out
