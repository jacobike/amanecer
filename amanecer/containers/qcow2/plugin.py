"""qcow2 container plugin (v2 and v3: compressed clusters, zero clusters, extended L2, backing files,
internal snapshots, legacy AES and LUKS encryption with a user-supplied key)."""
from __future__ import annotations

import hashlib

from ...core.mapping import Extent, FileMap
from ..common import codec
from ..common.assemble import Assembler
from ..common.layout import Layout
from . import crypto
from . import format as q

__all__ = ["NAME", "DESCRIPTION", "find", "reconstruct", "file_layout"]

NAME = "qcow2"
DESCRIPTION = ("QEMU copy-on-write v2/v3 (compressed and zero clusters, extended L2, backing files, "
               "internal snapshots, AES/LUKS encryption)")
MiB = 1 << 20
_UNLOCKED: dict = {}                    # (LUKS header digest, secret digests) -> luks_unlock result


def _decryptor(read, info, secrets, warnings):
    """(decrypt callable or None, report details) for an encrypted image."""
    h = info.header
    if not h.crypt_method:
        return None, {}
    kind = {q.CRYPT_AES: "aes", q.CRYPT_LUKS: "luks"}.get(h.crypt_method, f"method {h.crypt_method}")
    det = dict(encryption=kind, decrypted=False)
    if kind not in ("aes", "luks"):
        warnings.append(f"encryption method {h.crypt_method} is unknown: guest data cannot be read")
        return None, det
    if not secrets:
        warnings.append(f"encrypted image ({kind}) and no key given (--passphrase-file): the container is "
                        f"located and rebuilt from its own metadata only; the guest is unreadable ciphertext")
        return None, det
    if not crypto.available():
        warnings.append(f"encrypted image ({kind}): decrypting needs the 'cryptography' package "
                        f"(pip install 'amanecer[crypto]'); the guest is unreadable ciphertext")
        return None, det
    if kind == "luks":
        if not info.crypto_header:
            warnings.append("LUKS-encrypted image without an encryption header extension")
            return None, det
        off, ln = info.crypto_header
        hb = read(off, min(ln, 4096))
        k = (hashlib.sha256(hb).digest(), tuple(hashlib.sha256(x).digest() for x in secrets))
        unlocked = _UNLOCKED.get(k)
        if unlocked is None:
            unlocked = crypto.luks_unlock(read, off, secrets)
            # An identical header may name key material on a newly placed extent.
            if unlocked[0] is not None:
                _UNLOCKED[k] = unlocked
        mk, lh, slot = unlocked
        det["luks"] = crypto.describe(lh)
        if mk is None:
            warnings.append("LUKS header not readable (yet)" if lh is None else
                            "no LUKS key slot opens with the given key: the guest is unreadable ciphertext")
            return None, det
        try:
            sc = crypto.SectorCipher(lh["cipher"], lh["mode"], mk)
        except ValueError as e:
            warnings.append(f"LUKS: {e}")
            return None, det
        det.update(decrypted=True, key_slot=slot, iv_sectors="host file offset")
        return crypto.Qcow2Decryptor(sc, physical=True), det
    # legacy AES: no key check in the format; verified on the first stored clusters
    cs = h.cluster_size
    sample = [(o, c * cs, read(o, 512)) for c, o in sorted(info.clusters.items())[:16]]
    for x in secrets:
        dec = crypto.legacy_aes(x)
        if crypto.legacy_aes_check(dec, sample):
            det.update(decrypted=True, key_check="structured plaintext in the first stored clusters",
                       iv_sectors="guest offset")
            return dec, det
    if not sample:
        dec = crypto.legacy_aes(secrets[-1])
        det.update(decrypted=True, key_check="none possible (no stored cluster readable yet)",
                   iv_sectors="guest offset")
        return dec, det
    warnings.append("legacy AES: the given key does not decrypt the first stored clusters to anything "
                    "structured (wrong key?): the guest is unreadable ciphertext")
    return None, det


def _by_file(dec, clusters, cs):
    """decrypt_file(file_offset, bytes) for the assembler's anchor checks: LUKS needs only the file
    offset; legacy AES the guest offset, from the cluster that the L2 tables map to that file offset."""
    if dec is None:
        return None
    if dec.physical:
        return lambda fo, b: dec(fo, 0, b)
    rev = {o: c for c, o in clusters.items()}

    def f(fo, b):
        c = rev.get(fo - fo % cs)
        return b if c is None else dec(fo, c * cs + fo % cs, b)
    return f


def layout(read, snapshot=None, secrets=()) -> Layout | None:
    info = q.parse(read, snapshot)
    h = info.header
    if not h.valid:
        return None
    cs = h.cluster_size
    dec, cdet = _decryptor(read, info, list(secrets or ()), info.warnings)
    comp = dict(info.compressed)
    if any(c[2] == "zstd" for c in comp.values()) and not codec.can_decode_zstd():
        info.warnings.append("zstd-compressed clusters, but no zstd decoder (Python 3.14 or the zstandard "
                             "package): they read as zeros")
    # The file ends with the last thing stored in it (a partly allocated cluster ends with its
    # last allocated subcluster; a compressed cluster with its last sector).
    ends = ([o + (info.partial[c][-1][1] if c in info.partial else cs) for c, o in info.clusters.items()] +
            [o + n for o, n, _c in comp.values()] +
            [t + cs for t in info.l2_tables] + [h.l1_table_offset + 8 * h.l1_size,
                                                h.refcount_table_offset + h.refcount_table_clusters * cs])
    tables = []
    if info.snapshot_table:
        tables.append(info.snapshot_table)
    for sn in info.snapshots:
        tables.append((sn.l1_table_offset, 8 * sn.l1_size))
    if info.crypto_header and 0 < info.crypto_header[1] <= 64 * MiB:
        tables.append(info.crypto_header)
    # Snapshot and LUKS tables read through a wrong placement can name any offset: a table far past
    # everything else the file holds is not trusted (nor mapped).
    core = max(ends)
    far = [t for t in tables if t[0] + t[1] > 2 * core + 64 * MiB]
    if far:
        info.warnings.append(f"{len(far)} snapshot/encryption table(s) named far past the rest of the file; ignored")
        tables = [t for t in tables if t not in far]
    ends += [o + n for o, n in tables]
    if info.l2_unreadable or info.snapshots_unread or info.snapshot_l1_unread:
        # Tables not read yet map clusters past those known; the refcounts say where the file ends
        # (every cluster in use has a refcount, in blocks usually written near the start). Only
        # refcounts that look real count: small (at most one per snapshot and the active state, plus
        # a margin) and dense (a qcow2 file has nearly every cluster in use). Refcount blocks read
        # through a wrong placement give large, scattered values, and would make the file huge.
        lim = h.nb_snapshots + 8
        real = [k for k, r in info.refcounts.items() if r <= lim]
        last = max(real, default=None)
        if last is not None and 2 * len(real) >= last + 1:
            ends.append(last * cs + 512)        # the last cluster in use holds at least a sector
            #                                     (a compressed one may end the file mid-cluster)
    # Structures the header names that are not mapped yet are evidence for the fragment holding them
    # (and the guest of a snapshot depends on them).
    checks, pending = [], 0
    if info.snapshots_unread:
        n = 40 + 24 + 64 + 64
        checks.append((h.snapshots_offset, n, q.snapshot_table_check(h), 2.0, "qcow2-snapshot-table"))
        ends.append(h.snapshots_offset + n)
        pending += 1
    if info.snapshot_l1_unread:
        sn = info.snapshot
        checks.append((sn.l1_table_offset, 8 * sn.l1_size, q.l1_table_check(h, sn.l1_size), 2.0, "qcow2-l1"))
        pending += 1
    fsize = max(ends)
    meta = max([h.l1_table_offset + 8 * h.l1_size, h.refcount_table_offset + h.refcount_table_clusters * cs, cs])
    parent = None
    if info.backing_file:
        parent = dict(match={}, name=info.backing_file, format=info.backing_format, allow_size_match=True)
        info.warnings.append(f"backing file {info.backing_file!r} is needed for unallocated clusters")
    return Layout("qcow2", h.size, cs, dict(info.clusters), fsize, "", list(info.warnings),
                  dict(version=h.version, cluster_size=cs, extended_l2=h.extended_l2,
                       compression=("zstd" if h.compression_type == 1 else "deflate"),
                       compressed_clusters=len(comp), zero_clusters=len(info.zero),
                       # (a damaged header can claim any order: a width past 128 bits is reported as 0)
                       refcount_bits=1 << h.refcount_order if h.refcount_order < 128 else 0,
                       backing_file=info.backing_file or None,
                       backing_format=info.backing_format or None, l2_tables=len(info.l2_tables),
                       snapshots=[sn.summary() for sn in info.snapshots],
                       snapshot=info.snapshot.summary() if info.snapshot else None, pending=pending, **cdet),
                  metadata_end=meta, compressed=comp, zero=set(info.zero), partial=dict(info.partial),
                  zero_partial=dict(info.zero_partial),
                  parent=parent, reparse=bool(info.l2_unreadable) or bool(pending) or info.snapshot_pending
                  or (bool(h.crypt_method) and bool(secrets) and dec is None),
                  tables=tables, decrypt=dec, decrypt_file=_by_file(dec, info.clusters, cs),
                  # an L2 table the L1 names but that is not mapped yet must be there, well formed:
                  # the only evidence for a fragment that holds the table and the clusters only it maps
                  checks=checks + [(o, cs, q.l2_table_check(h), 2.0, "qcow2-l2", q.l2_table_prefilter(h))
                                   for o in info.l2_unread])


def find(image):
    out = []
    for h in image.find_all(q.MAGIC, align=512):
        hd = q.parse_header(image.read(h, 4096))
        if not hd.valid:
            continue
        info = q.parse(FileMap(image, [Extent(0, min(16 * MiB, image.size - h), h, "probe")]).read)
        extra = f" backing={info.backing_file!r}" if info.backing_file else ""
        if hd.crypt_method:
            extra += " encrypted=" + {q.CRYPT_AES: "aes", q.CRYPT_LUKS: "luks"}.get(hd.crypt_method, "?")
        if info.snapshots:
            extra += f" snapshots={len(info.snapshots)} (" + ", ".join(s.name for s in info.snapshots[:4]) + ")"
        out.append((h, f"v{hd.version} cluster={hd.cluster_size} virtual={hd.size >> 20} MiB"
                       f"{' extended-L2' if hd.extended_l2 else ''}{extra}"))
    return out


def reconstruct(image, offset: int, host_free=None, cluster: int = 4096, log=print, host_limit=None, hint=(),
                base=None, exclude=(), snapshot=None, secrets=None, **_kw):
    """snapshot: an internal snapshot's ID or name (None: the active state); secrets: candidate keys
    (crypto.read_secret) for an encrypted image."""
    def parse(read):
        # A container cannot be larger than the host image it lies on: tables read through a wrong
        # placement, or a damaged header, can name any offset (and the rebuilt file would be that long).
        L = layout(read, snapshot=snapshot, secrets=tuple(secrets or ()))
        return L if L is None or L.file_size <= image.size else None
    known = locate_snapshot_table(image, offset, host_free or [], cluster, log) if snapshot is not None else []
    res = Assembler(image, offset, parse, host_free or [], cluster, log=log, host_limit=host_limit, hint=hint,
                    base=base, exclude=exclude, known=known).run()
    # warnings of an earlier parse that the final block tables no longer give (tables read since)
    stale = ("not readable yet", "stands in for snapshot")
    res.notes = [n for n in res.notes if not any(x in n for x in stale) or n in res.layout.warnings]
    if snapshot is not None:
        if res.layout.details.get("snapshot"):
            res.notes.insert(0, f"internal snapshot {snapshot!r}: the guest as it was when the snapshot was taken")
        else:
            res.notes.insert(0, f"internal snapshot {snapshot!r}: its table or L1 table was not found on the host; "
                                f"the guest shown is the active state, NOT the snapshot")
            res.layout.details["snapshot_not_found"] = str(snapshot)
    return res


SCAN_LIMIT = 1 << 31                    # bytes of host free space searched for a snapshot table


def locate_snapshot_table(image, h0: int, host_free, cluster: int, log=print) -> list:
    """known=[(file_offset, length, host_offset)] for the snapshot table and the snapshot L1 tables
    right after it, when they do not follow the header contiguously on the host (a snapshot taken
    after the file had grown writes its table at the end). Host free space is searched, cluster by
    cluster, for a table that passes the structure check; a unique hit is used, and the L1 tables it
    names are taken from the same fragment only where they pass their own check."""
    h = q.parse_header(image.read(h0, 4096))
    if not (h.valid and h.nb_snapshots and h.snapshots_offset):
        return []
    chk = q.snapshot_table_check(h)
    if chk(image.read(h0 + h.snapshots_offset, 4096)):
        return []                                   # contiguous with the header: read as usual
    hits, done = [], 0
    for o, ln in (host_free or [(0, image.size)]):
        x = -(-o // cluster) * cluster
        while x + 4096 <= o + ln and done < SCAN_LIMIT and len(hits) < 4:
            b = image.read(x, 64)
            if b[:8] != bytes(8) and b[8:12] != bytes(4) and chk(image.read(x, 4096)):
                hits.append(x)
            x += cluster
            done += cluster
    if len(hits) != 1:
        if hits:
            log(f"snapshot table: {len(hits)} candidates on the host; none used")
        return []
    H = hits[0]
    delta = H - h.snapshots_offset
    table = image.read(H, 1 << 20)
    snaps, tlen = q.parse_snapshots(lambda o, n: table[o - h.snapshots_offset:o - h.snapshots_offset + n]
                                    if 0 <= o - h.snapshots_offset < len(table) else bytes(n), h)
    known = [(h.snapshots_offset, max(tlen, 512), H)]
    for sn in snaps:
        b = image.read(sn.l1_table_offset + delta, 8 * sn.l1_size)
        if q.l1_table_check(h, sn.l1_size)(b):
            known.append((sn.l1_table_offset, 8 * sn.l1_size, sn.l1_table_offset + delta))
    log(f"snapshot table located at host {H / MiB:.3f} MiB by its structure ({len(snaps)} snapshot(s), "
        f"{len(known) - 1} L1 table(s) beside it)")
    return known


def snapshots_of(res) -> list:
    """[(id, name)] of a recovered qcow2's internal snapshots (for --snapshot all)."""
    return [(s["id"], s["name"]) for s in (res.layout.details.get("snapshots") or [])]


def file_layout(read, size, snapshot=None, secrets=()):
    """Layout of an intact (or truth-mapped) qcow2 file."""
    return layout(read, snapshot, secrets)
