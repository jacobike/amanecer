#!/usr/bin/env python3
"""Writers for test containers qemu-img cannot make: VHDX differencing disks (.avhdx), VHD
differencing disks, and VHDX files whose log still holds unreplayed updates.

Written from the specifications (MS-VHDX v1.0; Microsoft "Virtual Hard Disk Image Format
Specification" v1.0), independently of amanecer's parsers, so that reading them back is a test.
Pure Python; runs inside the test container. Everything it writes is synthetic.

  diffgen.py avhdx  PARENT.vhdx PARENT.raw NEW.raw OUT.avhdx [--block-mb N] [--seed S]
  diffgen.py vhddiff PARENT.vhd PARENT.raw NEW.raw OUT.vhd [--seed S]
  diffgen.py vhdxlog IN.vhdx OLD.raw NEW.raw OUT.vhdx [--seed S]
"""
import argparse
import os
import random
import struct
import time
import uuid

KiB, MiB = 1024, 1 << 20


def crc32c(data, crc=0):
    if not hasattr(crc32c, "t"):
        t = []
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
            t.append(c)
        crc32c.t = t
    t = crc32c.t
    crc ^= 0xFFFFFFFF
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def with_crc(buf, at=4):
    b = bytearray(buf)
    b[at:at + 4] = bytes(4)
    struct.pack_into("<I", b, at, crc32c(bytes(b)))
    return bytes(b)


def changed_sectors(old, new, unit):
    return [i for i in range(0, len(new), unit) if old[i:i + unit] != new[i:i + unit]]


# --- VHDX ---------------------------------------------------------------------------------------
G = uuid.UUID
BAT_GUID = G("2DC27766-F623-4200-9D64-115E9BFD4A08")
META_GUID = G("8B7CA206-4790-4B9A-B8FE-575F050F886E")
FILE_PARAMS = G("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
VDISK_SIZE = G("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
PAGE83 = G("BECA12AB-B2E6-4523-93EF-C309E000C746")
LOGICAL = G("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
PHYSICAL = G("CDA348C7-445D-4471-9CC9-E9885251C556")
PARENT_LOC = G("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")
VHDX_LOCATOR_TYPE = G("B04AEFB7-D19E-4A81-B789-25B8E9445913")


def vhdx_header(seq, fwg, dwg, log_guid=None, log_off=MiB, log_len=MiB):
    h = bytearray(4 * KiB)
    h[:4] = b"head"
    struct.pack_into("<Q", h, 8, seq)
    h[16:32], h[32:48] = fwg.bytes_le, dwg.bytes_le
    h[48:64] = (log_guid or G(int=0)).bytes_le
    struct.pack_into("<HHIQ", h, 64, 0, 1, log_len, log_off)
    return with_crc(h)


def parent_locator(kv):
    keys = list(kv.items())
    head = bytearray(VHDX_LOCATOR_TYPE.bytes_le + struct.pack("<HH", 0, len(keys)))
    strings = bytearray()
    base = 20 + 12 * len(keys)
    ents = bytearray()
    for k, v in keys:
        kb, vb = k.encode("utf-16-le"), v.encode("utf-16-le")
        ko = base + len(strings)
        strings += kb
        vo = base + len(strings)
        strings += vb
        ents += struct.pack("<IIHH", ko, vo, len(kb), len(vb))
    return bytes(head + ents + strings)


def write_vhdx(path, vsize, bs, payload, has_parent=False, locator=None, dwg=None, order=None, seed=1):
    """payload: block -> (bytes of the block, sector bitmap ranges or None for fully present)."""
    R = random.Random(seed)
    ls, ps = 512, 4096
    cr = (2 ** 23 * ls) // bs
    nblocks = -(-vsize // bs)
    nchunks = -(-nblocks // cr)
    total = nchunks * (cr + 1) if has_parent else nblocks + (nblocks - 1) // cr
    bat_len = -(-total * 8 // MiB) * MiB
    meta_off, bat_off = 2 * MiB, 3 * MiB
    pos = bat_off + bat_len
    bat = bytearray(bat_len)
    data_at = {}
    blocks = sorted(payload) if order is None else order
    sb = {}
    for b in blocks:
        data_at[b] = pos
        pos += bs
        if has_parent:
            sb.setdefault(b // cr, None)
    for c in sorted(sb):
        sb[c] = pos
        pos += MiB
    out = bytearray(pos)
    for b, (data, ranges) in payload.items():
        out[data_at[b]:data_at[b] + len(data)] = data
        idx = b + b // cr
        state = 6 if ranges is None else 7
        struct.pack_into("<Q", bat, idx * 8, (data_at[b] >> 20) << 20 | state)
        if has_parent:
            bm = bytearray(MiB)
            first = (b % cr) * (bs // ls)
            for a, e in ([(0, bs)] if ranges is None else ranges):
                for s in range(a // ls, e // ls):
                    k = first + s
                    bm[k // 8] |= 1 << (k % 8)
            c = b // cr
            o = sb[c]
            cur = bytearray(out[o:o + MiB])
            for i, x in enumerate(bm):
                cur[i] |= x
            out[o:o + MiB] = cur
    for c, o in sb.items():
        struct.pack_into("<Q", bat, ((c + 1) * (cr + 1) - 1) * 8, (o >> 20) << 20 | 6)
    # file identifier, headers, region tables
    fid = bytearray(64 * KiB)
    fid[:8] = b"vhdxfile"
    cre = "amanecer test generator".encode("utf-16-le")
    fid[8:8 + len(cre)] = cre
    out[0:64 * KiB] = fid
    fwg = G(int=R.getrandbits(128))
    dwg = dwg or G(int=R.getrandbits(128))
    out[64 * KiB:68 * KiB] = vhdx_header(1, fwg, dwg)
    out[128 * KiB:132 * KiB] = vhdx_header(2, fwg, dwg)
    rt = bytearray(64 * KiB)
    rt[:4] = b"regi"
    struct.pack_into("<I", rt, 8, 2)
    rt[16:32] = BAT_GUID.bytes_le
    struct.pack_into("<QII", rt, 32, bat_off, bat_len, 1)
    rt[48:64] = META_GUID.bytes_le
    struct.pack_into("<QII", rt, 64, meta_off, MiB, 1)
    rt = with_crc(rt)
    out[192 * KiB:256 * KiB] = rt
    out[256 * KiB:320 * KiB] = rt
    # metadata
    md = bytearray(MiB)
    md[:8] = b"metadata"
    items = [(FILE_PARAMS, struct.pack("<II", bs, 2 if has_parent else 0), 4),
             (VDISK_SIZE, struct.pack("<Q", vsize), 6),
             (PAGE83, G(int=R.getrandbits(128)).bytes_le, 6),
             (LOGICAL, struct.pack("<I", ls), 6),
             (PHYSICAL, struct.pack("<I", ps), 6)]
    if has_parent:
        items.append((PARENT_LOC, parent_locator(locator), 4))
    struct.pack_into("<H", md, 10, len(items))
    at = 64 * KiB
    for i, (g, data, flags) in enumerate(items):
        o = 32 + 32 * i
        md[o:o + 16] = g.bytes_le
        struct.pack_into("<III", md, o + 16, at, len(data), flags)
        md[at:at + len(data)] = data
        at += -(-len(data) // 4096) * 4096
    out[meta_off:meta_off + MiB] = md
    out[bat_off:bat_off + bat_len] = bat
    with open(path, "wb") as f:
        f.write(out)
    return dwg


def vhdx_current_header(b):
    best = None
    for o in (64 * KiB, 128 * KiB):
        h = b[o:o + 4096]
        if h[:4] == b"head" and with_crc(h) == bytes(h):
            seq = struct.unpack_from("<Q", h, 8)[0]
            if best is None or seq > best[0]:
                best = (seq, o, h)
    return best


def cmd_avhdx(a):
    P = open(a.parent, "rb").read()
    _s, _o, h = vhdx_current_header(P)
    parent_dwg = G(bytes_le=bytes(h[32:48]))
    old, new = open(a.old, "rb").read(), open(a.new, "rb").read()
    bs = a.block_mb * MiB
    payload = {}
    for b in range(-(-len(new) // bs)):
        o, n = old[b * bs:(b + 1) * bs], new[b * bs:(b + 1) * bs]
        if o == n:
            continue
        secs = changed_sectors(o, n, 512)
        ranges = []
        for s in secs:
            if ranges and ranges[-1][1] == s:
                ranges[-1][1] = s + 512
            else:
                ranges.append([s, s + 512])
        full = len(secs) * 512 == len(n)
        # Sectors the child does not hold are zero in its file (a new block starts zeroed and
        # only the written sectors are filled), so they must come from the parent.
        data = bytearray(bs)
        for a0, b0 in ranges:
            data[a0:b0] = n[a0:b0]
        payload[b] = (n.ljust(bs, b"\0") if full else bytes(data), None if full else [tuple(r) for r in ranges])
    R = random.Random(a.seed)
    order = sorted(payload)
    R.shuffle(order)
    name = os.path.basename(a.parent)
    loc = {"parent_linkage": "{" + str(parent_dwg) + "}", "relative_path": ".\\" + name,
           "absolute_win32_path": "C:\\VMs\\Synthetic\\" + name}
    write_vhdx(a.out, len(new), bs, payload, True, loc, order=order, seed=a.seed)
    print(f"avhdx: {len(payload)} blocks, parent DataWriteGuid {parent_dwg}")


# --- VHD differencing ---------------------------------------------------------------------------
def vhd_cks(buf, at):
    return ~(sum(buf) - sum(buf[at:at + 4])) & 0xFFFFFFFF


def cmd_vhddiff(a):
    P = open(a.parent, "rb").read()
    pft = P[-512:]
    assert pft[:8] == b"conectix"
    puuid, pts = pft[68:84], pft[24:28]
    old, new = open(a.old, "rb").read(), open(a.new, "rb").read()
    size = struct.unpack_from(">Q", pft, 48)[0]
    bs = 2 * MiB
    n = -(-size // bs)
    R = random.Random(a.seed)
    ft = bytearray(512)
    ft[:8] = b"conectix"
    struct.pack_into(">IIQ", ft, 8, 2, 0x10000, 512)
    ft[24:28] = struct.pack(">I", int(time.time()) - 946684800)
    ft[28:32] = b"amnc"
    struct.pack_into(">I", ft, 32, 0x10000)
    ft[36:40] = b"Wi2k"
    struct.pack_into(">QQ", ft, 40, size, size)
    ft[56:60] = pft[56:60]
    struct.pack_into(">I", ft, 60, 4)
    ft[68:84] = R.randbytes(16)
    struct.pack_into(">I", ft, 64, vhd_cks(ft, 64))
    name = os.path.basename(a.parent)
    rel = (".\\" + name).encode("utf-16-le")
    absn = ("C:\\VMs\\Synthetic\\" + name).encode("utf-16-le")
    table_off = 512 + 1024 + 2 * 512
    bat_len = -(-4 * n // 512) * 512
    dh = bytearray(1024)
    dh[:8] = b"cxsparse"
    struct.pack_into(">QQIII", dh, 8, 0xFFFFFFFFFFFFFFFF, table_off, 0x10000, n, bs)
    dh[40:56] = puuid
    dh[56:60] = pts
    pn = name.encode("utf-16-be")[:512]
    dh[64:64 + len(pn)] = pn
    struct.pack_into(">4sIIIQ", dh, 576, b"W2ku", 512, len(absn), 0, 1536)
    struct.pack_into(">4sIIIQ", dh, 600, b"W2ru", 512, len(rel), 0, 2048)
    struct.pack_into(">I", dh, 36, vhd_cks(dh, 36))
    out = bytearray(ft) + dh + absn.ljust(512, b"\0") + rel.ljust(512, b"\0")
    bat = [0xFFFFFFFF] * n
    pos = table_off + bat_len
    blocks = []
    for b in range(n):
        o, nw = old[b * bs:(b + 1) * bs], new[b * bs:(b + 1) * bs]
        if o != nw:
            blocks.append(b)
    R.shuffle(blocks)
    body = bytearray()
    for b in blocks:
        o, nw = old[b * bs:(b + 1) * bs].ljust(bs, b"\0"), new[b * bs:(b + 1) * bs].ljust(bs, b"\0")
        bm = bytearray(512)
        # sectors not in the bitmap are zero in the child (with --fill-absent: the parent's bytes,
        # which a reader that ignores the bitmap also gets right)
        data = bytearray(o) if a.fill_absent else bytearray(bs)
        for s in changed_sectors(o, nw, 512):
            k = s // 512
            bm[k // 8] |= 0x80 >> (k % 8)
            data[s:s + 512] = nw[s:s + 512]
        bat[b] = (pos + len(body)) // 512
        body += bm + data
    out += struct.pack(f">{n}I", *bat).ljust(bat_len, b"\xff")
    out += body + ft
    open(a.out, "wb").write(out)
    print(f"vhd differencing: {len(blocks)} blocks, parent uuid {puuid.hex()}")


# --- VHDX with a dirty log ------------------------------------------------------------------------
def cmd_vhdxlog(a):
    """Bring a VHDX from OLD to NEW through its log, as a writer that crashed after logging but
    before applying would leave it: payload blocks the change needs are appended to the file
    (data written directly, as Hyper-V writes payload), while the BAT updates that make them
    visible, and the changed sectors of existing blocks, are only in the log."""
    R = random.Random(a.seed)
    F = bytearray(open(a.inp, "rb").read())
    old, new = open(a.old, "rb").read(), open(a.new, "rb").read()
    seq0, hoff, h = vhdx_current_header(F)
    log_len, log_off = struct.unpack_from("<IQ", h, 68)
    # region table -> BAT and metadata
    rt = F[192 * KiB:256 * KiB]
    regs = {}
    for i in range(struct.unpack_from("<I", rt, 8)[0]):
        o = 16 + 32 * i
        regs[G(bytes_le=bytes(rt[o:o + 16]))] = struct.unpack_from("<QI", rt, o + 16)
    bat_off, bat_len = regs[BAT_GUID]
    moff, _ml = regs[META_GUID]
    md = F[moff:moff + MiB]
    bs = None
    for i in range(struct.unpack_from("<H", md, 10)[0]):
        o = 32 + 32 * i
        if G(bytes_le=bytes(md[o:o + 16])) == FILE_PARAMS:
            io, = struct.unpack_from("<I", md, o + 16)
            bs, = struct.unpack_from("<I", md, io)
    cr = (2 ** 23 * 512) // bs
    bat = bytearray(F[bat_off:bat_off + bat_len])
    writes = {}                               # file offset (4 KiB aligned) -> 4 KiB
    zeros = []
    end = len(F)
    end = -(-end // MiB) * MiB
    appended = bytearray()
    for b in range(-(-len(new) // bs)):
        o, n = old[b * bs:(b + 1) * bs], new[b * bs:(b + 1) * bs]
        if o == n:
            continue
        idx = b + b // cr
        v, = struct.unpack_from("<Q", bat, idx * 8)
        if v & 7 in (6, 7):
            fo = (v >> 20) << 20
            for s in changed_sectors(o, n, 4096):
                chunk = n[s:s + 4096].ljust(4096, b"\0")
                if chunk.count(0) == 4096 and R.random() < 0.7:
                    zeros.append((fo + s, 4096))
                else:
                    writes[fo + s] = chunk
        else:
            fo = end + len(appended)
            appended += n.ljust(bs, b"\0")
            struct.pack_into("<Q", bat, idx * 8, (fo >> 20) << 20 | 6)
            sect = (idx * 8) // 4096 * 4096
            writes[bat_off + sect] = bytes(bat[sect:sect + 4096])
    # later BAT sector images supersede earlier ones
    for k in list(writes):
        if bat_off <= k < bat_off + bat_len:
            writes[k] = bytes(bat[k - bat_off:k - bat_off + 4096])
    F = F + bytearray(end - len(F)) + appended
    last_off = len(F)
    # pack into entries of at most 64 descriptors
    items = [("zero", o, n) for o, n in zeros] + [("desc", o, d) for o, d in sorted(writes.items())]
    R.shuffle(items)
    lg = G(int=R.getrandbits(128))
    log = bytearray(log_len)
    pos, seq = 0, R.randrange(1, 1 << 40)
    # stale entries of an earlier sequence (different GUID) must be ignored
    entries = []
    for i in range(0, len(items), 64):
        entries.append(items[i:i + 64])
    for ent in entries:
        nd = len(ent)
        hdr_len = -(-(64 + 32 * nd) // 4096) * 4096
        ndata = sum(1 for x in ent if x[0] == "desc")
        ln = hdr_len + 4096 * ndata
        e = bytearray(ln)
        e[:4] = b"loge"
        struct.pack_into("<IIQII", e, 8, ln, 0, seq, nd, 0)
        e[32:48] = lg.bytes_le
        struct.pack_into("<QQ", e, 48, last_off, last_off)
        dpos = hdr_len
        for k, x in enumerate(ent):
            d = 64 + 32 * k
            if x[0] == "zero":
                e[d:d + 4] = b"zero"
                struct.pack_into("<IQQQ", e, d + 4, 0, x[2], x[1], seq)
            else:
                data = x[2]
                e[d:d + 4] = b"desc"
                struct.pack_into("<I", e, d + 4, struct.unpack_from("<I", data, 4092)[0])
                e[d + 8:d + 16] = data[:8]
                struct.pack_into("<QQ", e, d + 16, x[1], seq)
                s = bytearray(4096)
                s[:4] = b"data"
                struct.pack_into("<I", s, 4, seq >> 32)
                s[8:4092] = data[8:4092]
                struct.pack_into("<I", s, 4092, seq & 0xFFFFFFFF)
                e[dpos:dpos + 4096] = s
                dpos += 4096
        if pos + ln > log_len:
            raise SystemExit(f"log too small: need more than {log_len} bytes")
        log[pos:pos + ln] = with_crc(e)
        pos += ln
        seq += 1
    F[log_off:log_off + log_len] = log
    fwg, dwg = G(bytes_le=bytes(h[16:32])), G(bytes_le=bytes(h[32:48]))
    other = 128 * KiB if hoff == 64 * KiB else 64 * KiB
    F[other:other + 4096] = vhdx_header(seq0 + 1, fwg, dwg, lg, log_off, log_len)
    F[hoff:hoff + 4096] = vhdx_header(seq0 + 2, fwg, dwg, lg, log_off, log_len)
    open(a.out, "wb").write(F)
    print(f"vhdx log: {len(entries)} entries, {len(writes)} sectors, {len(zeros)} zero ranges, "
          f"{len(appended) // bs} blocks appended")


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("avhdx")
    p.add_argument("parent"); p.add_argument("old"); p.add_argument("new"); p.add_argument("out")
    p.add_argument("--block-mb", type=int, default=2); p.add_argument("--seed", type=int, default=1)
    p.set_defaults(fn=cmd_avhdx)
    p = sp.add_parser("vhddiff")
    p.add_argument("parent"); p.add_argument("old"); p.add_argument("new"); p.add_argument("out")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--fill-absent", action="store_true")
    p.set_defaults(fn=cmd_vhddiff)
    p = sp.add_parser("vhdxlog")
    p.add_argument("inp"); p.add_argument("old"); p.add_argument("new"); p.add_argument("out")
    p.add_argument("--seed", type=int, default=1)
    p.set_defaults(fn=cmd_vhdxlog)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
