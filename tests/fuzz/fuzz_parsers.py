#!/usr/bin/env python3
"""Mutation fuzzer for the parsers that read hostile input. Pure Python, no extra packages.

  python3 tests/fuzz/fuzz_parsers.py [--target PREFIX] [--seconds 60] [--seed 1] [--save DIR]
  python3 tests/fuzz/fuzz_parsers.py --replay FILE ...     # re-run saved findings

Each target opens a seed (tests/fuzz/corpus, tests/fixtures, or one made by tests/gen and
tests/salvage_gen.py), mutates it (bit flips, interesting integers, truncation, block copies, zeroed
runs) and runs the same entry point the CLI uses. A finding is any exception outside the target's
declared error types (a parser's way of saying "not valid"), a run longer than --timeout seconds,
or a MemoryError under the address-space limit. Findings are de-duplicated by exception type and
innermost amanecer frame, and saved (pickled target name + input) for --replay.
"""
import argparse
import gzip
import hashlib
import io
import os
import pickle
import random
import resource
import signal
import struct
import sys
import tempfile
import time
import traceback
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "tests", "gen"))
sys.path.insert(0, os.path.join(ROOT, "tests", "forensic"))
import sparse  # noqa: E402

CORPUS = os.path.join(HERE, "corpus")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


class Hang(BaseException):
    """Raised by the alarm; a BaseException so `except Exception` in a parser cannot swallow it."""


def _alarm(*_a):
    raise Hang()


# --- mutation ---------------------------------------------------------------------------------
INTERESTING = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
               0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 512, 4096, 1 << 20, 1 << 31, 1 << 40]


def mutate_bytes(R, b: bytes, max_len=None) -> bytes:
    b = bytearray(b)
    for _ in range(R.choice((1, 1, 2, 3, 5, 8))):
        if not b:
            b += R.randbytes(R.randrange(1, 64))
            continue
        op = R.randrange(7)
        i = R.randrange(len(b))
        if op == 0:
            b[i] ^= 1 << R.randrange(8)
        elif op == 1:
            b[i] = R.randrange(256)
        elif op in (2, 3):
            v = R.choice(INTERESTING)
            w = R.choice((1, 2, 4, 8))
            v &= (1 << (8 * w)) - 1
            b[i:i + w] = v.to_bytes(w, R.choice(("little", "big")))
        elif op == 4:
            n = R.randrange(1, min(4096, len(b)) + 1)
            j = R.randrange(len(b))
            b[i:i + n] = b[j:j + n]                      # copy a block elsewhere
        elif op == 5:
            n = R.randrange(1, min(512, len(b)) + 1)
            b[i:i + n] = bytes(n) if R.random() < 0.5 else b"\xff" * n
        else:
            if max_len is None and R.random() < 0.3:
                del b[R.randrange(len(b)):]             # truncate
            else:
                b[i:i + 1] = R.randbytes(R.randrange(0, 3))
    if max_len is not None:
        b = b[:max_len] + bytes(max(0, max_len - len(b)))
    return bytes(b)


def mutate_sparse(R, seed):
    size, segs = seed
    segs = list(segs)
    for _ in range(R.choice((1, 1, 2, 4))):
        if not segs:
            break
        weights = [len(s[1]) ** 0.5 for s in segs]
        k = R.choices(range(len(segs)), weights)[0]
        o, b = segs[k]
        segs[k] = (o, mutate_bytes(R, b, max_len=len(b)))
    return size, segs


def load_seed(name):
    with open(os.path.join(CORPUS, name + ".seed"), "rb") as f:
        return sparse.unpack(f.read())


# --- targets ------------------------------------------------------------------------------------
def _fs_run(inp):
    from amanecer.fs import guest
    img = sparse.SparseImage(*inp)
    try:
        vol = guest.open_volume(img.read, 0)
    except ValueError:
        return
    files = vol.files()
    for f in files[:50]:
        _ = f.path, f.size, f.extents
    vol.anchors(img.read, max_records=2000)


def _refs_seed():
    from refs_gen import build
    return sparse.unpack(sparse.pack(build()[0]))


def _refs_run(inp):
    """ReFS 3.x host metadata: checkpoint, container table, allocators, directory tables, older
    page copies, and the hooks `recover` and `undelete` use."""
    from amanecer.core import host
    from amanecer.fs import refs
    from amanecer.fs.deleted import refs as dr, verdicts
    img = sparse.SparseImage(*inp)
    try:
        v = refs.RefsVolume(img.read, 0, size_limit=img.size)
    except ValueError:
        return
    host.free_map(v)
    fs = []
    for meth in (v.files, v.older_files, v.directories):
        try:
            fs.append(meth())
        except ValueError:
            pass
    for f in (fs[0] if fs else [])[:20]:
        if f.extents:
            host.is_live(v, f.extents[0][2])
            host.runlist_hint(v, f.extents[0][2])
    try:
        a = dr.allocation(v)
        verdicts(img.read, dr.deleted(v, a), a)
    except ValueError:
        pass


def _container_run(fmt):
    def run(inp):
        plug = __import__(f"amanecer.containers.{fmt}.plugin", fromlist=["x"])
        img = sparse.SparseImage(*inp)
        L = plug.file_layout(img.read, img.size)
        if L is not None:
            n = 0
            for vb in list(getattr(L, "blocks", {}) or {})[:64]:
                L.file_offset(vb * L.block_size)
                n += 1
        list(plug.find(img))[:20]
    return run


def _pst_seed(layout, compress):
    import pstgen
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "s.pst")
        pstgen.sample(p, layout, 1, compress, 6, 3)
        return open(p, "rb").read()


def _pst_run(data):
    from amanecer.mail.pst import reader, rebuild
    import mmap
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "f.pst")
        with open(p, "wb") as f:
            f.write(data)
        if data:
            with open(p, "rb") as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    rebuild.detect(mm, len(mm), log=lambda *a: None)
                finally:
                    mm.close()
        try:
            r = reader.Pst(p)
        except reader.PstError:
            return
        try:
            fol = r.folders()
            for nid in r.message_nids()[:40]:
                try:
                    m = r.message(nid)
                except reader.PstError:
                    continue
                r.folder_path(m["folder"], fol)
        finally:
            r.close()


def _file_image_run(suffix):
    def run(data):
        from amanecer.core.image import Image
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "img" + suffix)
            with open(p, "wb") as f:
                f.write(data)
            try:
                img = Image(p)
            except ValueError:
                return
            try:
                for o in range(0, min(img.size, 1 << 22), 1 << 16):
                    img.read(o, 4096)
                img.verify(log=lambda *a: None)
            finally:
                img.close()
    return run


def _vss_seed():
    from vsswriter import BLOCK, write_vss
    R = random.Random(3)
    n = 6 << 20
    nb = n // BLOCK
    s0 = bytearray(n)
    for b in range(1, 40):
        s0[b * BLOCK:b * BLOCK + 64] = R.randbytes(64)
    excl = {0} | set(range((4 << 20) // BLOCK, nb))
    cur = bytearray(s0)
    for b in R.sample(range(1, 60), 10):
        cur[b * BLOCK:b * BLOCK + 64] = R.randbytes(64)
    use = set(range(nb))
    write_vss(cur, [bytes(s0)], [use], [(4 << 20, 1 << 20)], [(5 << 20, 1 << 20)], [133000000000000000],
              exclude=excl)
    return sparse.unpack(sparse.pack(bytes(cur)))


def _vss_run(inp):
    from amanecer.fs import vss
    img = sparse.SparseImage(*inp)
    try:
        v = vss.VSSVolume(img.read, 0)
    except ValueError:
        return
    for i in range(min(len(v.stores), 4)):
        s = v.snapshot(i)
        s.read(0, 1 << 16)
        s.read(1 << 20, 1 << 16)


def _salvage_seed(kind):
    import salvage_gen as g
    R = random.Random(7)
    x = {"zip": lambda: g.make_zip(R, n=4), "odt": lambda: g.make_zip(R, odf=True, n=4),
         "png": lambda: g.make_png(R, 64, 64, 2048), "jpeg": lambda: g.make_jpeg(R, scan=8000),
         "pdf": lambda: g.make_pdf(R, pages=3), "sqlite": lambda: g.make_sqlite(R, rows=60),
         "txt": lambda: g.text(R, 6000)}[kind]()
    return x[0] if isinstance(x, tuple) else x


def _salvage_run(ext):
    def run(data):
        from amanecer.salvage import core
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "victim" + ext)
            with open(p, "wb") as f:
                f.write(data)
            os.makedirs(os.path.join(d, "out"))
            core.salvage_file(p, os.path.join(d, "out"), log=lambda *a: None)
    return run


# --- qcow2 snapshots and encryption, VMDK descriptors and sets, VHDX structure rebuild ----------
def _qcow2_crypt_seed(method):
    """c.qcow2 turned into an encrypted image's metadata: crypt_method set and, for LUKS, a LUKS1
    header (one key slot, one stripe, one PBKDF2 iteration) behind the encryption header extension.
    The clusters stay plain: the parser is what is fuzzed, not the cipher."""
    size, segs = load_seed("c.qcow2")
    img = sparse.SparseImage(size, segs)
    data = bytearray(img.read(0, size))
    struct.pack_into(">I", data, 32, method)
    if method == 1:
        # legacy AES: encrypt the stored clusters with the key "fuzz" (when the cipher is installed)
        try:
            from amanecer.containers.qcow2 import crypto, format as q
            info = q.parse(lambda o, n: bytes(data[o:o + n]).ljust(n, b"\0"))
            dec = crypto.legacy_aes(b"fuzz")
            cs = info.header.cluster_size
            for c, o in info.clusters.items():
                data[o:o + cs] = dec.cipher.encrypt(bytes(data[o:o + cs]).ljust(cs, b"\0"), c * cs // 512)[:len(data[o:o + cs])]
        except Exception:
            pass
    if method == 2:
        import hashlib
        hl, = struct.unpack_from(">I", data, 100)
        at = -(-len(data) // 65536) * 65536
        R = random.Random(7)
        mk, salt, ksalt = R.randbytes(64), R.randbytes(32), R.randbytes(32)
        hdr = bytearray(4096)
        hdr[:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", hdr, 6, 1)
        hdr[8:11], hdr[40:51], hdr[72:78] = b"aes", b"xts-plain64", b"sha256"
        struct.pack_into(">II", hdr, 104, 8, 64)
        hdr[112:132] = hashlib.pbkdf2_hmac("sha256", mk, salt, 1, 20)
        hdr[132:164] = salt
        struct.pack_into(">I", hdr, 164, 1)
        struct.pack_into(">II", hdr, 208, 0x00AC71F3, 1)
        hdr[216:248] = ksalt
        struct.pack_into(">II", hdr, 248, 1, 1)
        for i in range(1, 8):
            struct.pack_into(">I", hdr, 208 + 48 * i, 0x0000DEAD)
        mat = mk
        try:
            from amanecer.containers.qcow2 import crypto
            uk = hashlib.pbkdf2_hmac("sha256", b"fuzz", ksalt, 1, 64)
            mat = crypto.SectorCipher("aes", "xts-plain64", uk).encrypt(mk.ljust(512, b"\0"), 0)
        except Exception:
            pass
        hdr[512:512 + len(mat)] = mat
        data += bytes(at - len(data)) + hdr
        ext = struct.pack(">IIQQ", 0x0537BE77, 16, at, 4096) + bytes(8)
        data[hl:hl + len(ext)] = ext
    return len(data), [(0, bytes(data))]


def _qcow2_extra_run(inp):
    from amanecer.containers.qcow2 import plugin as qp
    img = sparse.SparseImage(*inp)
    for kw in (dict(snapshot="1"), dict(snapshot="first"), dict(secrets=(b"fuzz", b"x"))):
        L = qp.file_layout(img.read, img.size, **kw)
        if L is not None and L.decrypt is not None:
            for b, f in list(L.blocks.items())[:4]:
                L.decrypt(f, b * L.block_size, img.read(f, 512))
                L.decrypt_file(f, img.read(f, 512))
    qp.locate_snapshot_table(img, 0, [], 4096, log=lambda *a: None)


VMDK_DESC_SEED = b"""# Disk DescriptorFile
version=1
CID=12345678
parentCID=ffffffff
createType="twoGbMaxExtentSparse"

# Extent description
RW 8192 SPARSE "f-s001.vmdk"
RW 8192 FLAT "f-f002.vmdk" 0
RW 2048 ZERO
RW 2048 VMFS "f-flat.vmdk"

# The Disk Data Base
#DDB
ddb.adapterType = "lsilogic"
"""


def _vmdk_set_seed():
    """A small image laid out for a 1 MiB stride: the descriptor at 0 (extent 0, flat, starts at its
    sector 2048, past the image), a sparse extent (c.vmdk) at 1 MiB as extent 1."""
    size, segs = load_seed("c.vmdk")
    img = sparse.SparseImage(size, segs)
    cap, = struct.unpack_from("<Q", img.read(0, 512), 12)
    text = VMDK_DESC_SEED.replace(b'RW 8192 SPARSE "f-s001.vmdk"\nRW 8192 FLAT "f-f002.vmdk" 0',
                                  b'RW 8192 FLAT "f-f001.vmdk" 2048\nRW %d SPARSE "f-s002.vmdk"' % cap)
    data = bytearray(text.ljust(1 << 20, b"\0")) + img.read(0, size)
    return len(data), [(0, bytes(data))]


def _vmdk_desc_run(data):
    from amanecer.containers.vmdk import descriptor as vd, extentset
    d = vd.parse(vd.text_of(data))
    d.summary()
    zero = lambda o, n: bytes(n)
    if d.capacity < 1 << 40:
        extentset.make_layout(d, 1 << 30)(zero)


def _vmdk_set_run(inp):
    from amanecer.containers.vmdk import descriptor as vd, extentset
    img = sparse.SparseImage(*inp)
    for h, d in vd.find(img)[:4]:
        if d.capacity < 1 << 40:
            L = extentset.make_layout(d, 1 << 20)(img.read)
            if L is not None:
                for vb in list(L.blocks)[:64]:
                    L.file_offset(vb * L.block_size)


def _vhdx_rebuild_run(inp):
    from amanecer.containers import repair
    from amanecer.containers.vhdx import rebuild
    img = sparse.SparseImage(*inp)
    ex = repair.examine_vhdx(img, log=lambda *a: None)
    bs = ex.get("block_size")

    def vread(v, n):
        f = ex["known"].get(v // bs) if bs else None
        return img.read(f + v % bs, n) if f is not None else bytes(n)
    rebuild.plan(img, ex, vread if bs else None)


def _decomp_run(which):
    def run(data):
        from amanecer.core.imageformats import compress
        if which == "snappy":
            compress.snappy_decompress(data)
        else:
            compress.lz4_block_decompress(data, 1 << 20)
    return run


_SQLITE_ROWS = {}


def _sqlite_rows_seed(mode, part):
    """A database in journal `mode` after deletes and updates; the fuzzed input is the file `part`
    ("" for the database, "-journal" or "-wal") and the other files stay as built."""
    if mode not in _SQLITE_ROWS:
        from test_sqlite_rows import build
        with tempfile.TemporaryDirectory() as d:
            path = build(d, mode, overflow=True, page_size=1024, n=150)[0]
            _SQLITE_ROWS[mode] = {s: open(path + s, "rb").read() for s in ("", "-journal", "-wal")
                                  if os.path.exists(path + s)}
    return _SQLITE_ROWS[mode][part]


def _sqlite_rows_run(mode, part):
    def run(data):
        from amanecer.salvage import sqlite_rows
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.db")
            for suffix, body in _SQLITE_ROWS[mode].items():
                with open(path + suffix, "wb") as f:
                    f.write(data if suffix == part else body)
            with open(path, "rb") as f:
                doc, _why = sqlite_rows.recover(path, f.read())
            if doc is not None:
                sqlite_rows.render(doc)
    return run


def targets():
    """name -> (seed loader, runner, mutator, allowed exception types)"""
    from amanecer.mail.pst.reader import PstError
    T = {}
    for k in ("ntfs", "ext4", "ext4-nocsum", "ext2", "xfs", "fat32", "exfat"):
        T[f"fs:{k}"] = (lambda k=k: load_seed(f"{k}.raw"), _fs_run, mutate_sparse, (ValueError,))
    for fmt, seed in (("qcow2", "c.qcow2"), ("qcow2", "c-v2c.qcow2"), ("vmdk", "c.vmdk"),
                      ("vmdk", "c-stream.vmdk"), ("vdi", "c.vdi"), ("vhd", "c.vhd"), ("vhdx", "c.vhdx")):
        T[f"container:{seed}"] = (lambda s=seed: load_seed(s), _container_run(fmt), mutate_sparse, (ValueError,))
    for lay in ("512", "4k"):
        for comp in ((False, "all") if lay == "4k" else (False,)):
            T[f"pst:{lay}{'-z' if comp else ''}"] = (lambda lay=lay, comp=comp: _pst_seed(lay, comp), _pst_run,
                                                    mutate_bytes, (PstError, ValueError))
    import zipfile
    for fx in sorted(os.listdir(FIXTURES)) if os.path.isdir(FIXTURES) else []:
        if not os.path.isfile(os.path.join(FIXTURES, fx)):
            continue
        ext = os.path.splitext(fx)[1]
        T[f"image:{fx}"] = (lambda fx=fx: open(os.path.join(FIXTURES, fx), "rb").read(), _file_image_run(ext),
                            mutate_bytes, (ValueError, zipfile.BadZipFile))
    T["container:c-snap.qcow2"] = (lambda: load_seed("c-snap.qcow2"), _qcow2_extra_run, mutate_sparse, (ValueError,))
    T["container:c-aes.qcow2"] = (lambda: _qcow2_crypt_seed(1), _qcow2_extra_run, mutate_sparse, (ValueError,))
    T["container:c-luks.qcow2"] = (lambda: _qcow2_crypt_seed(2), _qcow2_extra_run, mutate_sparse, (ValueError,))
    T["vmdk:descriptor"] = (lambda: VMDK_DESC_SEED, _vmdk_desc_run, mutate_bytes, (ValueError,))
    T["vmdk:set"] = (_vmdk_set_seed, _vmdk_set_run, mutate_sparse, (ValueError,))
    T["vhdx:rebuild"] = (lambda: load_seed("c.vhdx"), _vhdx_rebuild_run, mutate_sparse, (ValueError,))
    T["vss"] = (_vss_seed, _vss_run, mutate_sparse, (ValueError,))
    T["fs:refs"] = (_refs_seed, _refs_run, mutate_sparse, (ValueError,))
    for kind, ext in (("zip", ".zip"), ("odt", ".odt"), ("png", ".png"), ("jpeg", ".jpg"), ("pdf", ".pdf"),
                      ("sqlite", ".sqlite"), ("txt", ".txt")):
        T[f"salvage:{kind}"] = (lambda kind=kind: _salvage_seed(kind), _salvage_run(ext), mutate_bytes, (ValueError,))
    for mode, part in (("PERSIST", ""), ("PERSIST", "-journal"), ("WAL", ""), ("WAL", "-wal"), ("DELETE", "")):
        T[f"sqlite-rows:{mode.lower()}{part or '-db'}"] = (lambda mode=mode, part=part: _sqlite_rows_seed(mode, part),
                                                           _sqlite_rows_run(mode, part), mutate_bytes, ())
    T["decompress:snappy"] = (lambda: b"\x40\xf0\x3fhello" + b"x" * 60, _decomp_run("snappy"), mutate_bytes,
                              (ValueError,))
    T["decompress:lz4"] = (lambda: b"\x5f\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
                           b"\x01\x00\x50hello", _decomp_run("lz4"), mutate_bytes, (ValueError,))
    import fuzz_carve                                   # undelete:* and carve:* (tests/fuzz/fuzz_carve.py)
    T.update(fuzz_carve.targets(load_seed, mutate_sparse, mutate_bytes))
    return T


# --- driver -------------------------------------------------------------------------------------
def signature(exc):
    tb = traceback.extract_tb(exc.__traceback__)
    inner = [f for f in tb if os.path.relpath(f.filename, ROOT).replace(os.sep, "/").startswith("amanecer/")]
    f = (inner or tb or [None])[-1]
    where = f"{os.path.relpath(f.filename, ROOT)}:{f.lineno}" if f else "?"
    return f"{type(exc).__name__} at {where}"


def run_one(run, inp, allowed, timeout):
    signal.setitimer(signal.ITIMER_REAL, timeout)
    t = time.perf_counter()
    try:
        run(inp)
        return None
    except allowed:
        return None
    except Hang as e:
        return f"Hang (>{timeout}s)", e
    except RecursionError as e:
        return signature(e), e
    except MemoryError as e:
        return signature(e), e
    except Exception as e:  # noqa: BLE001 - every other exception is a finding
        return signature(e), e
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        except Hang:        # the alarm fired just as the input finished: not a hang
            signal.setitimer(signal.ITIMER_REAL, 0)
        _ = time.perf_counter() - t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append", help="run only targets starting with this (repeatable)")
    ap.add_argument("--seconds", type=float, default=30, help="per target")
    ap.add_argument("--timeout", type=float, default=10, help="per input")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mem-gb", type=float, default=3, help="address-space limit (Linux)")
    ap.add_argument("--save", default=os.path.join(HERE, "findings"))
    ap.add_argument("--replay", nargs="*")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    signal.signal(signal.SIGALRM, _alarm)
    if sys.platform.startswith("linux") and a.mem_gb:
        lim = int(a.mem_gb * (1 << 30))
        resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
    T = targets()
    if a.list:
        print("\n".join(T))
        return 0
    if a.replay is not None:
        bad = 0
        for p in a.replay:
            with (gzip.open if p.endswith(".gz") else open)(p, "rb") as f:
                name, inp = pickle.load(f)
            _seed, run, _mut, allowed = T[name]
            r = run_one(run, inp, allowed, a.timeout)
            print(f"{p}: {name}: {'ok' if r is None else r[0]}")
            if r is not None and r[1] is not None:
                traceback.print_exception(r[1])
            bad += r is not None
        return 1 if bad else 0
    sel = [n for n in T if not a.target or any(n.startswith(p) for p in a.target)]
    found = {}
    os.makedirs(a.save, exist_ok=True)
    for name in sel:
        load, run, mut, allowed = T[name]
        R = random.Random(f"{a.seed}:{name}")
        seed = load()
        r = run_one(run, seed, allowed, a.timeout * 3)
        if r is not None:
            print(f"[{name}] the unmutated seed fails: {r[0]}")
        end, n = time.monotonic() + a.seconds, 0
        while time.monotonic() < end:
            inp = mut(R, seed)
            try:
                r = run_one(run, inp, allowed, a.timeout)
            except MemoryError as e:            # raised again while unwinding
                r = ("MemoryError (while unwinding)", e)
            n += 1
            if r is None:
                continue
            key = (name.split(":")[0], r[0])
            if key in found:
                continue
            h = hashlib.sha1(pickle.dumps(inp)).hexdigest()[:12]
            path = os.path.join(a.save, f"{name.replace(':', '_')}-{h}.pkl.gz")
            with gzip.open(path, "wb") as f:
                pickle.dump((name, inp), f)
            found[key] = path
            print(f"[{name}] FINDING {r[0]}  -> {os.path.relpath(path, ROOT)}", flush=True)
        print(f"[{name}] {n} inputs, {n / a.seconds:.0f}/s", flush=True)
    print(f"{len(found)} distinct findings")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
