"""`amanecer carve IMAGE -o DIR`: signature carving. With a recognised file system on the image, only
its unallocated clusters (and space outside any volume) are searched unless --all-space is given.
`--engine photorec` runs an installed PhotoRec (GPL, external, optional) instead and imports its
files into the same report, each re-checked by amanecer's validators."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from ..core.image import Image, add_image_arg
from . import carver
from .signatures import TABLE


def unallocated_runs(read, size, log=print):
    """[(offset, length)] to carve: free clusters of every recognised volume, plus the space that no
    volume covers. None when no volume is recognised (carve everything)."""
    from ..fs.deleted import _module
    from ..fs.guest import open_volume
    from ..fs.partitions import find_volumes
    vols = find_volumes(read, size)
    if not vols:
        return None, 512                 # no file system: files may break at any sector
    runs, covered, cluster = [], [], 4096
    for vo in vols:
        try:
            vol = open_volume(read, vo)
            al = _module(vol.kind).allocation(vol)
        except ValueError:
            continue
        if al is None:
            log(f"volume {vo:#x}: allocation map not trustworthy; carving all of it")
            runs.append((vo, vol.volume_size))
        else:
            fr = al.free_ranges()
            runs += fr
            log(f"volume {vo:#x} ({vol.kind}): {sum(n for _o, n in fr) / 2**20:.1f} MiB unallocated of "
                f"{vol.volume_size / 2**20:.1f} MiB")
        covered.append((vo, vo + vol.volume_size))
        cluster = vol.cluster
    pos = 0
    for a, b in sorted(covered):
        if a > pos:
            runs.append((pos, a - pos))
        pos = max(pos, b)
    if pos < size:
        runs.append((pos, size - pos))
    return sorted((o, min(n, size - o)) for o, n in runs if o < size), cluster


def select(types):
    if not types:
        return TABLE
    want = set(types.split(","))
    return [s for s in TABLE if s.name in want or s.ext in want]


def photorec_engine(path, outdir, log=print):
    """Run an installed PhotoRec (external process; GPL-2.0-or-later, not bundled) and re-check what it
    writes with amanecer's validators. Returns [Carved]."""
    from . import validators as VAL
    exe = shutil.which("photorec")
    if exe is None:
        raise ValueError("--engine photorec: no photorec binary on PATH")
    work = tempfile.mkdtemp(prefix="photorec-", dir=outdir)
    subprocess.run([exe, "/log", "/d", os.path.join(work, "recup"), "/cmd", path,
                    "wholespace,fileopt,everything,enable,search"], capture_output=True, check=False)
    out = []
    for root, _d, files in os.walk(work):
        for f in sorted(files):
            if f in ("report.xml", "photorec.log"):
                continue
            p = os.path.join(root, f)
            ext = f.rsplit(".", 1)[-1].lower() if "." in f else ""
            data = open(p, "rb").read()
            fn = VAL.BY_EXT.get(ext)
            v = fn(VAL.BytesReader(data)) if fn else None
            level = v.level if v is not None and v.length == len(data) else "unchecked" if v is None else "partial"
            if level == "handoff":
                level = "unchecked"
            off = int(f[1:].split(".")[0].split("_")[0]) * 512 if f[:1] == "f" and f[1:].split(".")[0].split("_")[0].isdigit() else 0
            c = carver.Carved(off, len(data), ext or "bin", carver.STATUS.get(level, "complete (unchecked)"), level,
                              [], {"photorec_file": os.path.relpath(p, outdir)}, 1, "photorec")
            out.append(c)
    log(f"photorec: {len(out)} files")
    return out


def cmd_carve(a):
    import time
    from ..core.errors import NothingFound, require_data
    from ..core.safepath import image_files, new_or_empty_dir, refuse_overlap
    with Image(a.image, a.image_format) as img:
        refuse_overlap(a.output, image_files(img) + [a.image])
        require_data(img)
        new_or_empty_dir(a.output)
        t0 = time.time()
        if a.engine == "photorec":
            got = photorec_engine(a.image, a.output)
            carver.write(img.read, got, a.output)
            return
        runs, cl = (None, 4096) if a.all_space else unallocated_runs(img.read, img.size)
        fa = img.find_all if hasattr(img, "find_all") else None
        got = carver.carve(img.read, img.size, runs, select(a.types), cluster=a.cluster or cl, max_gap=a.max_gap,
                           find_all=fa, fragments=not a.no_fragments, text=not a.no_text,
                           min_text=0 if a.keep_small_text else carver.MIN_TEXT_RUN,
                           unaligned=not a.aligned_only, search_budget=a.search_budget << 20)
        rows = carver.write(img.read, got, a.output)
        c = {}
        for g in got:
            c[g.status] = c.get(g.status, 0) + 1
        print(f"carved {len(got)} files in {time.time() - t0:.1f}s: {c}; report {os.path.join(a.output, 'carved.csv')}")
        for g in got:
            if g.status == "handoff":
                print(f"   {g.type} container header at {g.offset:#x}: run `amanecer recover` to reassemble it")
        if not rows:
            raise NothingFound("no file signature validated")


def carve_guest(vread, vo, size, outdir, log=print):
    """`recover --carve`: carve the unallocated clusters of the guest volume at vo."""
    from ..fs.deleted import _module
    from ..fs.guest import open_volume
    try:
        vol = open_volume(vread, vo)
        al = _module(vol.kind).allocation(vol)
    except ValueError as e:
        log(f"   carve {vo:#x}: {e}")
        return []
    runs = al.free_ranges() if al is not None else [(vo, vol.volume_size)]
    got = carver.carve(vread, size, runs, cluster=vol.cluster, text=True)
    d = os.path.join(outdir, f"carved-{vo:x}")
    os.makedirs(d, exist_ok=True)
    carver.write(vread, got, d)
    c = {}
    for g in got:
        c[g.status] = c.get(g.status, 0) + 1
    log(f"   carved {len(got)} files from unallocated space of {vo:#x}: {c}")
    return got


def register(sp):
    p = sp.add_parser("carve", help="signature carving (unallocated space when a file system is recognised)")
    add_image_arg(p)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--all-space", action="store_true", help="carve allocated space too")
    p.add_argument("--types", help="comma-separated families or extensions (default: all)")
    p.add_argument("--cluster", type=int, help="fragment granularity for gap carving (default: the volume's cluster, or 4096)")
    p.add_argument("--max-gap", type=int, default=256, help="largest gap, in clusters, bifragment carving tries")
    p.add_argument("--no-fragments", action="store_true", help="no bifragment gap carving")
    p.add_argument("--search-budget", type=int, default=carver.SEARCH_BUDGET >> 20, metavar="MIB",
                   help="work bound of each fragment search for one broken file: MiB charged for the joins "
                        f"it tries (default {carver.SEARCH_BUDGET >> 20}); the same input and options give "
                        "the same output on any machine")
    p.add_argument("--aligned-only", action="store_true",
                   help="take file headers at sector boundaries only (default: also at any byte offset for "
                        "binary formats, outside the files already carved)")
    p.add_argument("--keep-small-text", action="store_true",
                   help=f"keep plain-text runs shorter than {carver.MIN_TEXT_RUN} bytes (dropped by default as noise)")
    p.add_argument("--no-text", action="store_true", help="do not carve plain-text runs that no signature claims")
    p.add_argument("--engine", choices=("amanecer", "photorec"), default="amanecer",
                   help="photorec: run an installed PhotoRec (GPL, external) and re-check its output")
    p.set_defaults(fn=cmd_carve)
