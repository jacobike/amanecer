"""`amanecer scan` and `amanecer recover`, for every registered container plugin."""
from __future__ import annotations

import json
import os

from .. import __version__
from ..core.host import capacity_view, free_map, host_volume, is_live, runlist_hint, runlist_hints_at, usable_end
from ..core.image import Image, add_image_arg
from ..fs import files
from . import plugins
from .common import chain

MiB = 1 << 20


def _selected(fmt):
    ps = plugins()
    return [p for p in ps if fmt in (None, p.NAME)]


def cmd_scan(a):
    from ..core.errors import NothingFound, require_data
    with Image(a.image, a.image_format) as img:
        require_data(img)
        n = 0
        for p in _selected(a.format):
            for off, summary in p.find(img):
                print(f"{p.NAME:6s} {off:#014x} ({off / MiB:10.3f} MiB)  {summary}")
                n += 1
        if not n:
            raise NothingFound("no containers found")


def _reconstruct(p, img, off, *args, **kw):
    """One candidate's reconstruction. A candidate whose metadata cannot be worked with is reported
    and passed over, so that it cannot end the recovery of the others."""
    import struct
    try:
        return p.reconstruct(img, off, *args, **kw)
    except (ValueError, struct.error, IndexError, OverflowError, ZeroDivisionError):
        from ..core.mapping import FileMap
        from .common.assemble import Result
        from .common.layout import Layout
        res = Result(off, Layout("?", 0, 0, {}, 0, warnings=["cannot interpret container metadata"]), FileMap(img), 0)
        res.notes.append("cannot interpret container metadata; nothing assembled")
        return res


def _file_outputs(res, d, cap, extract):
    for vo in res.guest_volumes:
        try:
            vs = files.verdicts(res, vo, cap)
        except ValueError as e:
            print(f"   guest volume {vo:#x}: not readable from this container alone ({e})")
            continue
        got = {}
        if extract:
            out = os.path.join(d, f"files-{vo:x}")
            got = {r["path"]: r for r in files.extract(res, vo, out, cap)}
            with open(os.path.join(d, f"files-{vo:x}-extracted.json"), "x", encoding="utf-8") as f:
                json.dump([dict(r, file=os.path.relpath(r["file"], d) if r.get("file") else None)
                           for r in got.values()], f, indent=2)
            print(f"   extracted {len(got)} files to {out}")
        def rows():
            for v in vs:
                g = got.get(v.path) or {}
                yield [v.path, v.size, v.mapped, v.stored, v.unconfirmed, ";".join(v.checks_failed), v.status,
                       os.path.relpath(g["file"], d) if g.get("file") else "", g.get("written_size", ""),
                       g.get("sha256", "")]

        files.write_csv_report(os.path.join(d, f"files-{vo:x}.csv"),
                               ["path", "size", "mapped", "stored", "unconfirmed", "checks_failed", "status",
                                "extracted_as", "extracted_size", "sha256"], rows())
        counts = {}
        for v in vs:
            k = "intact (older version)" if v.status == "intact (older version)" else v.status.split()[0]
            counts[k] = counts.get(k, 0) + 1
        print(f"   guest volume {vo:#x}: files {counts}")
        why = files.newer_version_may_exist(res)
        if why:
            print(f"   note: {why}; files may be an older version of their content ('intact (older version)')")
        _guest_extras(res, vo, d, extract)


GUEST_EXTRAS = {"deleted": False, "carve": False}     # set by recover --deleted / --carve


def _guest_extras(res, vo, d, extract):
    if GUEST_EXTRAS["deleted"]:
        from ..fs.deleted.cli import volume_outputs
        volume_outputs(res.virtual_reader(), vo, d, extract)
    if GUEST_EXTRAS["carve"]:
        from ..carve.cli import carve_guest
        carve_guest(res.virtual_reader(), vo, res.virtual_size, d)


def cmd_recover(a):
    GUEST_EXTRAS.update(deleted=getattr(a, "deleted", False), carve=getattr(a, "carve", False))
    from ..core.errors import NothingFound, require_data
    from ..core.safepath import image_files, new_or_empty_dir, refuse_overlap
    with Image(a.image, a.image_format) as raw:
        refuse_overlap(a.output, image_files(raw) + [a.image] + list(a.parent or []))
        require_data(raw)
        new_or_empty_dir(a.output)
        vol = None if a.no_host_fs else host_volume(raw, a.host_offset)
        img, cap = capacity_view(raw, vol, a.capacity)
        if cap is not None and cap.real_capacity is not None:
            print(f"counterfeit capacity ({cap.mode}): only the first {cap.real_capacity / MiB:.0f} MiB "
                  f"of {raw.size / MiB:.0f} MiB are stored. " + " ".join(cap.evidence))
        free = free_map(vol)
        if vol is not None and not free:
            print("host free-space map fails its consistency check (metadata marked free); "
                  "working without a free-space map")
        refs_host = None
        if vol is None and not a.no_host_fs:
            from ..fs import refs
            refs_host = refs.find(raw)
            if refs_host:
                from ..core import host as _host
                print(f"host: ReFS {refs_host.version} at {refs_host.offset:#x}, cluster {refs_host.cluster}. "
                      f"{_host.REFS_ERROR or 'ReFS metadata not readable'}; recovery runs without a free-space "
                      "map, live-file check or runlist hint (see fs/refs.py)")
        cluster = vol.boot.cluster if vol else (refs_host.cluster if refs_host else a.cluster)
        fsname = ("ReFS " + vol.boot.version) if getattr(vol, "kind", "") == "refs" else "NTFS"
        print(f"host: {fsname + ', ' + str(len(free)) + ' free extents' if vol else 'no file system used'}; "
              f"cluster {cluster}")
        given = []
        for path in a.parent or []:
            r = chain.open_parent(path, plugins())
            if r is None:
                print(f"--parent {path}: not a container file amanecer can read; ignored")
            else:
                given.append(r)
                print(f"parent file {path}: {r.layout.kind}, ids {_ids(r.layout)}")
        shadows = [] if a.shadows == "none" or vol is None else _shadow_views(raw, vol)
        kw_extra = _secret_kw(a)
        summary, done = [], []
        for p in _selected(a.format):
            footer_hosts = set()
            for i, (off, _s) in enumerate(p.find(img)):
                if (a.only is not None and off != a.only) or off in footer_hosts:
                    continue
                if not a.include_live and is_live(vol, off):
                    print(f"\n== {p.NAME} #{i} at host {off / MiB:.3f} MiB: a live (allocated) file; skipped "
                          f"(--include-live to process it)")
                    continue
                print(f"\n== {p.NAME} #{i} at host {off / MiB:.3f} MiB")
                hint = [] if a.no_mft_hint else runlist_hints_at(vol, img, off)
                if not a.no_mft_hint:
                    for k, (_si, svol) in enumerate(shadows):
                        older = runlist_hint(svol, off)
                        if older:
                            print(f"   shadow copy {k}: an older host file-system record of this file starts at the header")
                        hint += older
                res = _reconstruct(p, img, off, free, cluster, host_limit=usable_end(vol), hint=hint,
                                   log_replay=not a.no_log_replay, **kw_extra)
                footer_host = getattr(res, "footer_host", None)
                if footer_host is not None and footer_host > off:
                    footer_hosts.add(footer_host)
                _name_from_hint(res, hint)
                d = os.path.join(a.output, f"{p.NAME}{i:02d}_{off:x}")
                done.append([p, off, hint, res, d, f"{p.NAME}{i:02d}_{off:x}"])
                for sid, sname in _snapshots_wanted(a, p, res):
                    if not sid or not all(c.isascii() and (c.isalnum() or c in "_-") for c in sid):
                        # one snapshot's damaged ID; the container's other outputs are still written
                        print(f"   internal snapshot {sid!r}: its ID cannot name an output directory; skipped")
                        continue
                    # an internal snapshot: its own guest image, rebuilt through the snapshot's L1 table
                    print(f"   internal snapshot {sid} ({sname!r}): rebuilding its guest")
                    sres = _reconstruct(p, img, off, free, cluster, host_limit=usable_end(vol), hint=hint,
                                        log=lambda *m: None, snapshot=sid, **kw_extra)
                    _name_from_hint(sres, hint)
                    lab = f"{p.NAME}{i:02d}_{off:x}-snapshot{sid}"
                    done.append([p, off, hint, sres, os.path.join(a.output, lab), lab])
        # Differencing disks: find each child's parent among the recovered containers and the given
        # files. A child whose parent was found is reassembled again with the guest read through the
        # parent (more of its guest metadata is then readable), and the merged guest is written.
        pool = [x[3] for x in done] + given
        labels = {id(x[3]): x[5] for x in done}
        labels.update({id(r): "given:" + r.fmap.name for r in given})
        chains = {}
        if not a.no_chain:
            for x in done:
                p, off, hint, res, d, label = x
                if not res.layout.parent:
                    continue
                layers = chain.build_chain(res, pool, labels)
                if len(layers) > 1:
                    print(f"\n== {label}: differencing disk; parent {layers[1][1]} (matched by {layers[1][2]}); "
                          f"reassembling again with the guest read through the parent, excluding the host "
                          f"ranges the parent occupies")
                    details = res.layout.details
                    snapshot = (details.get("snapshot") or {}).get("id", details.get("snapshot_not_found"))
                    view = {"snapshot": snapshot} if snapshot is not None else {}
                    res2, _layers = chain.reassemble_child(
                        lambda **kw: p.reconstruct(img, off, free, cluster, host_limit=usable_end(vol), hint=hint,
                                                   log_replay=not a.no_log_replay, log=lambda *m: None,
                                                   **kw_extra, **view, **kw),
                        res, pool, labels)
                    if res2 is not res:
                        pool[pool.index(res)] = res2
                        x[3] = res2
                chains[label] = x
        for p, off, _hint, res, d, label in done:
            os.makedirs(d, exist_ok=True)
            rep = res.write(d, dict(source_image=os.path.abspath(a.image), amanecer_version=__version__),
                            guest_raw=not a.no_guest)
            print(f"\n== {label}: guest volumes at {res.guest_volumes}; output {d}")
            for n in res.notes:
                print("   note:", n)
            if label in chains and len(chain.build_chain(res, pool, labels)) > 1:
                print("   (a differencing disk: guest files are listed for the merged chain below)")
            else:
                _file_outputs(res, d, cap, a.extract)
            ent = dict(format=p.NAME, dir=d, header=off, report=os.path.join(d, "report.json"),
                       **{k: rep[k] for k in rep if k.startswith("payload_blocks_") and k[-1] != "e"})
            if res.layout.details.get("log_replay"):
                ent["log_replay"] = res.layout.details["log_replay"]
            if label in chains:
                layers = chain.build_chain(res, pool, labels)
                cr = chain.ChainResult(layers)
                cd = os.path.join(a.output, f"chain-{label}")
                crep = cr.write(cd, dict(source_image=os.path.abspath(a.image), amanecer_version=__version__),
                                guest_raw=not a.no_guest)
                print(f"   chain: " + " -> ".join(f"{lab} ({how})" for _r, lab, how in layers)
                      + f"; merged guest in {cd}")
                for lay in crep["layers"]:
                    print(f"     {lay['label']}: {lay['bytes_served'] / MiB:.1f} MiB of the guest")
                for n in cr.notes:
                    print("   note:", n)
                if cr.guest_volumes:
                    _file_outputs(cr, cd, cap, a.extract)
                ent["chain"] = dict(dir=cd, layers=[lab for _r, lab, _h in layers])
            summary.append(ent)
        for k, (simg, svol) in enumerate(shadows):
            summary += _recover_from_shadow(a, p_list=_selected(a.format), simg=simg, svol=svol, vol=vol,
                                            k=k, cap=cap)
        if a.headerless or (not summary and not a.no_headerless):
            # The container's own metadata may be gone while its payload survives: assemble the guest
            # volume directly from host free space (containers/common/guest.py).
            from .common import guest
            print("\n== guest volumes assembled directly from host free space (container block table unknown)")
            exclude = {vol.base, vol.base + vol.boot.volume_size} if vol else set()
            for i, res in enumerate(guest.recover_headerless(img, free, cluster, host_limit=usable_end(vol),
                                                             exclude=exclude,
                                                             log=print if a.verbose else (lambda *x: None))):
                d = os.path.join(a.output, f"guest{i:02d}_{res.header_host:x}")
                os.makedirs(d, exist_ok=True)
                res.write(d, dict(source_image=os.path.abspath(a.image), amanecer_version=__version__,
                                  mode="headerless"), guest_raw=not a.no_guest)
                print(f"   guest {i}: volumes at {res.guest_volumes}; output {d}")
                for n in res.notes:
                    print("   note:", n)
                _file_outputs(res, d, cap, a.extract)
                summary.append(dict(format="guest", dir=d, header=res.header_host,
                                    report=os.path.join(d, "report.json")))
        with open(os.path.join(a.output, "summary.json"), "x") as f:
            json.dump(summary, f, indent=2)
        if not summary:
            raise NothingFound("no container or guest volume found")


def _secret_kw(a):
    """secrets= for plugins that decrypt (qcow2). The key file is read here and never printed."""
    path = getattr(a, "passphrase_file", None)
    if not path:
        return {}
    from .qcow2 import crypto
    return dict(secrets=crypto.read_secret(path))


def _snapshots_wanted(a, p, res):
    """[(id, name)] of the internal snapshots --snapshot asks for, for a container that has them."""
    want = getattr(a, "snapshot", None)
    snaps = [] if res.layout.kind == "?" else getattr(p, "snapshots_of", lambda r: [])(res)
    if not want or not snaps:
        return []
    if want == "all":
        return snaps
    got = [x for x in snaps if x[0] == want] or [x for x in snaps if x[1] == want]
    if not got:
        print(f"   --snapshot {want!r}: not among this container's snapshots "
              + ", ".join(f"{i}:{n}" for i, n in snaps))
    return got[:1]


def _ids(L):
    return {k: v for k, v in L.ids.items() if k != "names"}


def _name_from_hint(res, hint):
    """File names from surviving host MFT records starting at the header (to match qcow2 backing files)."""
    names = [h[0] for h in hint if h and isinstance(h[0], str) and h[0]] if hint else []
    if names:
        res.layout.ids.setdefault("names", []).extend(names)
def _shadow_views(raw, vol):
    """[(ShadowImage, its host NTFS volume)] for every shadow copy of the host volume."""
    from ..fs import ntfs, vss
    try:
        v = vss.open_volume(raw.read, vol.base, vol.boot.volume_size)
    except ValueError:
        return []
    out = []
    for st in v.stores:
        simg = vss.ShadowImage(raw, v, st.index)
        try:
            out.append((simg, ntfs.Volume(simg.read, vol.base)))
        except ValueError:
            continue
    if out:
        print(f"host volume has {len(out)} shadow copies; searching them for older copies of deleted containers")
    return out


def _recover_from_shadow(a, p_list, simg, svol, vol, k, cap):
    """Containers that are live files in shadow copy k but not in the current volume: an older,
    intact copy of a container deleted since. Read through the snapshot with its MFT runlist."""
    out = []
    when = simg.vss.stores[simg.index].summary()["creation"]
    for p in p_list:
        for i, (off, _s) in enumerate(p.find(simg)):
            if a.only is not None and off != a.only:
                continue
            if not is_live(svol, off) or is_live(vol, off):
                continue
            hint = runlist_hint(svol, off)
            print(f"\n== {p.NAME} at host {off / MiB:.3f} MiB: a live file in shadow copy {k} ({when}), "
                  f"deleted since; rebuilding that older copy")
            res = _reconstruct(p, simg, off, [], svol.boot.cluster, host_limit=usable_end(svol), hint=hint,
                               log_replay=not a.no_log_replay, **_secret_kw(a))
            res.notes.append(f"content as of shadow copy {k}, created {when}")
            d = os.path.join(a.output, f"shadow{k:02d}_{p.NAME}{i:02d}_{off:x}")
            os.makedirs(d, exist_ok=True)
            rep = res.write(d, dict(source_image=os.path.abspath(a.image), amanecer_version=__version__,
                                    shadow_copy=simg.vss.stores[simg.index].summary()),
                            guest_raw=not a.no_guest)
            print(f"   guest volumes at {res.guest_volumes}; output {d}")
            for n in res.notes:
                print("   note:", n)
            _file_outputs(res, d, None, a.extract)
            out.append(dict(format=p.NAME, dir=d, header=off, shadow_copy=k, shadow_created=when,
                            report=os.path.join(d, "report.json"),
                            **{k2: rep[k2] for k2 in rep if k2.startswith("payload_blocks_") and k2[-1] != "e"}))
    return out


def register(sp):
    names = ", ".join(p.NAME for p in plugins())
    s = sp.add_parser("scan", help="list container headers found in an image")
    add_image_arg(s)
    s.add_argument("--format", help=f"only this container format ({names})")
    s.set_defaults(fn=cmd_scan)
    r = sp.add_parser("recover", help="reassemble deleted containers and their guest files")
    add_image_arg(r)
    r.add_argument("-o", "--output", required=True)
    r.add_argument("--format", help=f"only this container format ({names})")
    r.add_argument("--host-offset", type=int, help="byte offset of the host NTFS volume")
    r.add_argument("--no-host-fs", action="store_true", help="ignore the host file system's free-space map")
    r.add_argument("--include-live", action="store_true",
                   help="also process containers that are live (allocated) files on the host")
    r.add_argument("--no-mft-hint", action="store_true",
                   help="ignore a surviving host MFT record of the deleted container (reassemble from evidence only)")
    r.add_argument("--cluster", type=int, default=4096, help="host cluster size when no host FS is used")
    r.add_argument("--only", type=lambda x: int(x, 0), help="only the container whose header is at this host offset")
    r.add_argument("--no-guest", action="store_true", help="do not write guest.raw")
    r.add_argument("--headerless", action="store_true",
                   help="also assemble guest volumes (NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT) directly from free space, "
                        "without a container header "
                        "(done anyway when no container is found)")
    r.add_argument("--no-headerless", action="store_true", help="never assemble guests without a container")
    r.add_argument("-v", "--verbose", action="store_true", help="log every placement")
    r.add_argument("--deleted", action="store_true",
                   help="also recover deleted files inside each guest file system (deleted-<offset>.csv)")
    r.add_argument("--carve", action="store_true",
                   help="also carve the unallocated space of each guest file system (carved-<offset>/)")
    r.add_argument("--extract", action="store_true",
                   help="also write guest files directly (works when the guest volume cannot be mounted)")
    r.add_argument("--parent", action="append", metavar="FILE",
                   help="an intact parent container (base disk of a checkpoint / differencing disk / backing "
                        "file); repeat for longer chains. Parents recovered from the same image are found "
                        "automatically")
    r.add_argument("--no-chain", action="store_true",
                   help="do not merge differencing disks with their parents")
    r.add_argument("--no-log-replay", action="store_true",
                   help="do not replay a VHDX log that still holds updates (by default it is replayed into "
                        "the guest view and recovered-replayed.vhdx, and reported)")
    r.add_argument("--capacity", default="auto",
                   help="counterfeit medium: auto (detect), none, SIZE, wrap:SIZE or discard:SIZE (e.g. wrap:32G)")
    r.add_argument("--shadows", default="auto", choices=("auto", "none"),
                   help="auto: also search the host volume's shadow copies for older copies of deleted "
                        "containers and of their MFT records (default); none: ignore shadow copies")
    r.add_argument("--snapshot", metavar="NAME|ID|all",
                   help="qcow2 internal snapshots: also rebuild the guest of this snapshot (or of every one) as "
                        "its own output, next to the active state")
    r.add_argument("--passphrase-file", metavar="FILE",
                   help="key for encrypted qcow2 (legacy AES or LUKS): the file's bytes, also tried without one "
                        "trailing newline. Needs the optional 'cryptography' package (amanecer[crypto]); "
                        "the key is never logged")
    r.set_defaults(fn=cmd_recover)
