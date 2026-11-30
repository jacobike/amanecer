"""`amanecer tools`: the capability catalogue (catalogue/tools/*.yaml, catalogue/generated/enrichment.json)
and the adapters (adapters/*.json): list, check, install (prints the command), stale, refresh."""
from __future__ import annotations

import datetime
import glob
import json
import os
import shutil
import subprocess
import sys

from .registry import DATA, ROOT

CAT = os.path.join(DATA, "catalogue")


def load_entry(path):
    with open(path, encoding="utf-8") as f:
        return json.loads("".join(ln for ln in f if not ln.startswith("#")))


def catalogue() -> dict:
    return {os.path.basename(p)[:-5]: load_entry(p) for p in sorted(glob.glob(os.path.join(CAT, "tools", "*.yaml")))}


def enrichment() -> dict:
    p = os.path.join(CAT, "generated", "enrichment.json")
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f).get("tools", {})


def list_tools(tier=None, fmt=None, op=None) -> list[dict]:
    out = []
    enr = enrichment()
    for tid, e in catalogue().items():
        if tier and e["tier"] != tier:
            continue
        caps = e.get("capabilities", [])
        if fmt and not any(c.get("format", "").startswith(fmt) for c in caps):
            continue
        if op and not any(c.get("operation") == op for c in caps):
            continue
        out.append(dict(id=tid, name=e["name"], tier=e["tier"], closed=e.get("closed", False),
                        licence=e["licence"]["spdx"], capabilities=len(caps),
                        maintenance=(enr.get(tid, {}).get("maintenance") or e.get("maintenance", {})).get("status")))
    return out


def _adapters_for(tid):
    from . import adapters
    return [a for a in adapters.load_all().values() if a.get("catalogue") == tid or a["id"] == tid]


def check(ids=None) -> list[dict]:
    from . import adapters
    cat = catalogue()
    targets = ids or sorted({a["id"] for a in adapters.load_all().values()})
    out = []
    for t in targets:
        ads = _adapters_for(t)
        if not ads:
            e = cat.get(t)
            if e is None:
                raise ValueError(f"unknown tool {t!r}")
            out.append(dict(id=t, tier=e["tier"], adapter=None, installed=None,
                            note="no adapter manifest: catalogued only"))
            continue
        for a in ads:
            c = adapters.check(a["id"])
            out.append(dict(id=t, tier=cat.get(a.get("catalogue") or "", {}).get("tier", "adapter"),
                            adapter=a["id"], installed=c["installed"], binaries=c["binaries"], sandbox=c["sandbox"]))
    return out


def install_command(tid: str) -> dict:
    cat = catalogue()
    e = cat.get(tid)
    inst = ((e or {}).get("adapter") or {}).get("install") or {}
    if e is None and not _adapters_for(tid):
        raise ValueError(f"unknown tool {tid!r}")
    if not inst and tid == "qemu-img":
        inst = {"apt": "qemu-utils", "brew": "qemu"}
    if not inst and tid == "libvshadow":
        inst = {"apt": "libvshadow-utils", "brew": "libvshadow"}
    cmds = []
    if inst.get("apt"):
        cmds.append(f"sudo apt-get install {inst['apt']}")
    if inst.get("dnf"):
        cmds.append(f"sudo dnf install {inst['dnf']}")
    if inst.get("brew"):
        cmds.append(f"brew install {inst['brew']}")
    if inst.get("pip"):
        cmds.append(f"python3 -m pip install {inst['pip']}")
    if inst.get("source"):
        cmds.append(f"build from source ({inst['source']}): {((e or {}).get('source') or {}).get('url', '')}".strip())
    plat = "brew" if sys.platform == "darwin" else "apt" if shutil.which("apt-get") else "dnf" if shutil.which("dnf") else None
    best = next((c for c in cmds if plat and c.split()[0 if plat == "brew" else 1].startswith(plat)), cmds[0] if cmds else None)
    return dict(id=tid, commands=cmds, suggested=best, executed=False,
                note="printed only: amanecer never installs software itself")


def stale(days: int = 365, today: datetime.date | None = None) -> list[dict]:
    today = today or datetime.date.today()
    out = []
    enr = enrichment()
    for tid, e in catalogue().items():
        if e["tier"] not in ("adapter", "absorbed", "absorb-candidate"):
            continue
        m = (enr.get(tid) or {}).get("maintenance") or e.get("maintenance") or {}
        last = m.get("last_commit")
        age = None
        if last:
            try:
                age = (today - datetime.date.fromisoformat(last[:10])).days
            except ValueError:
                pass
        if m.get("archived") or m.get("status") in ("stale", "archived", "dead") or (age is not None and age > days) \
                or last is None:
            out.append(dict(id=tid, tier=e["tier"], last_commit=last, age_days=age, archived=bool(m.get("archived")),
                            status=m.get("status") or "unknown"))
    return out


def refresh(offline: bool = True, run: bool = False) -> dict:
    """The enrichment scripts in tools/catalogue/ (build_tools.py, enrich.py). Printed unless run=True;
    online enrichment contacts public APIs, so it only runs without --offline when asked."""
    py = sys.executable
    if not os.path.isdir(os.path.join(ROOT, "tools", "catalogue")):
        return dict(commands=[], executed=False, exit_codes=[],
                    note="the enrichment scripts are in the source tree (tools/catalogue/), not in the installed package")
    cmds = [[py, os.path.join(ROOT, "tools", "catalogue", "build_tools.py")],
            [py, os.path.join(ROOT, "tools", "catalogue", "enrich.py")] + (["--offline"] if offline else [])]
    res = dict(commands=[" ".join(c) for c in cmds], executed=run, exit_codes=[])
    if run:
        for c in cmds:
            res["exit_codes"].append(subprocess.run(c, cwd=ROOT).returncode)
    return res


def _formats_of(probe_res: dict) -> set:
    f = set()
    fmt = probe_res["image"]["format"]
    f.add({"ewf": "image/ewf", "aff4": "image/aff4", "split": "image/split-raw", "vdisk": "container"}.get(fmt, "image/raw"))
    f.update("fs/" + x["kind"] for x in probe_res["filesystems"])
    f.update("container/" + c["format"] for c in probe_res["containers"])
    f.update("crypto/" + e["scheme"] for e in probe_res["encryption"])
    if probe_res["partition_scheme"] != "none":
        f.add("volume/" + probe_res["partition_scheme"])
    return f


def capabilities(image: str | None = None, image_format: str = "auto", include_reference: bool = False) -> dict:
    """What can be done: amanecer's own operations (schemas/ops) and adapter / catalogued tools
    (catalogue/), optionally narrowed to the layers found in one input."""
    from . import adapters, registry
    native = []
    for d in registry.load().values():
        for c in d.get("capabilities", []):
            native.append(dict(c, op=d["id"], tool="amanecer", tier="absorbed"))
    ads = adapters.load_all()
    installed = {k: adapters.check(k)["installed"] for k in ads}
    ext = []
    for tid, e in catalogue().items():
        if e["tier"] == "reference" and not include_reference:
            continue
        inst = next((installed[k] for k, a in ads.items() if a.get("catalogue") == tid), None)
        for c in e.get("capabilities", []):
            ext.append(dict(format=c["format"], operation=c["operation"], damage=c.get("damage"), tool=tid,
                            tier=e["tier"], validation=(c.get("validation") or {}).get("status"),
                            adapter_installed=inst))
    res = dict(input=None, formats=None, native=native, external=ext,
               adapters=[dict(id=k, installed=v, operations=sorted(ads[k]["operations"]))
                         for k, v in sorted(installed.items())])
    if image:
        from .probe import probe
        p = probe(image, image_format, containers=False)
        fm = _formats_of(p)

        def hit(c):
            f = c.get("format") or ""
            return f in ("any", "image/any") or any(f == x or f.startswith(x + "/") or x.startswith(f + "/")
                                                     for x in fm)
        res.update(input=image, formats=sorted(fm), native=[c for c in native if hit(c)],
                   external=[c for c in ext if hit(c)])
    return res
