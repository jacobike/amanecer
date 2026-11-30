#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Import facts from upstream lists and repos into catalogue/sources/.

Each upstream is pinned to a commit in catalogue/sources/upstream.json. Only facts
are kept (names, URLs, section headings, command templates, evidence types), each
with the upstream repo, commit and licence. Output is sorted JSON, so running
twice on the same commits gives byte-identical files.

  awesome-forensics (CC0-1.0), awesome-incident-response (Apache-2.0),
  awesome-memory-forensics (CC0-1.0)  -> sources/awesome/<list>.json
  KapeFiles (MIT)                     -> sources/kape/modules.json, targets.json
                                         (adapter-manifest drafts; MIT notice kept)
  Turbinia (Apache-2.0)               -> sources/turbinia/jobs.json
  ForensicsWiki (CC BY-SA)            -> sources/forensicswiki/pages.json (page
                                         names and links only; no text copied)

Usage: import_sources.py [--work DIR]   (DIR caches downloads; default: a temp dir)
       --update   re-resolve HEAD commits (otherwise the pinned ones are used)
"""
import argparse, ast, io, json, os, re, sys, tarfile, tempfile, time, urllib.request

UA = "catalogue-import/0.1 (open-source forensic tool catalogue; python-urllib)"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(ROOT, "catalogue", "sources")

UPSTREAMS = {
    "awesome-forensics": {"repo": "cugu/awesome-forensics", "licence": "CC0-1.0"},
    "awesome-incident-response": {"repo": "meirwah/awesome-incident-response", "licence": "Apache-2.0"},
    "awesome-memory-forensics": {"repo": "digitalisx/awesome-memory-forensics", "licence": "CC0-1.0"},
    "kapefiles": {"repo": "EricZimmerman/KapeFiles", "licence": "MIT"},
    "turbinia": {"repo": "google/turbinia", "licence": "Apache-2.0"},
    "forensicswiki": {"repo": "forensicswiki/wiki", "licence": "CC-BY-SA-2.5"},
}
# Sections that hold tools (others are books, videos, blogs, ...).
SECTIONS = {
    "awesome-forensics": ("## Tools", "## Learn Forensics", ()),
    "awesome-incident-response": ("## IR Tools Collection", None,
                                  ("Books", "Communities", "Knowledge Bases", "Other Lists",
                                   "Playbooks", "Videos")),
    "awesome-memory-forensics": ("## Tool", "## Books", ()),
}


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read()
    time.sleep(1.0)
    return data


def dump(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=1) + "\n")
    os.replace(path + ".tmp", path)


def parse_awesome(text, key):
    start, stop, skip = SECTIONS[key]
    on, section, out = False, "", []
    for line in text.splitlines():
        if line.startswith("## "):
            if line.strip() == start:
                on = True
                section = ""
                continue
            if on and (stop is None or line.strip() == stop):
                on = stop is None and on
                if stop is not None:
                    break
        if not on:
            continue
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            continue
        if section in skip:
            continue
        m = re.match(r"^\s*[-*] \[([^\]]+)\]\((https?://[^)\s]+)\)", line)
        if m:
            out.append({"name": m.group(1).strip(), "url": m.group(2).strip(), "section": section})
    seen, uniq = set(), []
    for e in sorted(out, key=lambda e: (e["name"].lower(), e["url"], e["section"])):
        k = (e["name"].lower(), e["url"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return uniq


def mini_yaml(text):
    """Parse the KAPE .mkape/.tkape subset: top-level `Key: value`, and one list
    (`Processors:`/`Targets:`) of `-` items with indented `Key: value` lines."""
    top, cur_list, item = {}, None, None
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        def val(v):
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            return v
        if not raw.startswith((" ", "\t", "-")):
            k, _, v = line.partition(":")
            if v.strip() == "":
                cur_list = top.setdefault(k.strip(), [])
            else:
                top[k.strip()] = val(v)
                cur_list = None
        elif line.strip() == "-" or line.strip().startswith("- "):
            item = {}
            if cur_list is not None:
                cur_list.append(item)
            rest = line.strip()[1:].strip()
            if rest:
                k, _, v = rest.partition(":")
                item[k.strip()] = val(v)
        elif item is not None:
            k, _, v = line.strip().partition(":")
            item[k.strip()] = val(v)
    return top


def kape(root, commit):
    mods, tgts = [], []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, root)
            if fn.endswith(".mkape"):
                y = mini_yaml(open(p, encoding="utf-8-sig", errors="replace").read())
                procs = [{k: x.get(k, "") for k in ("Executable", "CommandLine", "ExportFormat", "ExportFile", "Append") if k in x}
                         for x in y.get("Processors", []) if isinstance(x, dict)]
                mods.append({"path": rel.replace(os.sep, "/"), "id": y.get("Id", ""),
                             "description": y.get("Description", ""), "category": y.get("Category", ""),
                             "version": y.get("Version", ""), "binary_url": y.get("BinaryUrl", ""),
                             "export_format": y.get("ExportFormat", ""), "processors": procs,
                             "disabled": "/!Disabled/" in "/" + rel.replace(os.sep, "/")})
            elif fn.endswith(".tkape"):
                y = mini_yaml(open(p, encoding="utf-8-sig", errors="replace").read())
                ts = [{k: x[k] for k in ("Name", "Category", "Path", "FileMask", "Recursive") if k in x}
                      for x in y.get("Targets", []) if isinstance(x, dict)]
                tgts.append({"path": rel.replace(os.sep, "/"), "id": y.get("Id", ""),
                             "description": y.get("Description", ""), "targets": ts})
    lic = open(os.path.join(root, "LICENSE"), encoding="utf-8").read()
    meta = {"upstream": "https://github.com/EricZimmerman/KapeFiles", "commit": commit,
            "licence": "MIT", "licence_text": lic,
            "note": "Command templates and export formats imported as adapter-manifest drafts. "
                    "Author fields are omitted. Upstream MIT notice reproduced in licence_text."}
    return (dict(meta, modules=sorted(mods, key=lambda m: m["path"])),
            dict(meta, targets=sorted(tgts, key=lambda m: m["path"])))


def turbinia(root, commit):
    jobs = []
    jd = os.path.join(root, "turbinia", "jobs")
    wd = os.path.join(root, "turbinia", "workers")
    for fn in sorted(os.listdir(jd)):
        if not fn.endswith(".py") or fn.endswith("_test.py") or fn in ("__init__.py", "interface.py", "manager.py"):
            continue
        tree = ast.parse(open(os.path.join(jd, fn), encoding="utf-8").read())
        workers = sorted({n.module.split(".")[-1] for n in ast.walk(tree)
                          if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("turbinia.workers.")})
        for c in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
            d = {"evidence_input": [], "evidence_output": [], "name": c.name}
            for st in c.body:
                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                    t = st.targets[0].id
                    if t in ("evidence_input", "evidence_output") and isinstance(st.value, ast.List):
                        d[t] = sorted(ast.unparse(e) for e in st.value.elts)
                    elif t == "NAME" and isinstance(st.value, ast.Constant):
                        d["name"] = st.value.value
            if not (d["evidence_input"] or d["evidence_output"]):
                continue
            bins = set()
            for w in workers:
                wp = os.path.join(wd, w + ".py")
                if os.path.exists(wp):
                    for m in re.finditer(r"cmd\s*=\s*\[\s*'(?:sudo'\s*,\s*')?([\w./-]+)'", open(wp, encoding="utf-8").read()):
                        if os.path.basename(m.group(1)) != "sudo":
                            bins.add(os.path.basename(m.group(1)))
            d.update({"file": "turbinia/jobs/" + fn, "workers": workers, "binaries": sorted(bins)})
            jobs.append(d)
    return {"upstream": "https://github.com/google/turbinia", "commit": commit, "licence": "Apache-2.0",
            "note": "Facts extracted from job class attributes (evidence_input/evidence_output) and "
                    "worker command lists. Copyright Google; Apache-2.0.",
            "jobs": sorted(jobs, key=lambda j: j["name"])}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--work")
    ap.add_argument("--update", action="store_true")
    a = ap.parse_args(argv)
    work = a.work or tempfile.mkdtemp(prefix="catimport-")
    upath = os.path.join(SRC, "upstream.json")
    pins = json.load(open(upath)) if os.path.exists(upath) else {}
    for k, u in UPSTREAMS.items():
        if a.update or k not in pins:
            j = json.loads(get("https://api.github.com/repos/%s/commits/HEAD" % u["repo"]))
            pins[k] = dict(u, commit=j["sha"], commit_date=j["commit"]["committer"]["date"])
    dump(upath, pins)

    def raw(k, path):
        cache = os.path.join(work, k + "-" + pins[k]["commit"][:12] + "-" + path.replace("/", "_"))
        if not os.path.exists(cache):
            open(cache, "wb").write(get("https://raw.githubusercontent.com/%s/%s/%s" % (pins[k]["repo"], pins[k]["commit"], path)))
        return open(cache, encoding="utf-8").read()

    def tree(k):
        d = os.path.join(work, k + "-" + pins[k]["commit"][:12])
        if not os.path.isdir(d):
            data = get("https://codeload.github.com/%s/tar.gz/%s" % (pins[k]["repo"], pins[k]["commit"]))
            os.makedirs(d)
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                t.extractall(d, filter="data")
        return os.path.join(d, os.listdir(d)[0])

    for k in SECTIONS:
        entries = parse_awesome(raw(k, "README.md"), k)
        dump(os.path.join(SRC, "awesome", k + ".json"),
             {"upstream": "https://github.com/" + pins[k]["repo"], "commit": pins[k]["commit"],
              "licence": pins[k]["licence"], "entries": entries})
        print(k, len(entries), file=sys.stderr)
    m, t = kape(tree("kapefiles"), pins["kapefiles"]["commit"])
    dump(os.path.join(SRC, "kape", "modules.json"), m)
    dump(os.path.join(SRC, "kape", "targets.json"), t)
    print("kape", len(m["modules"]), len(t["targets"]), file=sys.stderr)
    tj = turbinia(tree("turbinia"), pins["turbinia"]["commit"])
    dump(os.path.join(SRC, "turbinia", "jobs.json"), tj)
    print("turbinia", len(tj["jobs"]), file=sys.stderr)
    # ForensicsWiki: page names only (links), via the git tree listing.
    tj2 = json.loads(get("https://api.github.com/repos/%s/git/trees/%s?recursive=1"
                         % (pins["forensicswiki"]["repo"], pins["forensicswiki"]["commit"])))
    pages = sorted({os.path.splitext(x["path"].split("/")[-1])[0] for x in tj2["tree"]
                    if x["path"].endswith(".md") and x["path"].startswith("docs/")})
    dump(os.path.join(SRC, "forensicswiki", "pages.json"),
         {"upstream": "https://github.com/forensicswiki/wiki", "commit": pins["forensicswiki"]["commit"],
          "licence": "CC-BY-SA-2.5", "site": "https://forensics.wiki/",
          "note": "Page names only, used to link entries to https://forensics.wiki/<page>/. No text copied.",
          "pages": pages})
    print("forensicswiki", len(pages), file=sys.stderr)


if __name__ == "__main__":
    main()
