#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fill maintenance and licence facts for catalogue/tools/*.yaml into
catalogue/generated/enrichment.json.

Sources (public, unauthenticated, generic User-Agent):
  * ecosyste.ms repos API   -> pushed_at, archived, open issues, licence, last tag
  * deps.dev v3 projects    -> licence (GitHub projects)
  * ClearlyDefined          -> declared licence for registry packages (pip adapters)

Only derived facts are cached (catalogue/cache/<api>/<key>.json, each with the
date it was fetched); raw responses are not stored. This matters for ecosyste.ms,
whose data licence is CC BY-SA. With the cache present, `--offline` (and any run
that finds every key cached) is deterministic: the output depends only on the
cache files and the tool entries.

Usage: enrich.py [--offline] [--refresh-older-than DAYS] [--delay 0.5]
"""
import argparse, datetime, glob, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

UA = "catalogue-enrich/0.1 (open-source forensic tool catalogue; python-urllib)"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CAT = os.path.join(ROOT, "catalogue")
CACHE = os.path.join(CAT, "cache")


def load_entry(path):
    with open(path, encoding="utf-8") as f:
        return json.loads("".join(l for l in f if not l.startswith("#")))


def http_json(url, delay):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read())
        status = 200
    except urllib.error.HTTPError as e:
        data, status = None, e.code
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        data, status = None, "error: %s" % type(e).__name__
    time.sleep(delay)
    return status, data


def cached(api, key, fetcher, a):
    path = os.path.join(CACHE, api, re.sub(r"[^A-Za-z0-9._-]+", "_", key) + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
        age = (datetime.date.today() - datetime.date.fromisoformat(c["fetched_at"])).days
        if a.offline or a.refresh_older_than is None or age <= a.refresh_older_than:
            return c
    if a.offline:
        return None
    status, derived = fetcher()
    c = {"api": api, "key": key, "fetched_at": datetime.date.today().isoformat(),
         "http_status": status, "derived": derived}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(c, sort_keys=True, indent=1) + "\n")
    return c


def repo_of(url):
    u = urllib.parse.urlparse(url)
    host = u.netloc.lower()
    parts = [p for p in u.path.split("/") if p]
    if len(parts) < 2:
        return None
    hosts = {"github.com": "GitHub", "gitlab.com": "gitlab.com", "codeberg.org": "codeberg.org"}
    if host in hosts:
        return hosts[host], "%s/%s" % (parts[0], parts[1].removesuffix(".git"))
    return None


def status_of(pushed, archived, today):
    if archived:
        return "archived"
    if not pushed:
        return "unknown"
    days = (today - datetime.date.fromisoformat(pushed[:10])).days
    return "active" if days <= 365 else "quiet" if days <= 3 * 365 else "stale"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--refresh-older-than", type=int, default=None)
    ap.add_argument("--delay", type=float, default=0.5)
    a = ap.parse_args(argv)
    cur = json.load(open(os.path.join(CAT, "curation.json"), encoding="utf-8"))
    out, dates = {}, set()
    for path in sorted(glob.glob(os.path.join(CAT, "tools", "*.yaml"))):
        e = load_entry(path)
        r = repo_of(e["source"]["url"])
        if not r:
            continue
        host, full = r
        q = urllib.parse.quote(full, safe="")

        def eco():
            st, d = http_json("https://repos.ecosyste.ms/api/v1/hosts/%s/repositories/%s" % (host, q), a.delay)
            if not isinstance(d, dict):
                return st, None
            return st, {"pushed_at": d.get("pushed_at"), "archived": d.get("archived"),
                        "open_issues": d.get("open_issues_count"), "licence": d.get("license"),
                        "latest_tag": d.get("latest_tag_name"), "latest_tag_at": d.get("latest_tag_published_at")}
        ce = cached("ecosystems", "%s/%s" % (host, full), eco, a)
        rec = {"repo": "%s/%s" % (host, full)}
        if ce:
            dates.add(ce["fetched_at"])
            rec["ecosystems_http"] = ce["http_status"]
            d = ce.get("derived") or {}
            if d:
                rec["maintenance"] = {
                    "last_commit": (d.get("pushed_at") or "")[:10] or None,
                    "last_release": (d.get("latest_tag_at") or "")[:10] or None,
                    "last_release_version": d.get("latest_tag"),
                    "open_issues": d.get("open_issues"),
                    "archived": bool(d.get("archived")),
                    "status": status_of(d.get("pushed_at"), d.get("archived"),
                                        datetime.date.fromisoformat(ce["fetched_at"])),
                    "refreshed_at": ce["fetched_at"] + "T00:00:00Z",
                    "source": "repos.ecosyste.ms (derived facts)"}
                if d.get("licence"):
                    rec["licence_ecosystems"] = d["licence"]
        if host == "GitHub" and e["tier"] == "adapter":
            def dd():
                st, j = http_json("https://api.deps.dev/v3/projects/%s" % urllib.parse.quote("github.com/" + full, safe=""), a.delay)
                return st, ({"licence": j.get("license")} if isinstance(j, dict) else None)
            cd = cached("depsdev", "github.com/" + full, dd, a)
            if cd:
                dates.add(cd["fetched_at"])
                if (cd.get("derived") or {}).get("licence"):
                    rec["licence_depsdev"] = cd["derived"]["licence"]
        pip = cur["adapters"].get(e["id"], {}).get("install", {}).get("pip")
        if pip:
            def cl():
                st, j = http_json("https://api.clearlydefined.io/definitions/pypi/pypi/-/%s" % pip, a.delay)
                if not isinstance(j, dict):
                    return st, None
                lic = j.get("licensed") or {}
                return st, {"declared": lic.get("declared"), "revision": (j.get("coordinates") or {}).get("revision")}
            cc = cached("clearlydefined", "pypi/" + pip, cl, a)
            if cc:
                dates.add(cc["fetched_at"])
                if cc.get("derived"):
                    rec["licence_clearlydefined"] = cc["derived"]
        lic = [rec.get(k) for k in ("licence_depsdev", "licence_ecosystems")]
        lic = [l for l in lic if l and l.lower() not in ("other", "noassertion")]
        if lic:
            rec["licence_spdx_observed"] = lic[0]
            rec["licence_matches_entry"] = lic[0].lower() == e["licence"]["spdx"].lower()
        out[e["id"]] = rec
    doc = {"generated_by": "tools/catalogue/enrich.py",
           "note": "Derived facts only. Maintenance from repos.ecosyste.ms; licence from deps.dev, "
                   "ecosyste.ms and ClearlyDefined. Cache: catalogue/cache/.",
           "cache_dates": sorted(dates), "tools": out}
    os.makedirs(os.path.join(CAT, "generated"), exist_ok=True)
    p = os.path.join(CAT, "generated", "enrichment.json")
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, sort_keys=True, indent=1) + "\n")
    os.replace(p + ".tmp", p)
    print("%d tools enriched" % len(out), file=sys.stderr)


if __name__ == "__main__":
    main()
