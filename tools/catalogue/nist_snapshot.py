#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Snapshot the NIST Computer Forensics Tool Catalog (toolcatalog.nist.gov).

Fetches, for every forensic functionality listed in the site navigation:
  * search/index.php?ff_id=N              -> description + technical parameters
                                             with their feature values (ids + labels)
  * search/index.php?ff_id=N&all_tools=all -> the per-function tool listing

and writes catalogue/sources/nist/snapshot.json: sorted, normalised JSON with the
source URLs, the fetch date and a SHA-256 of the normalised content.

Determinism: the `fetched_at` date is only replaced when the content hash changes,
so re-running against unchanged pages produces a byte-identical file.

The catalog is a work of the US Government (NIST) and is not subject to copyright
in the United States (17 U.S.C. 105). Tool entries are submitted by developers;
NIST states that inclusion does not imply testing or endorsement.

Usage:
  nist_snapshot.py [--out catalogue/sources/nist/snapshot.json]
                   [--raw-dir DIR]     keep raw HTML (for offline re-parsing)
                   [--offline DIR]     parse previously saved raw HTML only
                   [--delay 1.5]       seconds between requests
"""
import argparse
import datetime
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.request
from html.parser import HTMLParser

BASE = "https://toolcatalog.nist.gov"
UA = "catalogue-snapshot/0.1 (open-source forensic tool catalogue; python-urllib)"
CITATION = ("National Institute of Standards and Technology, Computer Forensics Tool "
            "Catalog, https://toolcatalog.nist.gov/ . Work of the US Government; not "
            "subject to copyright in the United States (17 U.S.C. 105). Tool data is "
            "developer-submitted; inclusion does not imply testing or endorsement by NIST.")


def fetch(url, delay):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    time.sleep(delay)
    return data.decode("utf-8", "replace")


def clean(s):
    s = html.unescape(s or "")
    s = s.replace("\xa0", " ")
    return re.sub(r"\s+", " ", s).strip()


class Cells(HTMLParser):
    """Collect <table class="normal"> rows as lists of (tag, text, attrs) cells,
    plus <select name> -> [(value, label)] and trailing 'Date created' text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables, self.row, self.cell = [], None, None
        self.in_table = 0
        self.selects, self.cur_sel, self.cur_opt = [], None, None
        self.after = []            # text found directly after each table
        self.text_sink = None
        self.h2 = []
        self.in_h2 = False
        self.skip = 0              # inside <script>/<style>: page-volatile, ignored

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self.skip += 1
            return
        if tag == "table" and a.get("class") == "normal":
            self.in_table += 1
            self.tables.append([])
            self.after.append([])
        elif self.in_table and tag == "tr":
            self.row = []
            self.tables[-1].append(self.row)
        elif self.in_table and tag in ("td", "th") and self.row is not None:
            self.cell = [tag, ""]
            self.row.append(self.cell)
        elif tag == "select":
            self.cur_sel = (a.get("name", ""), [])
            self.selects.append(self.cur_sel)
        elif tag == "option" and self.cur_sel is not None:
            self.cur_opt = [a.get("value", ""), ""]
            self.cur_sel[1].append(self.cur_opt)
        elif tag == "h2":
            self.in_h2 = True
            self.h2.append("")
        elif tag == "br" and self.cell is not None:
            self.cell[1] += " "

    def handle_startendtag(self, tag, attrs):
        if self.in_table and tag in ("td", "th") and self.row is not None:
            self.row.append([tag, ""])
        elif tag == "br" and self.cell is not None:
            self.cell[1] += " "

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        elif tag == "table" and self.in_table:
            self.in_table -= 1
            self.row = self.cell = None
        elif tag in ("td", "th"):
            self.cell = None
        elif tag == "option":
            self.cur_opt = None
        elif tag == "select":
            self.cur_sel = None
        elif tag == "h2":
            self.in_h2 = False

    def handle_data(self, d):
        if self.skip:
            return
        if self.cur_opt is not None:
            self.cur_opt[1] += d
        elif self.cell is not None:
            self.cell[1] += d
        elif not self.in_table and self.after:
            self.after[-1].append(d)
        if self.in_h2:
            self.h2[-1] += d


def parse_nav(page):
    out = {}
    for fid, name in re.findall(r'href="\./index\.php\?ff_id=(\d+)"[^>]*>([^<]+)</a>', page):
        out[int(fid)] = clean(name)
    return out


def parse_function(page):
    p = Cells()
    p.feed(page)
    if not p.tables:
        raise ValueError("no taxonomy table")
    t = p.tables[0]
    info = {"name": "", "description": "", "parameters": []}
    headers = []
    for row in t:
        if not row:
            continue
        head = clean(row[0][1]).rstrip(":")
        if head == "Forensic Functionality" and len(row) > 1:
            info["name"] = clean(row[1][1])
        elif head == "Description" and len(row) > 1:
            info["description"] = clean(row[1][1])
        elif head == "Technical Parameters":
            headers = [clean(c[1]).rstrip(":").strip() for c in row[1:]]
    sels = [s for s in p.selects if re.fullmatch(r"\d+\[\]", s[0])]
    for i, h in enumerate(headers):
        values = []
        if i < len(sels):
            for v, lab in sels[i][1]:
                if v == "any":
                    continue
                values.append({"id": int(v) if v.isdigit() else v, "label": clean(lab)})
        pid = int(sels[i][0][:-2]) if i < len(sels) else i + 1
        info["parameters"].append({"id": pid, "name": h,
                                   "values": sorted(values, key=lambda x: (str(type(x["id"])), x["id"]))})
    return info


def parse_tools(page):
    p = Cells()
    p.feed(page)
    tools = []
    for ti, t in enumerate(p.tables):
        tool = {"name": "", "fields": {}, "parameters": {}}
        headers = []
        for row in t:
            if not row:
                continue
            head = clean(row[0][1]).rstrip(":")
            if head.startswith("Result ") and len(row) > 1:
                tool["name"] = clean(row[1][1])
            elif head == "Technical Parameters reported by developer":
                headers = [clean(c[1]) for c in row[1:]]
                for h in headers:
                    tool["parameters"].setdefault(h, [])
            elif head == "" and headers:
                for h, c in zip(headers, row[1:]):
                    v = clean(c[1])
                    if v and v not in tool["parameters"][h]:
                        tool["parameters"][h].append(v)
            elif len(row) > 1:
                key = {"Version": "version", "Release Date": "release_date",
                       "Available Test Reports": "test_reports", "Developer": "developer",
                       "Developer Website": "developer_website",
                       "URL to Tool / Technique Description": "description_url"}.get(head)
                if key:
                    tool["fields"][key] = clean(row[1][1])
        trail = clean(" ".join(p.after[ti]))
        m = re.search(r"Date created:\s*(.*?)\s*\|\s*Last updated:\s*(.*?)(?:$|Date created)", trail)
        if m:
            tool["fields"]["date_created"] = clean(m.group(1))
            tool["fields"]["last_updated"] = clean(m.group(2))
        if tool["name"]:
            for h in tool["parameters"]:
                tool["parameters"][h] = sorted(tool["parameters"][h])
            tools.append(tool)
    count = None
    for h in p.h2:
        m = re.search(r"(\d+) tools? / techniques? found", h)
        if m:
            count = int(m.group(1))
    tools.sort(key=lambda x: (x["name"].lower(), x["fields"].get("version", ""),
                              json.dumps(x, sort_keys=True)))
    return tools, count


def canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=1) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    ap.add_argument("--out", default=os.path.join(root, "catalogue/sources/nist/snapshot.json"))
    ap.add_argument("--raw-dir")
    ap.add_argument("--offline")
    ap.add_argument("--delay", type=float, default=1.5)
    a = ap.parse_args(argv)

    def get(rel, fname):
        if a.offline:
            with open(os.path.join(a.offline, fname), encoding="utf-8") as f:
                return f.read()
        page = fetch(BASE + rel, a.delay)
        if a.raw_dir:
            os.makedirs(a.raw_dir, exist_ok=True)
            with open(os.path.join(a.raw_dir, fname), "w", encoding="utf-8") as f:
                f.write(page)
        return page

    nav = parse_nav(get("/search/index.php", "search.html"))
    if len(nav) < 10:
        sys.exit("navigation parse failed: %d functions" % len(nav))
    functions, urls = [], ["%s/search/index.php" % BASE]
    for fid in sorted(nav):
        u1 = "/search/index.php?ff_id=%d" % fid
        u2 = "/search/index.php?ff_id=%d&all_tools=all" % fid
        urls += [BASE + u1, BASE + u2]
        info = parse_function(get(u1, "f%02d.html" % fid))
        tools, count = parse_tools(get(u2, "t%02d.html" % fid))
        info["name"] = info["name"] or nav[fid]
        functions.append({"ff_id": fid, "name": info["name"], "nav_name": nav[fid],
                          "description": info["description"],
                          "parameters": info["parameters"],
                          "reported_tool_count": count, "tools": tools})
        print("ff_id=%d %s: %d params, %d tools" % (fid, info["name"],
              len(info["parameters"]), len(tools)), file=sys.stderr)
    content = {"functions": functions}
    digest = hashlib.sha256(canon(content).encode("utf-8")).hexdigest()

    fetched_at = datetime.date.today().isoformat()
    if os.path.exists(a.out):
        with open(a.out, encoding="utf-8") as f:
            old = json.load(f)
        if old.get("content_sha256") == digest:
            fetched_at = old.get("fetched_at", fetched_at)
    snap = {"source": "NIST Computer Forensics Tool Catalog",
            "citation": CITATION, "licence": "LicenseRef-US-Government-Work",
            "fetched_at": fetched_at, "source_urls": sorted(urls),
            "content_sha256": digest,
            "hash_rule": "sha256 of json.dumps({'functions': ...}, sort_keys=True, "
                         "ensure_ascii=False, indent=1) + newline, UTF-8",
            "content": content}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    tmp = a.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(canon(snap))
    os.replace(tmp, a.out)
    print("%d functions, sha256 %s" % (len(functions), digest), file=sys.stderr)


if __name__ == "__main__":
    main()
