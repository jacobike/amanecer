"""Capability catalogue checks (no network). Run: python -m unittest tests.test_catalogue

Reads catalogue/sources/nist/snapshot.json, catalogue/coverage/nist.yaml and
catalogue/tools/*.yaml, and checks:
  * the snapshot's content hash is correct and matches the hash the coverage
    mapping was reviewed against (a changed snapshot forces a review);
  * every NIST function is mapped, and mapped parameter names/values exist;
  * every mapping points at an existing command, test and tool entry;
  * every tool entry validates against catalogue/schema/tool.schema.json.
Skipped when the catalogue is not present (e.g. tests copied out of the tree).
"""
import ast
import datetime
import glob
import hashlib
import json
import os
import re
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAT = os.path.join(ROOT, "catalogue")
HAVE = os.path.isdir(CAT) and os.path.isdir(os.path.join(ROOT, "amanecer"))


def load_yamlish(path):
    """Catalogue YAML is JSON-compatible flow style after '#' comment lines."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        import yaml  # optional cross-check
    except ImportError:
        yaml = None
    data = json.loads("".join(l for l in text.splitlines(True) if not l.startswith("#")))
    if yaml is not None:
        assert yaml.safe_load(text) == data, path
    return data


def validate(inst, schema, path="$"):
    """Small JSON Schema subset: type, enum, required, properties,
    additionalProperties, pattern, items, format (date, date-time, uri)."""
    errs = []
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        py = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}
        ok = any(isinstance(inst, py[x]) and not (x == "integer" and isinstance(inst, bool)) for x in types)
        if not ok:
            return ["%s: expected %s" % (path, t)]
    if "enum" in schema and inst not in schema["enum"]:
        errs.append("%s: %r not in %s" % (path, inst, schema["enum"]))
    if isinstance(inst, str):
        if "pattern" in schema and not re.search(schema["pattern"], inst):
            errs.append("%s: %r !~ %s" % (path, inst, schema["pattern"]))
        fmt = schema.get("format")
        try:
            if fmt == "date":
                datetime.date.fromisoformat(inst)
            elif fmt == "date-time":
                datetime.datetime.fromisoformat(inst.replace("Z", "+00:00"))
            elif fmt == "uri":
                u = urllib.parse.urlparse(inst)
                assert u.scheme and u.netloc and " " not in inst
        except (ValueError, AssertionError):
            errs.append("%s: %r is not a %s" % (path, inst, fmt))
    if isinstance(inst, dict):
        for r in schema.get("required", []):
            if r not in inst:
                errs.append("%s: missing %s" % (path, r))
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in inst.items():
            if k in props:
                errs += validate(v, props[k], path + "." + k)
            elif extra is False:
                errs.append("%s: unexpected %s" % (path, k))
            elif isinstance(extra, dict):
                errs += validate(v, extra, path + "." + k)
    if isinstance(inst, list) and "items" in schema:
        for i, v in enumerate(inst):
            errs += validate(v, schema["items"], "%s[%d]" % (path, i))
    return errs


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def cli_commands():
    names = set()
    for p in glob.glob(os.path.join(ROOT, "amanecer", "**", "*.py"), recursive=True):
        src = read(p)
        names.update(re.findall(r"add_parser\(\s*\"([a-z][a-z0-9-]*)\"", src))
        # subcommands registered in a loop: for name, h in (("info", ...), ...)
        for block in re.findall(r"for name, h in \((.*?)\):", src, re.S):
            names.update(re.findall(r"\(\"([a-z][a-z0-9-]*)\",", block))
    return names


def ref_exists(ref):
    path, _, rest = ref.partition("::")
    full = os.path.join(ROOT, path)
    if not os.path.exists(full):
        return False
    parts = rest.split("::") if rest else []
    node = ast.parse(read(full))
    for name in parts:
        found = [n for n in getattr(node, "body", []) if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name == name]
        if not found:
            return False
        node = found[0]
    return True


@unittest.skipUnless(HAVE, "catalogue not present")
class TestCatalogue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(CAT, "sources", "nist", "snapshot.json"), encoding="utf-8") as f:
            cls.snap = json.load(f)
        cls.cov = load_yamlish(os.path.join(CAT, "coverage", "nist.yaml"))
        with open(os.path.join(CAT, "schema", "tool.schema.json"), encoding="utf-8") as f:
            cls.schema = json.load(f)
        cls.tools = {}
        for p in sorted(glob.glob(os.path.join(CAT, "tools", "*.yaml"))):
            cls.tools[os.path.basename(p)[:-5]] = load_yamlish(p)

    def test_snapshot_hash(self):
        content = json.dumps(self.snap["content"], sort_keys=True, ensure_ascii=False, indent=1) + "\n"
        self.assertEqual(hashlib.sha256(content.encode("utf-8")).hexdigest(), self.snap["content_sha256"])
        self.assertIn("US Government", self.snap["citation"])
        self.assertTrue(self.snap["source_urls"])

    def test_snapshot_reviewed(self):
        self.assertEqual(self.cov["snapshot_sha256"], self.snap["content_sha256"],
                         "NIST snapshot changed: review catalogue/coverage/nist.yaml and update snapshot_sha256")

    def test_every_function_mapped(self):
        snapf = {f["ff_id"]: f for f in self.snap["content"]["functions"]}
        mapped = {m["ff_id"]: m for m in self.cov["functions"]}
        self.assertEqual(sorted(set(snapf) - set(mapped)), [], "unmapped NIST functions")
        self.assertEqual(sorted(set(mapped) - set(snapf)), [], "mapping names functions not in the snapshot")
        self.assertEqual(len(mapped), len(self.cov["functions"]), "duplicate ff_id")
        for fid, m in mapped.items():
            self.assertEqual(m["name"], snapf[fid]["name"], fid)
            params = {p["name"]: {v["label"] for v in p["values"]} for p in snapf[fid]["parameters"]}
            for pname, vals in m.get("parameters", {}).items():
                self.assertIn(pname, params, (fid, pname))
                for v in vals:
                    self.assertTrue(v == "default" or v in params[pname], (fid, pname, v))
                if "default" not in vals:
                    self.assertEqual(sorted(params[pname] - set(vals)), [], ("unmapped values", fid, pname))

    def _check_entry(self, e, where, commands):
        st = e["status"]
        self.assertIn(st, ("amanecer", "adapter", "reference", "out_of_scope"), where)
        if st == "amanecer":
            self.assertTrue(e["commands"] and e["tests"], where)
            for c in e["commands"]:
                for word in c.split():
                    self.assertIn(word, commands, (where, c))
            for t in e["tests"]:
                self.assertTrue(ref_exists(t), (where, t))
            for a in e.get("adapters", []):
                self.assertEqual(self.tools.get(a, {}).get("tier"), "adapter", (where, a))
        elif st == "adapter":
            self.assertTrue(e["tools"], where)
            for t in e["tools"]:
                self.assertIn(t, self.tools, (where, t))
                self.assertEqual(self.tools[t]["tier"], "adapter", (where, t))
                self.assertIn("adapter", self.tools[t], (where, t))
                self.assertNotEqual(self.tools[t]["licence"]["spdx"], "NOASSERTION", (where, t))
        elif st == "reference":
            # closed-only, verified: evidence of the open-source search is required
            ev = e.get("evidence") or {}
            self.assertTrue(ev.get("checked_at") and ev.get("conclusion") and ev.get("searches"),
                            (where, "reference needs evidence that no maintained OSS tool exists"))
            self.assertTrue(e["tools"], where)
            for t in e["tools"]:
                self.assertIn(t, self.tools, (where, t))
                self.assertTrue(self.tools[t].get("closed"), (where, t, "reference tools must be closed"))
        else:
            self.assertTrue(e.get("reason"), where)
        for t in e.get("reference", []):
            self.assertTrue(self.tools.get(t, {}).get("closed"), (where, t))

    def test_mapping_entries_validate(self):
        with open(os.path.join(CAT, "schema", "coverage.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        for m in self.cov["functions"]:
            self.assertEqual(validate(m, schema), [], m["ff_id"])
            for pname, vals in m.get("parameters", {}).items():
                for v, e in vals.items():
                    self.assertEqual(validate(e, schema), [], (m["ff_id"], pname, v))

    def test_mapping_targets_exist(self):
        commands = cli_commands()
        self.assertIn("undelete", commands)
        for m in self.cov["functions"]:
            self._check_entry(m, m["ff_id"], commands)
            for pname, vals in m.get("parameters", {}).items():
                for v, e in vals.items():
                    self._check_entry(e, (m["ff_id"], pname, v), commands)

    def test_tool_entries_validate(self):
        self.assertGreater(len(self.tools), 50)
        for tid, e in self.tools.items():
            errs = validate(e, self.schema)
            self.assertEqual(errs, [], tid)
            self.assertEqual(e["id"], tid)
            if e["tier"] == "adapter":
                self.assertIn("adapter", e, tid)
            for p in e.get("provenance", []):
                self.assertTrue(p["licence"], tid)

    def test_enrichment_refers_to_entries(self):
        p = os.path.join(CAT, "generated", "enrichment.json")
        if not os.path.exists(p):
            self.skipTest("no enrichment file")
        with open(p, encoding="utf-8") as f:
            doc = json.load(f)
        for tid in doc["tools"]:
            self.assertIn(tid, self.tools)

    def test_coverage_report_current(self):
        import subprocess, sys
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "catalogue", "coverage_report.py"), "--check"])
        self.assertEqual(r.returncode, 0, "research/nist-coverage.md is stale: run tools/catalogue/coverage_report.py")


if __name__ == "__main__":
    unittest.main()
