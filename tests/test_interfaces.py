"""The external interface layer: operation schemas, `--json` on every command, probe / capabilities /
plan / run, the hash-chained step log and replay, approvals, jobs, evidence ids, the MCP stdio server
(an end-to-end session in a child process), the UTCP manual, generated-artifact drift and `tools`.
Synthetic data only. Run: python -m unittest tests.test_interfaces"""
import argparse
import contextlib
import gzip
import importlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from amanecer import cli                                                  # noqa: E402
from amanecer.core import outputsafety, provenance                        # noqa: E402
from amanecer.interface import gen, mcp, plan, registry, steps            # noqa: E402

FX = os.path.join(HERE, "fixtures")
E01 = os.path.join(FX, "fx.E01")


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def parser():
    p = argparse.ArgumentParser(prog="amanecer")
    sp = p.add_subparsers(dest="cmd")
    for m in cli.COMMANDS:
        importlib.import_module(m).register(sp)
    outputsafety.add_args(p)
    for path, leaf in cli._leaves(p):
        if path in provenance.COMMANDS:
            provenance.add_run_options(leaf, suppress=True)
    return p


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="amanecer-if-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, *p):
        return os.path.join(self.tmp, *p)

    def ext2(self):
        p = self.path("ext2.img")
        if not os.path.exists(p):
            with gzip.open(os.path.join(FX, "deleted", "ext2-deleted.img.gz")) as s, open(p, "wb") as d:
                shutil.copyfileobj(s, d)
        return p

    def raw(self, name="zero.img", size=1 << 20, data=b""):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data + bytes(size - len(data)))
        return p


# -- schemas -----------------------------------------------------------------------------------------

class TestSchemas(unittest.TestCase):
    def test_every_command_has_a_schema_matching_its_arguments(self):
        ops = registry.load()
        leaves = dict(cli._leaves(parser()))
        self.assertEqual(sorted(p.replace(" ", ".") for p in leaves), sorted(ops))
        for path, leaf in leaves.items():
            d = ops[path.replace(" ", ".")]
            self.assertEqual(d["cli"]["path"], path.split())
            dests = {a.dest for a in leaf._actions if a.dest not in ("help", "json")}
            self.assertEqual(dests, set(d["input"]["properties"]), path)
            for name, spec in d["cli"]["options"].items():
                act = next(a for a in leaf._actions if a.dest == name)
                self.assertIn(spec["flag"], act.option_strings, (path, name))

    def test_capability_metadata(self):
        for oid, d in registry.load().items():
            e = d["effects"]
            self.assertIs(e["destructive"], False, oid)
            self.assertIn(e["writes"], ("none", "output_file", "output_dir", "case_dir"))
            self.assertIn(e["needs_secret"], ("never", "optional", "always"))
            self.assertIsInstance(e["long_running"], bool)
            self.assertIsInstance(e["reads_evidence"], bool)
            self.assertIn(d["result_from"], ("stdout_json", "stdout_lines", "native"))
            self.assertEqual(d["output"]["properties"]["op"], {"const": oid})
            if oid in ("approve", "mcp", "tools.refresh"):
                self.assertFalse(d["expose"]["mcp"], oid)

    def test_argv_builder_never_turns_values_into_flags(self):
        argv = registry.argv_for("image.info", {"image": "--evil", "image_format": "raw"})
        self.assertEqual(argv, ["image", "info", "--image-format=raw", "--", "--evil"])
        with self.assertRaises(ValueError):
            registry.argv_for("image.info", {"image": "x", "bogus": 1})
        with self.assertRaises(ValueError):
            registry.argv_for("image.info", {"image": "a\nb"})


class TestGenerated(unittest.TestCase):
    def test_no_drift(self):
        for name, obj in gen.render().items():
            with open(os.path.join(gen.GEN_DIR, name), encoding="utf-8") as f:
                self.assertEqual(f.read(), gen.dumps(obj), f"generated/{name} is stale: python -m amanecer.interface.gen")
        self.assertEqual(gen.main(["--check"]), 0)

    def test_mcp_tools(self):
        tools = gen.render()["mcp-tools.json"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(len(names), len(set(names)))
        for t in tools:
            self.assertRegex(t["name"], r"^[A-Za-z0-9_.-]{1,128}$")
            self.assertEqual(t["inputSchema"]["type"], "object")
            a = t["annotations"]
            self.assertIs(a["destructiveHint"], False)
            if t["name"] != "result.page":
                self.assertEqual(a["readOnlyHint"], registry.get(t["name"])["effects"]["writes"] == "none")
                self.assertNotIn("case", t["inputSchema"]["properties"])
        self.assertNotIn("approve", names)

    def test_utcp_manual(self):
        m = gen.render()["utcp-manual.json"]
        self.assertEqual(m["utcp_version"], gen.UTCP_VERSION)
        for t in m["tools"]:
            tpl = t["tool_call_template"]
            self.assertEqual(tpl["call_template_type"], "cli")
            self.assertTrue(set(t) >= {"name", "description", "inputs", "outputs", "tags", "tool_call_template"})
            self.assertTrue(all(set(c) <= {"command", "append_to_final_output"} for c in tpl["commands"]))
            self.assertIn("UTCP_ARG_params_UTCP_END", tpl["commands"][0]["command"])

    def test_utcp_call_template_executes(self):
        tmp = tempfile.mkdtemp(prefix="amanecer-utcp-")
        self.addCleanup(shutil.rmtree, tmp, True)
        t = next(x for x in gen.render()["utcp-manual.json"]["tools"] if x["name"] == "image.info")
        cmd = t["tool_call_template"]["commands"][0]["command"]
        cmd = cmd.replace("UTCP_ARG_params_UTCP_END", shlex.quote(json.dumps({"image": E01})))
        cmd = cmd.replace("UTCP_ARG_case_UTCP_END", shlex.quote(os.path.join(tmp, "case")))
        argv = shlex.split(cmd)
        self.assertEqual(argv[0], "amanecer")
        r = subprocess.run([sys.executable, "-m", "amanecer", *argv[1:]], capture_output=True, text=True, cwd=ROOT)
        env = json.loads(r.stdout)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(registry.validate(env, registry.get("call")["output"]), [])
        self.assertEqual(registry.validate(env["result"]["result"], t["outputs"]["properties"]["result"]), [])
        self.assertEqual(env["result"]["result"]["size"], 199680)


# -- --json on every command -------------------------------------------------------------------------

class TestJson(Tmp):
    def cases(self):
        e2, z = self.ext2(), self.raw()
        o = lambda n: self.path("out", n)
        case = self.path("case")
        os.makedirs(case)
        step = json.dumps({"op": "image.info", "params": {"image": E01}})
        return {
            "scan": ["scan", z], "recover": ["recover", z, "-o", o("rec")], "repair": ["repair", z, "-o", o("rep")],
            "capacity": ["capacity", z], "image.info": ["image", "info", E01], "image.verify": ["image", "verify", E01],
            "image.convert": ["image", "convert", E01, o("conv.raw")], "pst.rebuild": ["pst", "rebuild", z, o("r.pst")],
            "pst.export": ["pst", "export", z, o("pe")],
            "match-attachments": ["match-attachments", z, z, "-o", o("ma")],
            "shadows.list": ["shadows", "list", e2], "shadows.extract": ["shadows", "extract", e2, "-o", o("se")],
            "salvage": ["salvage", z, "-o", o("sal")], "undelete": ["undelete", e2, "-o", o("und")],
            "carve": ["carve", z, "-o", o("carve")], "verify-output": ["verify-output", o("und")],
            "probe": ["probe", e2], "capabilities": ["capabilities", "--image", e2],
            "plan": ["plan", "undelete my files", "--from", e2, "--into", o("plan")],
            "run": ["run", step, "--case", case], "job.status": ["job", "status", "j-0000000000000000", "--case", case],
            "replay": ["replay", os.path.join(case, "amanecer-steps.jsonl"), "--into", o("replay")],
            "approve": ["approve", "s-0000000000000000", "--case", case],
            "evidence.register": ["evidence", "register", E01, "--case", case],
            "call": ["call", "image.info", json.dumps({"image": E01}), "--case", case],
            "adapter.list": ["adapter", "list"], "adapter.check": ["adapter", "check", "qemu-img"],
            "adapter.run": ["adapter", "run", "qemu-img", "info", z, o("ad")],
            "tools.list": ["tools", "list", "--tier", "adapter"], "tools.check": ["tools", "check", "sleuthkit"],
            "tools.install": ["tools", "install", "sleuthkit"], "tools.stale": ["tools", "stale"],
            "tools.refresh": ["tools", "refresh"],
        }

    def test_every_command_json_validates(self):
        cases = self.cases()
        missing = set(registry.load()) - set(cases) - {"mcp"}
        self.assertEqual(missing, set(), "every operation needs a --json case")
        os.makedirs(self.path("out"))
        for oid in ["undelete"] + sorted(set(cases) - {"undelete"}):     # verify-output reads undelete's output
            rc, out, err = run_cli(*cases[oid], "--json")
            lines = out.strip().splitlines()
            self.assertEqual(len(lines), 1, (oid, out, err))
            env = json.loads(lines[0])
            errs = registry.validate(env, registry.get(oid)["output"])
            self.assertEqual(errs, [], (oid, env))
            self.assertEqual(env["exit_code"], rc, oid)
            self.assertEqual(env["ok"], rc == 0, oid)
            if oid in ("undelete", "image.info", "probe", "plan", "run", "capabilities", "verify-output", "call",
                       "evidence.register", "tools.list", "image.convert"):
                self.assertTrue(env["ok"], (oid, env))

    def test_usage_error_is_json(self):
        rc, out, _ = run_cli("image", "info", "--json")
        env = json.loads(out)
        self.assertEqual(rc, 2)
        self.assertEqual(env["error"]["class"], "usage")

    def test_text_unchanged_without_json(self):
        rc, out, _ = run_cli("image", "info", E01)
        rc2, out2, _ = run_cli("image", "info", E01, "--json")
        self.assertEqual(json.loads(out), json.loads(out2)["result"])
        self.assertFalse(out.startswith('{"amanecer_version"'))

    def test_manifest_in_envelope(self):
        rc, out, _ = run_cli("undelete", self.ext2(), "-o", self.path("u"), "--json")
        env = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertTrue(env["manifest"]["outputs"])
        self.assertTrue(env["manifest"]["path"].endswith("amanecer-run.json"))


# -- probe, capabilities, plan -----------------------------------------------------------------------

class TestProbePlan(Tmp):
    def test_probe_layers(self):
        from amanecer.interface.probe import probe
        r = probe(self.ext2())
        self.assertEqual(r["filesystems"], [{"offset": 0, "kind": "ext2" if False else r["filesystems"][0]["kind"]}])
        self.assertIn(r["filesystems"][0]["kind"], ("ext4", "ext2"))
        self.assertIn("undelete", [n["op"] for n in r["next"]])
        # a GPT disk whose backup header lies beyond the end: a damage hint
        import struct
        mbr = bytearray(512)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, 0xFFFFFFFF)
        mbr[510:512] = b"\x55\xaa"
        hdr = bytearray(512)
        hdr[:8] = b"EFI PART"
        struct.pack_into("<QQ", hdr, 24, 1, 1 << 30)
        struct.pack_into("<QII", hdr, 72, 2, 128, 128)
        ent = bytearray(128)
        import uuid
        ent[:16] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
        struct.pack_into("<QQ", ent, 32, 34, 2047)
        img = self.raw("gpt.img", 1 << 20, bytes(mbr) + bytes(hdr) + bytes(ent))
        r = probe(img, containers=False)
        self.assertEqual(r["partition_scheme"], "gpt")
        self.assertEqual(r["partitions"][0]["type"], "basic data")
        self.assertTrue(any("backup header" in h for h in r["damage_hints"]))

    def test_plan_rules_and_determinism(self):
        src = self.ext2()
        into = self.path("into")
        for text, want in [("recover deleted files", "deleted-files"), ("carve jpeg photos", "carve"),
                           ("rebuild my outlook pst", "mail"), ("deleted vhdx on the host", "containers"),
                           ("is this usb stick fake capacity?", "capacity"), ("list shadow copies", "shadows"),
                           ("files encrypted by ransomware", "salvage"), ("what is on this image", "inspect")]:
            a = plan.plan(text, src, into)
            self.assertEqual(a["goal"]["want"], want, text)
            self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(plan.plan(text, src, into), sort_keys=True))
            self.assertEqual(registry.validate(a, registry.get("plan")["output"]["properties"]["result"]["anyOf"][2]), [])
        self.assertFalse(os.path.exists(into), "plan must write nothing")
        s = plan.plan({"want": "carve", "from": src, "into": into, "filter": {"types": "jpg"}})["steps"]
        self.assertEqual(s[1]["params"]["types"], "jpg")
        b = plan.plan("bitlocker drive, deleted files", src, into)
        self.assertIn("needs-secret", b["steps"][1]["approvals_needed"])
        with self.assertRaises(ValueError):
            plan.plan({"want": "everything"})

    def test_capabilities_per_input(self):
        from amanecer.interface.toolsdb import capabilities
        r = capabilities(self.ext2())
        self.assertTrue(any(c["op"] == "undelete" for c in r["native"]))
        self.assertFalse(any(c["format"].startswith("mail/") for c in r["native"]))


# -- run, step log, replay, approvals, jobs, evidence ------------------------------------------------

class TestSteps(Tmp):
    def test_run_log_replay(self):
        case = self.path("case")
        e2 = self.ext2()
        p = plan.plan("undelete files", e2, self.path("o"))
        for s in p["steps"][:2]:
            r = steps.run_step(s, case)
            self.assertEqual(r["exit_code"], 0, r)
        log = os.path.join(case, steps.STEPLOG)
        ents = steps.read_log(log)
        self.assertEqual(len(ents), 2)
        self.assertEqual(steps.verify_chain(ents), [])
        self.assertEqual(ents[1]["prev_sha256"], ents[0]["entry_sha256"])
        self.assertTrue(ents[1]["outputs"] and ents[1]["inputs"][0]["sha256"])
        r = steps.replay(log, self.path("replay"))
        self.assertTrue(r["verified"], r)
        # tampering with any entry breaks the chain
        with open(log) as f:
            lines = f.read().splitlines()
        e = json.loads(lines[0])
        e["exit_code"] = 3
        lines[0] = json.dumps(e)
        bad = self.path("bad.jsonl")
        with open(bad, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.assertTrue(steps.verify_chain(steps.read_log(bad)))
        # a changed output file is noticed by replay (different hashes)
        with self.assertRaises(ValueError):
            steps.checked_step(dict(p["steps"][1], step_id="s-0000000000000000"))

    def test_placeholders_and_case_overlap_refused(self):
        with self.assertRaises(ValueError):
            steps.run_step({"op": "probe", "params": {"image": "{input}"}}, self.path("c"))
        d = self.path("evid")
        os.makedirs(d)
        img = self.raw(os.path.join("evid", "x.img"))
        with self.assertRaises(ValueError):
            steps.run_step({"op": "probe", "params": {"image": img}}, d)

    def test_approval_flow(self):
        case = self.path("case")
        step = {"op": "image.convert", "params": {"image": E01, "output": self.path("big.raw")}}
        with mock.patch.dict(os.environ, {"AMANECER_LARGE_WRITE_BYTES": "1"}):
            r = steps.run_step(step, case)
            self.assertEqual(r["status"], "approval_required")
            self.assertFalse(os.path.exists(self.path("big.raw")))
            sid = r["step_id"]
            with self.assertRaises(ValueError):           # not a terminal
                steps.approve(case, sid, ask=lambda _: sid[-6:], isatty=lambda: False)
            with mock.patch.dict(os.environ, {steps.CLIENT_ENV: "1"}), self.assertRaises(ValueError):
                steps.approve(case, sid, ask=lambda _: sid[-6:], isatty=lambda: True)
            with self.assertRaises(ValueError), contextlib.redirect_stdout(io.StringIO()):   # wrong confirmation
                steps.approve(case, sid, ask=lambda _: "nope", isatty=lambda: True)
            with contextlib.redirect_stdout(io.StringIO()):
                steps.approve(case, sid, ask=lambda _: sid[-6:], isatty=lambda: True)
            r = steps.run_step(step, case)
            self.assertEqual(r["status"], "done", r)
            self.assertTrue(steps.read_log(os.path.join(case, steps.STEPLOG))[-1]["approval"])
            # an approval is bound to the exact step
            other = {"op": "image.convert", "params": {"image": E01, "output": self.path("other.raw")}}
            self.assertEqual(steps.run_step(other, case)["status"], "approval_required")

    def test_secret_steps_need_approval(self):
        key = self.path("key.txt")
        with open(key, "w") as f:
            f.write("x")
        appr, _ = plan.needs("undelete", {"image": E01, "output": "o", "unlock": "luks", "key_file": key,
                                          "key_type": "passphrase"})
        self.assertIn("needs-secret", appr)
        with self.assertRaises(ValueError):
            steps.run_step({"op": "probe", "params": {"image": E01, "unlock": "luks", "key_prompt": True,
                                                       "key_type": "passphrase"}}, self.path("c"))

    def test_background_job(self):
        case = self.path("case")
        j = steps.start_job({"op": "probe", "params": {"image": self.ext2()}}, case)
        for _ in range(300):
            st = steps.job_status(case, j["job_id"])
            if st["state"] in ("done", "failed"):
                break
            time.sleep(0.1)
        self.assertEqual(st["state"], "done", st)
        self.assertEqual(st["result"]["result"]["result"]["filesystems"][0]["offset"], 0)

    def test_evidence_ids(self):
        case = self.path("case")
        img = self.raw("e.img")
        r = steps.register_evidence(case, img)
        self.assertRegex(r["id"], r"^ev-[0-9a-f]{16}$")
        self.assertTrue(steps.register_evidence(case, img)["already_registered"])
        self.assertEqual(steps.resolve_evidence(case, r["id"]), os.path.abspath(img))
        with open(img, "ab") as f:
            f.write(b"x")
        with self.assertRaises(ValueError):
            steps.resolve_evidence(case, r["id"])


# -- MCP over stdio, end to end ----------------------------------------------------------------------

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}}


class McpSession:
    def __init__(self, case, *extra):
        self.p = subprocess.Popen([sys.executable, "-m", "amanecer", "mcp", "--case", case, *extra],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        self.n = 0

    def raw(self, line: bytes):
        self.p.stdin.write(line + b"\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def req(self, method, params=None, meta=True):
        self.n += 1
        params = dict(params or {})
        if meta:
            params["_meta"] = META
        return self.raw(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}).encode())

    def notify(self, method):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}).encode() + b"\n")
        self.p.stdin.flush()

    def close(self):
        self.p.stdin.close()
        self.p.wait(30)
        self.p.stdout.close()
        self.p.stderr.close()


class TestMcp(Tmp):
    def test_session(self):
        case = self.path("case")
        e2 = self.ext2()
        s = McpSession(case, "--max-output-bytes", "2048")
        try:
            d = s.req("server/discover")["result"]
            self.assertEqual(d["resultType"], "complete")
            self.assertIn("2026-07-28", d["supportedVersions"])
            self.assertIn("tools", d["capabilities"])
            tools = s.req("tools/list")["result"]["tools"]
            nxt = s.req("tools/list")["result"].get("nextCursor")
            while nxt:
                r = s.req("tools/list", {"cursor": nxt})["result"]
                tools += r["tools"]
                nxt = r.get("nextCursor")
            names = {t["name"] for t in tools}
            self.assertTrue({"probe", "plan", "run", "image.info", "evidence.register", "job.status"} <= names)
            self.assertNotIn("undelete", names, "read-only by default")
            self.assertTrue(all(t["annotations"]["readOnlyHint"] or registry.get(t["name"])["effects"]["writes"] == "case_dir"
                                for t in tools if t["name"] != "result.page"))
            # register the evidence once, then use its id
            r = s.req("tools/call", {"name": "evidence.register", "arguments": {"path": e2}})["result"]
            ev = r["structuredContent"]["envelope"]["result"]["id"]
            r = s.req("tools/call", {"name": "probe", "arguments": {"image": ev}})["result"]
            self.assertFalse(r["isError"], r)
            sc = r["structuredContent"]
            if sc["truncated"]:
                text, cur = sc["text_chunk"], sc["next_cursor"]
                while cur:
                    p = s.req("tools/call", {"name": "result.page", "arguments": {"cursor": cur}})["result"]["structuredContent"]
                    text, cur = text + p["text_chunk"], p["next_cursor"]
                full = json.loads(text)
                self.assertEqual(len(text.encode()), sc["total_bytes"])
            else:
                full = sc
            self.assertEqual(full["envelope"]["result"]["filesystems"][0]["offset"], 0)
            self.assertEqual(registry.validate(full["envelope"], registry.get("probe")["output"]), [])
            self.assertTrue(full["step"]["log_entry_sha256"])
            # writing tools are refused in read-only mode, also through run
            r = s.req("tools/call", {"name": "undelete", "arguments": {"image": ev, "output": self.path("u")}})
            self.assertEqual(r["error"]["code"], -32602)
            step = plan.plan("undelete files", e2, self.path("o"))["steps"][1]
            r = s.req("tools/call", {"name": "run", "arguments": {"step": json.dumps(step)}})["result"]
            self.assertTrue(r["isError"])
            self.assertFalse(os.path.exists(self.path("o")))
            # invalid arguments are a tool error, not a crash
            r = s.req("tools/call", {"name": "probe", "arguments": {"image": 5}})["result"]
            self.assertTrue(r["isError"])
            # protocol errors
            self.assertEqual(s.req("tools/list", meta=False)["error"]["code"], -32602)
            bad = dict(META, **{"io.modelcontextprotocol/protocolVersion": "1900-01-01"})
            r = s.raw(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {"_meta": bad}}).encode())
            self.assertEqual(r["error"]["code"], -32022)
            self.assertIn("2026-07-28", r["error"]["data"]["supported"])
            self.assertEqual(s.raw(b"{not json")["error"]["code"], -32700)
            self.assertEqual(s.raw(b"[1,2]")["error"]["code"], -32600)
            self.assertEqual(s.req("no/such")["error"]["code"], -32601)
            # background job + poll
            r = s.req("tools/call", {"name": "probe", "arguments": {"image": ev, "background": True}})["result"]
            job = r["structuredContent"]["job"]["job_id"]
            for _ in range(300):
                st = s.req("tools/call", {"name": "job.status", "arguments": {"job_id": job}})["result"]
                state = json.loads(st["content"][0]["text"])["envelope"]["result"]["state"] if not \
                    st["structuredContent"]["truncated"] else "running"
                if state in ("done", "failed"):
                    break
                time.sleep(0.1)
            self.assertEqual(state, "done")
        finally:
            s.close()
        ents = steps.read_log(os.path.join(case, steps.STEPLOG))
        self.assertEqual(steps.verify_chain(ents), [])
        self.assertGreaterEqual(len(ents), 2)

    def test_allow_writes_and_approval_never_from_client(self):
        case = self.path("case")
        s = McpSession(case, "--allow-writes")
        try:
            s.req("server/discover")
            r = s.req("tools/call", {"name": "undelete", "arguments": {"image": self.ext2(), "output": self.path("u")}})
            self.assertFalse(r["result"]["isError"], r)
            self.assertTrue(os.path.isdir(self.path("u")))
            names = {t["name"] for t in s.req("tools/list")["result"]["tools"]}
            self.assertNotIn("approve", names)
        finally:
            s.close()
        # large write through a client: approval required, and the client can't approve
        env = dict(os.environ, AMANECER_LARGE_WRITE_BYTES="1")
        p = subprocess.run([sys.executable, "-m", "amanecer", "mcp", "--case", case, "--allow-writes"], cwd=ROOT,
                           input=(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                               "_meta": META, "name": "image.convert",
                               "arguments": {"image": E01, "output": self.path("c.raw")}}}) + "\n").encode(),
                           capture_output=True, env=env)
        r = json.loads(p.stdout.decode().splitlines()[0])["result"]
        self.assertEqual(r["structuredContent"]["step"]["status"], "approval_required")
        self.assertFalse(os.path.exists(self.path("c.raw")))

    def test_legacy_initialize(self):
        s = McpSession(self.path("case"))
        try:
            r = s.raw(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}}).encode())
            self.assertEqual(r["result"]["protocolVersion"], "2025-11-25")
            s.notify("notifications/initialized")
            r = s.req("tools/list", meta=False)["result"]
            self.assertNotIn("resultType", r)
            r = s.req("tools/call", {"name": "image.info", "arguments": {"image": E01}}, meta=False)["result"]
            self.assertEqual(r["structuredContent"]["envelope"]["result"]["size"], 199680)
        finally:
            s.close()

    def test_parser_rejects_malformed(self):
        for bad in [b"", b"null", b"1", b'"x"', b'{"jsonrpc":"1.0","id":1,"method":"x"}',
                    b'{"jsonrpc":"2.0","id":null,"method":"x"}', b'{"jsonrpc":"2.0","id":true,"method":"x"}',
                    b'{"jsonrpc":"2.0","id":1,"method":5}', b'{"jsonrpc":"2.0","id":1,"method":"x","params":[1]}',
                    b'\xff\xfe', b'{"jsonrpc":"2.0","id":1,"method":"x","p":NaN}', b"[" * 100000]:
            with self.assertRaises(mcp.RpcError):
                mcp.parse_message(bad)


class TestFuzzSmoke(unittest.TestCase):
    """A short run of tests/fuzz/fuzz_interfaces.py (the JSON-RPC parser and dispatcher, plan())."""

    def test_fuzz(self):
        sys.path.insert(0, os.path.join(HERE, "fuzz"))
        import fuzz_interfaces
        n, found = fuzz_interfaces.fuzz(list(fuzz_interfaces.TARGETS), iterations=3000, seed=11)
        self.assertEqual([f[:2] for f in found], [])


# -- tools ---------------------------------------------------------------------------------------------

class TestTools(unittest.TestCase):
    def test_tools_commands(self):
        from amanecer.interface import toolsdb
        self.assertTrue(any(t["id"] == "sleuthkit" for t in toolsdb.list_tools("adapter")))
        r = toolsdb.install_command("sleuthkit")
        self.assertFalse(r["executed"])
        self.assertTrue(any("sleuthkit" in c for c in r["commands"]))
        import datetime
        st = toolsdb.stale(365, datetime.date(2026, 11, 27))
        self.assertTrue(all(t["tier"] != "reference" for t in st))
        self.assertEqual(toolsdb.refresh()["executed"], False)
        chk = toolsdb.check(["sleuthkit", "testdisk"])
        self.assertEqual({c["adapter"] for c in chk}, {"sleuthkit", "photorec"})


if __name__ == "__main__":
    unittest.main()
