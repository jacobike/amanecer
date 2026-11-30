"""Check standalone attachment recovery against Python and benchmark equivalent commands."""
from __future__ import annotations

import argparse
import csv
from io import StringIO
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "gen")]
import pstgen
from amanecer.mail.pst.layout import LAYOUTS


def save(root, path, body):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(body)


def fixtures(root):
    rng = random.Random(3750)
    data = rng.randbytes(8192)
    save(root, "export/Inbox/000001/att00 Qüarterly.txt", data)
    save(root, "export/Inbox/000002/att00 Qüarterly.txt", data)
    save(root, "export/Inbox/000001/att01 shared, \"é\".txt", b"A" * 5000)
    save(root, "export/Inbox/000002/att00 shared, \"é\".txt", b"B" * 5000)
    save(root, "export/Inbox/000001/att02 Wrong_size.txt", b"a" * 330)
    save(root, "export/Inbox/000001/attachments-ignore.txt", b"x" * 700)
    save(root, "pff/Inbox/message/Attachments/1_résumé.txt", b"not encrypted" * 555)
    save(root, "plain/alt.bin", b"P" * 900)
    save(root, "encrypted/share/Qüarterly.txt.locked", b"x" * 4096 + data[4096:] + bytes(32))
    save(root, "encrypted/share/Qüarterly.txt.wrapped", data + bytes(32))
    save(root, "encrypted/share/shared, \"é\".txt.locked", b"?" * 5032)
    save(root, "encrypted/gibberish.bin.locked", b"?" * 932)
    save(root, "encrypted/Wrong_size.txt.locked", b"?" * 312)
    save(root, "encrypted/résumé.txt.ID.suffix", b"?" * (len(b"not encrypted" * 555) + 32))
    save(root, "encrypted/nope", b"?" * 10)
    save(root, "encrypted/ignore.locked", b"?" * 732)
    save(root, "size-att/a", b"a" * 1000)
    save(root, "size-att/b", b"b" * 2000)
    save(root, "size-att/c", b"c" * 3500)
    for name, size in [("x", 1100), ("y", 2100), ("z", 3600)]:
        save(root, f"size-enc/{name}", bytes(size))
    save(root, "tie-att/sample1/att00 tie", b"a" * 5001)
    save(root, "tie-att/sample2/att00 tie", b"a" * 4998)
    save(root, "tie-enc/tie.locked", b"?" * 5120)
    save(root, "bad-source.pst", b"?" * 4096)
    (root / "empty").mkdir()
    if os.name == "posix":
        (root / "encrypted" / "symlink.locked").symlink_to(root / "encrypted" / "share" / "Qüarterly.txt.locked")
    for page in ("512", "4k"):
        archive = root / f"{page}.ost"
        writer = pstgen.Writer(LAYOUTS[page], 2, "all" if page == "4k" else False, seed=11)
        inbox = writer.folder("a café")
        embedded = dict(subject="inner", body="", sender=("name", "mail@example.org"),
                        recipients=[], attachments=[("session.bin", b"S" * 1024)],
                        when=133400000000000000)
        writer.message(inbox, "actualité", "outer",
                       attachments=[("file.bin", data), ("../evidence.txt", b"T" * 5100),
                                    ("C:\\x", b"X" * 1234)], embedded=embedded)
        writer.write(str(archive))
    save(root, "pst-enc/file.bin.locked", b"?" * (len(data) + 32))
    save(root, "pst-enc/session.bin.locked", b"?" * (1024 + 32))
    save(root, "pst-enc/random.locked", b"?" * (5100 + 32))
    save(root, "pst-enc/another.locked", b"?" * (1234 + 32))


def run(root, binary, engine, inputs, extra=(), status=0, output="out"):
    reference = [sys.executable, "-m", "amanecer"]
    launcher = reference if engine == "python" else [str(binary)]
    cmd = [*launcher, "match-attachments", *inputs, "-o", output, "--json", *extra]
    env = dict(os.environ, PYTHONPATH=str(ROOT), AMANECER_IMPL="python", AMANECER_NATIVE="0")
    start = time.perf_counter()
    proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    assert proc.returncode == status, (engine, inputs, extra, proc.stdout, proc.stderr)
    reply = json.loads(proc.stdout)
    assert reply.pop("amanecer_version")
    assert reply["exit_code"] == status and reply["ok"] == (status == 0)
    out = root / output
    if reply["manifest"] is None:
        return elapsed, (reply, None, proc.stderr, {})
    manifest = Path(reply["manifest"]["path"])
    summary = manifest.with_suffix(".txt")
    doc = json.loads(manifest.read_bytes())
    assert reply["manifest"]["deterministic_sha256"] == doc["deterministic_sha256"]
    deterministic = doc["deterministic"]
    deterministic.pop("software")
    reply["manifest"]["deterministic_sha256"] = None
    files = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*")
             if p.is_file() and p not in (manifest, summary)}
    if status == 0:
        check = subprocess.run([str(binary), "verify-output", str(manifest), "--json"],
                               check=True, capture_output=True, timeout=120)
        assert json.loads(check.stdout)["result"]["verified"]
        if os.name == "posix":
            for path in (manifest, *[out / p for p in files]):
                assert path.stat().st_mode & 0o777 == (0o444 if "--read-only-outputs" in extra else 0o644)
    if out.is_dir() and status == 0:
        shutil.rmtree(out)
    manifest.unlink(missing_ok=True)
    summary.unlink(missing_ok=True)
    return elapsed, (reply, deterministic, proc.stderr, files)


def compare(a, b, label):
    for key, av, bv in zip(("envelope", "manifest", "stderr", "files"), a, b):
        if key == "manifest" and av is not None and bv is not None:
            for k in av.keys() | bv.keys():
                assert av.get(k) == bv.get(k), (label, "manifest", k, av.get(k), bv.get(k))
        elif key == "files":
            assert av.keys() == bv.keys(), (label, av.keys(), bv.keys())
            for k in av:
                assert av[k] == bv[k], (label, "file", k)
        else:
            assert av == bv, (label, key, av, bv)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-attachments-") as name:
        root = Path(name).resolve()
        fixtures(root)
        ordinary = ("encrypted", "export", "pff", "plain")
        for inputs, extra, status in (
            (ordinary, ("--strip=.ID.suffix",), 0),
            (ordinary, ("--trailer", "32", "--max-candidates", "-1", "--extra-hashes", "--log=out-manifest.json",
                        "--read-only-outputs", "--no-hash-inputs", "--no-run-summary"), 0),
            (("size-enc", "size-att"), (), 0),
            (("tie-enc", "tie-att"), (), 0),
            (("empty", "plain"), ("--trailer=32",), 0),
            (("empty", "plain"), ("--log=failed.json",), 2),
            (("encrypted", "bad-source.pst"), ("--log=failed.json",), 2),
            (("encrypted", "plain"), ("--strict", "--log=failed.json"), 2),
            (("pst-enc", "512.ost"), ("--trailer=32",), 0),
            (("pst-enc", "4k.ost"), ("--trailer=32",), 0),
        ):
            _, python = run(root, binary, "python", inputs, extra, status)
            _, rust = run(root, binary, "rust", inputs, extra, status)
            compare(python, rust, (inputs, extra))
            if inputs == ordinary and not extra[0].startswith("--trailer"):
                rows = list(csv.DictReader(StringIO(rust[3]["match-report.csv"].decode())))
                assert {row["confidence"] for row in rows} == {"name+size", "size-only",
                    "name only, size differs", "no match", "multiple candidates (name+size)"}
                assert any(row["same_4k_chunks"] == "1/2" for row in rows)
                assert "restored/share/Qüarterly (2).txt" in rust[3]
            if inputs[0] == "pst-enc":
                rows = list(csv.DictReader(StringIO(rust[3]["match-report.csv"].decode())))
                assert any("actualité > inner" in row["sources"] for row in rows)
                assert "size-only/.._evidence.txt" in rust[3]
                assert "size-only/C__x" in rust[3]
        _, python = run(root, binary, "python", ordinary, (), 2, "encrypted/overlap")
        _, rust = run(root, binary, "rust", ordinary, (), 2, "encrypted/overlap")
        compare(python, rust, "overlap")
        assert not (root / "encrypted" / "overlap").exists()
        save(root, "busy/keep", b"existing")
        _, python = run(root, binary, "python", ordinary, (), 2, "busy")
        _, rust = run(root, binary, "rust", ordinary, (), 2, "busy")
        compare(python, rust, "non-empty output")
        assert (root / "busy" / "keep").read_bytes() == b"existing"
        _, python = run(root, binary, "python", ordinary, (), 2, "busy/keep")
        _, rust = run(root, binary, "rust", ordinary, (), 2, "busy/keep")
        compare(python, rust, "non-directory output")
        print("Attachment matches, restored bytes, CSV, refusals and manifests match Python.")
        if not args.repeats:
            return
        benchmark = root / "benchmark.ost"
        pstgen.sample(str(benchmark), "4k", 2, "all", messages=160, seed=9)
        from amanecer.mail.pst import reader
        pst = reader.Pst(str(benchmark))
        count = 0
        for nid in pst.message_nids():
            for a in pst.message(nid)["attachments"]:
                if a["data"] is not None:
                    save(root, f"benchmark-enc/{a['name']}.locked", a["data"] + bytes(128))
                    count += 1
        pst.close()
        workload = ("benchmark-enc", "benchmark.ost")
        _, want = run(root, binary, "python", workload)
        measurements = {"python": [], "rust": []}
        for i in range(args.repeats):
            for engine in measurements if i % 2 == 0 else reversed(measurements):
                elapsed, got = run(root, binary, engine, workload)
                compare(want, got, engine)
                measurements[engine].append(round(elapsed, 4))
        medians = {k: statistics.median(v) for k, v in measurements.items()}
        print("attachment match medians", medians, "ms")
        if args.output:
            args.output.write_text(json.dumps({
                "platform": platform.platform(), "python": platform.python_version(), "repeats": args.repeats,
                "messages": 160, "encrypted_files": count, "mailbox_bytes": benchmark.stat().st_size,
                "median_ms": medians, "samples_ms": measurements,
            }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
