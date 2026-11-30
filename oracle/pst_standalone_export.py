"""Compare the standalone Rust and Python paths for Outlook PST/OST export."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import os
import platform
import shutil
import stat
import statistics
import struct
import sys
import tempfile
import zipfile

from pst_rebuild import ROOT, metadata, pstgen, run, zero_btree_pages
from tests.test_unit import TestRtf


def files(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file()
            and path.name not in ("amanecer-run.json", "amanecer-run.txt")}


def capture(command, argv, env, output, expected_code=0):
    proc, elapsed = run(command, argv, env)
    assert proc.returncode == expected_code, (proc.args, proc.returncode, proc.stdout, proc.stderr)
    response = json.loads(proc.stdout)
    del response["amanecer_version"]
    manifest = response["manifest"]
    log = Path(manifest["path"])
    doc = metadata(log)
    assert doc["deterministic_sha256"] == manifest.pop("deterministic_sha256")
    det = doc["deterministic"]
    del det["software"]
    observed = files(output)
    found = {row["path"]: row["sha256"] for row in manifest["outputs"]}
    assert found == observed
    if "--read-only-outputs" in argv:
        for path in output.rglob("*"):
            if path.is_file():
                assert not stat.S_IMODE(path.stat().st_mode) & 0o222
                path.chmod(0o644)
    log.unlink()
    shutil.rmtree(output)
    return (response, proc.stderr, det, found), elapsed


HTML = (b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0{\\fonttbl{\\f0\\fswiss Arial;}}"
        b"{\\*\\htmltag19 <html>}{\\*\\htmltag50 <body>}\\htmlrtf {\\b \\htmlrtf0 "
        b"Caf\\'e9 {\\*\\htmltag84 <b>}bold\\u8212?{\\*\\htmltag92 </b>}\\htmlrtf }\\htmlrtf0 "
        b"\\htmlrtf\\par\\htmlrtf0{\\*\\htmltag58 </body>}{\\*\\htmltag27 </html>}}")
RUSSIAN = b"{\\rtf1\\ansi\\ansicpg1251 \\'cf\\'f0\\'e8\\'e2\\'e5\\'f2\\par}"
JAPANESE = b"{\\rtf1\\ansi{\\fonttbl{\\f0\\fcharset128 MS Gothic;}}\\f0 \\'93\\'fa\\'96\\'7b}"
DOS_LATIN = b"{\\rtf1\\ansi\\ansicpg850 Caf\\'82}"
JOHAB = b"{\\rtf1\\ansi{\\fonttbl{\\f0\\fcharset130 Johab;}}\\f0 \\'d0\\'65\\'84\\'84?}"
DAMAGED = TestRtf.V1[:12] + bytes(4) + TestRtf.V1[16:]


def uncompressed(rtf):
    return struct.pack("<IIII", len(rtf) + 12, len(rtf), 0x414C454D, 0) + rtf


class RtfWriter(pstgen.Writer):
    def pc(self, props, sub):
        subjects = {
            "HTML via RTF": uncompressed(HTML),
            "Plain RTF": TestRtf.V1,
            "Russian": uncompressed(RUSSIAN),
            "Japanese": uncompressed(JAPANESE),
            "DOS Latin": uncompressed(DOS_LATIN),
            "Johab": uncompressed(JOHAB),
            "Bad RTF": DAMAGED,
        }
        for pid, _, value in props:
            if pid == 0x0037:
                rtf = subjects.get(value.decode("utf-16-le").rstrip("\x00"))
                if rtf:
                    props = [*props, (0x1009, pstgen.PT_BINARY, rtf)]
                break
        return super().pc(props, sub)


def extra_fixture(path):
    writer = RtfWriter(pstgen.LAYOUTS["512"], 1, False)
    folder = writer.folder("Café/../AUX,", 0)
    writer.message(folder, "HTML via RTF", "", attachments=[("../x/y,?.txt", b"never leave output"),
                   ("s\x00cript.sh", b"#!/bin/sh\n# synthetic test fixture\n")])
    writer.message(folder, "Plain RTF", "")
    writer.message(folder, "Russian", "")
    writer.message(folder, "Japanese", "")
    writer.message(folder, "DOS Latin", "")
    writer.message(folder, "Johab", "")
    writer.message(folder, "Bad RTF", "")
    writer.write(str(path))


def validate_special(python, rust, env, root, output):
    source = root / "special.pst"
    extra_fixture(source)
    argv = ["pst", "export", str(source), str(output), "--json", "--extra-hashes", "--no-run-summary"]
    expected, _ = capture(python, argv, env, output)
    actual, _ = capture(rust, argv, env, output)
    assert actual == expected
    assert actual[3]["Café/_/AUX,/000001 HTML via RTF/body-from-rtf.html"] == hashlib.sha256(
        "<html><body>Café <b>bold—</b></body></html>".encode()
    ).hexdigest()
    lines = actual[0]["result"]["lines"]
    report = json.loads("\n".join(lines))
    assert report["rtf_bodies"] == 6 and report["rtf_errors"] == 1
    assert any(path.endswith("att00 .._x_y,_.txt") for path in actual[3])
    assert "flagged potentially dangerous" in actual[1]

    extra = argv + ["--read-only-outputs", "--no-hash-inputs"]
    expected, _ = capture(python, extra, env, output)
    actual, _ = capture(rust, extra, env, output)
    assert actual == expected

    proc, _ = run(rust, argv + ["--quarantine-archive"], env)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    archive, = output.glob("QUARANTINE-*.zip")
    with zipfile.ZipFile(archive) as zip_file:
        assert "Café/_/AUX,/000001 HTML via RTF/body-from-rtf.html" in zip_file.namelist()
    assert not (output / "Café/_/AUX,/000001 HTML via RTF/body-from-rtf.html").exists()
    shutil.rmtree(output)

    output.mkdir()
    sentinel = output / "owner-file.txt"
    sentinel.write_text("untouched", encoding="utf-8")
    proc, _ = run(rust, argv, env)
    assert proc.returncode == 2 and sentinel.read_text(encoding="utf-8") == "untouched"
    assert list(output.iterdir()) == [sentinel]
    shutil.rmtree(output)
    for command in (python, rust):
        proc, _ = run(command, argv + ["--strict"], env)
        assert proc.returncode == 2 and not output.exists()
    proc, _ = run(rust, ["pst", "export", str(source), str(root), "--json"], env)
    assert proc.returncode == 2 and source.is_file()

    empty = root / "empty.pst"
    writer = pstgen.Writer(pstgen.LAYOUTS["512"], 0, False)
    writer.folder("Empty", 0)
    writer.write(str(empty))
    empty_argv = ["pst", "export", str(empty), str(output), "--json"]
    expected, _ = capture(python, empty_argv, env, output, 3)
    actual, _ = capture(rust, empty_argv, env, output, 3)
    assert actual == expected and actual[0]["error"]["class"] == "nothing_found"
    print("RTF HTML and text, Windows code pages, safe names, quarantine, and empty export pass")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rust", type=Path, required=True)
    cli.add_argument("--messages", type=int, default=20)
    cli.add_argument("--heap-block", type=int, default=400)
    cli.add_argument("--repeats", type=int, default=0)
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if args.messages < 2 or args.repeats < 0 or (args.output and not args.repeats):
        cli.error("at least two messages and positive repetitions for benchmark output")
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0", PYTHONUTF8="1")
    python = (sys.executable, "-m", "amanecer")
    rust = (str(args.rust.resolve()),)
    workloads = []
    with tempfile.TemporaryDirectory(prefix="amanecer-pst-export-") as temp:
        root = Path(temp)
        output = root / "export"
        for name, layout, encoding, compression in (
            ("512-permute", "512", 1, False), ("4k-cyclic-zlib", "4k", 2, "all"),
        ):
            source = root / f"{name}.pst"
            pstgen.sample(str(source), layout, encoding, compression, messages=args.messages,
                          seed=5, heap_block=args.heap_block)
            argv = ["pst", "export", str(source), str(output), "--json"]
            expected, _ = capture(python, argv, env, output)
            actual, _ = capture(rust, argv, env, output)
            assert actual == expected, name
            samples = {"python": [], "rust": []}
            for repeat in range(args.repeats):
                pair = [("python", python), ("rust", rust)]
                for mode, command in pair if repeat % 2 == 0 else reversed(pair):
                    result, elapsed = capture(command, argv, env, output)
                    assert result == expected, name
                    samples[mode].append(elapsed)
            if args.repeats:
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                workloads.append(dict(workload=name, messages=args.messages, input_bytes=source.stat().st_size,
                                      median_ms=medians, samples_ms=samples))
                print(f"{name} median milliseconds {medians}")
            damaged = root / f"damaged-{name}.pst"
            damaged.write_bytes(bytes(564) + zero_btree_pages(source.read_bytes(), layout)[564:])
            rebuilt = root / f"rebuilt-{name}.pst"
            proc, _ = run(rust, ["pst", "rebuild", str(damaged), str(rebuilt), "--crypt", str(encoding)], env)
            assert proc.returncode == 0, proc.stderr
            argv = ["pst", "export", str(rebuilt), str(output), "--json", "--no-run-summary"]
            expected, _ = capture(python, argv, env, output)
            actual, _ = capture(rust, argv, env, output)
            assert actual == expected, name
            assert any(path.endswith("/RECOVERY-NOTE.txt") for path in actual[3])
            print(f"{name} attachment and output bytes, inference labels, CSV and manifest match")
        validate_special(python, rust, env, root, output)
    if args.output:
        args.output.write_text(json.dumps(dict(
            platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
            workloads=workloads,
        ), indent=2) + "\n")


if __name__ == "__main__":
    main()
