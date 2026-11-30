"""Differential PST/OST exports and reproducible reader benchmarks."""
from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "gen")]
import pstgen
from amanecer.mail.pst import reader
from amanecer.mail.pst import rebuild, rtf
from amanecer.mail.pst.layout import LAYOUTS
from tests.test_pst_infer import zero_btree_pages
from tests.test_unit import TestRtf


def compare_rtf():
    from amanecer_engine import pst_decompress_rtf, pst_extract_rtf
    with patch.dict(os.environ, AMANECER_IMPL="python"):
        for data in (TestRtf.V1, TestRtf.V2):
            plain = rtf.decompress(data)
            assert pst_decompress_rtf(data, True) == plain
            assert pst_extract_rtf(plain) == rtf.extract(plain)
        for plain in (b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag10 <p>}Caf\\'e9}",
                      b"{\\rtf1\\ansi\\fromtext text\\par line}",
                      b"{\\rtf1\\ansi{\\fonttbl{\\f0\\fcharset130 Johab;}}\\f0 \\'d0\\'65}"):
            assert pst_extract_rtf(plain) == rtf.extract(plain)
        damaged = TestRtf.V1[:12] + bytes(4) + TestRtf.V1[16:]
        try:
            pst_decompress_rtf(damaged, True)
        except ValueError as error:
            assert str(error) == "CRC mismatch"
        else:
            raise AssertionError("Rust accepted bad RTF CRC")
        assert pst_decompress_rtf(damaged, False) == rtf.decompress(damaged, check_crc=False)


def compare_writers():
    from amanecer_engine import pst_rebuild_header, pst_rebuild_tree
    with patch.dict(os.environ, AMANECER_IMPL="python"):
        for layout in LAYOUTS.values():
            for count in (0, 300):
                entries = [(i, bytes([i % 256]) * 32) for i in range(count)]
                a, b = BytesIO(), BytesIO()

                def write_page(offset, page):
                    b.seek(offset)
                    b.write(page)

                expect = rebuild.write_tree(a, entries, 0x81, 32, layout.page, 0x40, layout)
                assert pst_rebuild_tree(write_page, layout.page, entries, 0x81, 32,
                                        (layout.page, 0x40)) == expect
                assert b.getvalue() == a.getvalue()
                nbt, bbt = expect[:2], (80, 4096)
                eof, next_page = expect[2:]
                rebuild.write_header(a, nbt, bbt, eof, next_page, next_page + 4, 2, layout, b"SO")
                assert pst_rebuild_header(layout.page, b"SO", (nbt, bbt), eof,
                                          (next_page, next_page + 4), 2) == a.getvalue()[:564]


def compare_scan_windows():
    from amanecer_engine import pst_scan_archive
    boundary = 8 << 20
    with patch.dict(os.environ, AMANECER_IMPL="python"):
        for layout in LAYOUTS.values():
            late = boundary - layout.align
            first = 2 * layout.page
            archive = bytearray(boundary + 8 * layout.page)
            for offset, bid, contents in ((first, 0x104, b"A" * 1100),
                                          (late, 0x104, b"B" * 1100),
                                          (first + 4 * layout.page, 0x108, b"C" * 1100)):
                block = layout.pack_block(contents, offset, bid)
                archive[offset:offset + len(block)] = block
            archive[first + 4 * layout.page] ^= 1
            page = BytesIO()
            entry = struct.pack("<QQHHI", 0x104, late, 1100, 2, 0)
            index_at = boundary + 4 * layout.page
            rebuild.write_tree(page, [(0x104, entry)], 0x80, 24, index_at, 0x40, layout)
            archive[index_at:index_at + layout.page] = page.getvalue()[index_at:]
            legacy_log = []
            with patch.object(rebuild.native, "get", return_value=None):
                expected = rebuild.scan(archive, len(archive), chunk=boundary,
                                        log=legacy_log.append, layout=layout)
            assert expected.bad_crc_blocks == 1 and expected.blocks[0x104] == (late, 1100)
            rows = pst_scan_archive(lambda offset, length: bytes(archive[offset:offset + length]),
                                    layout.page, len(archive), progress_chunk=boundary)
            assert (dict(rows[0]), dict(rows[1]), dict(rows[2]), dict(rows[3]), rows[4:6]) == (
                expected.blocks, expected.nbt, expected.bbt_leaf, expected.pages_ok,
                (expected.bad_crc_blocks, expected.max_bid))
            if legacy_log:
                with patch.object(rebuild.native, "get", return_value=None), \
                        patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"):
                    rust_log = []
                    rebuild.scan(archive, len(archive), chunk=boundary, log=rust_log.append,
                                 layout=layout)
                assert legacy_log == rust_log


def run_rebuild(source, output, encoding, mode):
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    start = time.perf_counter()
    p = subprocess.run([sys.executable, "-m", "amanecer", "pst", "rebuild", str(source), str(output),
                        "--crypt", str(encoding), "--json", "--no-run-summary"], cwd=ROOT, env=env,
                       capture_output=True, check=True)
    elapsed = time.perf_counter() - start
    log = output.with_name(output.name + ".amanecer-run.json")
    manifest = json.loads(log.read_text())["deterministic"]
    manifest.pop("software")
    log.unlink()
    sha256 = hashlib.sha256(output.read_bytes()).hexdigest()
    output.unlink()
    return (json.loads(p.stdout)["result"], manifest, sha256), elapsed


def run_export(source, output, mode):
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    start = time.perf_counter()
    p = subprocess.run([sys.executable, "-m", "amanecer", "pst", "export", str(source), str(output),
                        "--json"], cwd=ROOT, env=env, capture_output=True, check=True)
    elapsed = time.perf_counter() - start
    manifest = json.loads((output / "amanecer-run.json").read_text())["deterministic"]
    manifest.pop("software")
    files = {f.relative_to(output).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
             for f in output.rglob("*") if f.is_file()
             and f.name not in ("amanecer-run.json", "amanecer-run.txt")}
    shutil.rmtree(output)
    return (json.loads(p.stdout)["result"], manifest, files), elapsed


def compare_direct(source):
    with patch.dict(os.environ, AMANECER_IMPL="python"):
        py = reader.Pst(str(source))
    with patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"):
        rs = reader.Pst(str(source))
    try:
        index = rs._native
        assert index is not None, "install the amanecer-engine wheel"
        assert (rs.bbt, list(rs.nbt.items()), rs.inferred) == (py.bbt, list(py.nbt.items()), py.inferred)
        for nid in py.message_nids():
            bd, bs, _ = py.nbt[nid]
            assert index.data_blocks(rs._read_at, bd, 0) == py.blocks(bd)
            assert index.subnodes(rs._read_at, bs, 0) == py.subnodes(bs)
            assert dict(index.properties(rs._read_at, bd, bs)) == py.properties(bd, bs)
            rt = py.subnodes(bs).get(reader.NID_RECIPIENT_TABLE)
            if rt:
                assert [dict(row) for row in index.table(rs._read_at, *rt)] == py.table(*rt)
            assert rs.message(nid) == py.message(nid)
        from amanecer.mail.pst import infer
        entries, report = index.infer(rs._read_at)
        before_entries, before_report = infer._infer(py, lambda *_: None)
        assert entries == before_entries
        assert json.dumps(json.loads(report)) == json.dumps(before_report)
    finally:
        py.close()
        rs.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--messages", type=int, default=20)
    parser.add_argument("--heap-block", type=int, default=400)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.messages < 2 or args.repeats < 0 or (args.output and not args.repeats):
        parser.error("at least two messages and positive repetitions for benchmark output")
    cases = [("512-permute", "512", 1, False), ("4k-cyclic-zlib", "4k", 2, "all")]
    compare_rtf()
    compare_writers()
    compare_scan_windows()
    with tempfile.TemporaryDirectory(prefix="amanecer-pst-oracle-") as temp:
        top = Path(temp)
        output = top / "export"
        workloads = []
        for name, layout, encoding, compress in cases:
            source = top / (name + (".pst" if layout == "512" else ".ost"))
            info = pstgen.sample(str(source), layout, encoding, compress, messages=args.messages,
                                 seed=5, heap_block=args.heap_block)
            compare_direct(source)
            py, _ = run_export(source, output, "python")
            rs, _ = run_export(source, output, "rust")
            assert rs == py, name
            attachments = {(path.rsplit("/", 1)[-1][6:], digest) for path, digest in rs[2].items()
                           if path.rsplit("/", 1)[-1].startswith("att")}
            expected = {(a["name"], a["sha256"]) for m in info["messages"] for a in m["attachments"]}
            assert attachments == expected, name
            print(f"{name}: PST indexes, decoded blocks, properties, recipient tables, attachments, "
                  "output hashes and deterministic manifest matched")
            damaged = top / f"damaged-{source.name}"
            data = zero_btree_pages(source.read_bytes(), layout)
            damaged.write_bytes(bytes(564) + data[564:])
            rebuilt = top / source.with_suffix(".rebuilt.pst").name
            before, _ = run_rebuild(damaged, rebuilt, encoding, "python")
            after, _ = run_rebuild(damaged, rebuilt, encoding, "rust")
            assert before == after, name
            lines = after[0]["lines"]
            report = json.loads("\n".join(lines[lines.index("{"):]))
            assert report["inferred_nodes"]["inferred"], name
            print(f"{name}: rebuilt PST SHA-256 and deterministic manifest matched after removing both trees")
            if args.repeats:
                samples = {"python": [], "rust": []}
                rebuild_samples = {"python": [], "rust": []}
                for i in range(args.repeats):
                    order = ("python", "rust") if i % 2 == 0 else ("rust", "python")
                    for mode in order:
                        result, elapsed = run_export(source, output, mode)
                        assert result == py, name
                        samples[mode].append(round(elapsed * 1000, 3))
                        result, elapsed = run_rebuild(damaged, rebuilt, encoding, mode)
                        assert result == before, name
                        rebuild_samples[mode].append(round(elapsed * 1000, 3))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                workloads.append(dict(workload=name, messages=args.messages, input_bytes=source.stat().st_size,
                                      median_ms=medians, samples_ms=samples))
                print(f"{name}: {medians}")
                medians = {mode: statistics.median(values) for mode, values in rebuild_samples.items()}
                workloads.append(dict(workload=f"{name}-rebuild", messages=args.messages,
                                      input_bytes=damaged.stat().st_size, median_ms=medians,
                                      samples_ms=rebuild_samples))
                print(f"{name}-rebuild: {medians}")
        if args.output:
            args.output.write_text(json.dumps(dict(platform=platform.platform(), python=platform.python_version(),
                                                   repeats=args.repeats, workloads=workloads), indent=2) + "\n")


if __name__ == "__main__":
    main()
