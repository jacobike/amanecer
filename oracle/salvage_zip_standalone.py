"""Compare standalone ZIP, ODF and Office salvage with the Python CLI."""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
from pathlib import Path
import platform
import random
import statistics
import struct
import tempfile
import zipfile
import zlib

from salvage_standalone import command, gen


class Streaming(io.BytesIO):
    def seek(self, *_args):
        raise OSError("no seeking")


def named_members():
    members = {
        "assets/": b"",
        "assets/café.txt": "café".encode() * 8192,
        "assets/empty.txt": b"",
        "notes.txt": b"plain note\n" * 4000,
    }
    return members


def descriptors():
    buffer = Streaming()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, body in named_members().items():
            archive.writestr(name, body)
    stream = buffer.getvalue()
    return stream[:stream.index(b"PK\x01\x02")]


def fixtures(folder):
    rng = random.Random(9372)
    tree = folder / "archives"
    (tree / "nested").mkdir(parents=True)
    odf, odf_members = gen.make_zip(rng, odf=True, n=240)
    first_cd = odf.index(b"PK\x01\x02")
    odf = gen.encrypt(odf, [(9500, 1400), (68000, 512), (first_cd - 1000, 125)], rng)
    (tree / "part.odt").write_bytes(odf)
    rng = random.Random(5)
    repeat, repeat_members = gen.make_zip(rng, n=30)
    key = rng.randbytes(64)
    repeated = gen.encrypt(repeat, gen.regions("fixed-stripe", len(repeat)), rng, reuse_key=key)
    (tree / "reuse.zip").write_bytes(repeated)
    office, office_members = gen.make_zip(rng, n=28)
    head = b"FIDEL.CA" + bytes(1016)
    footer = b"HERMES" + bytes(52)
    (tree / "nested" / "masked.docx").write_bytes(head + bytes(30) + office[30:] + footer)
    (tree / "nested" / "note.txt").write_bytes(b"text beside the archives\n")
    return tree, odf_members, repeat_members, office_members


def compare(folder, binary, sources, options=(), status=0):
    _, expected = command(folder, binary, sources, "python", extra=options, status=status)
    _, actual = command(folder, binary, sources, "standalone", extra=options, status=status)
    if actual != expected:
        ours = json.loads(actual[-1]["salvage-report.json"])
        theirs = json.loads(expected[-1]["salvage-report.json"])
        for left, right in zip(ours, theirs):
            assert left == right, (options, left, right)
        assert actual == expected, (
            options,
            [name for name, data in actual[-1].items() if expected[-1].get(name) != data],
        )
    return actual


def check_contents(blob, originals):
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        assert archive.testzip() is None
        assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in archive.infolist())
        for name in archive.namelist():
            if not name.startswith("amanecer-unverified-name/"):
                assert archive.read(name) == originals[name]
        return archive.infolist()


def edge_cases(folder, binary):
    data = descriptors()
    (folder / "signed.zip").write_bytes(data)
    (folder / "unsigned.zip").write_bytes(data.replace(b"PK\x07\x08", b"", 1))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for label, content in named_members().items():
            member = zipfile.ZipInfo(label)
            member.compress_type = zipfile.ZIP_DEFLATED
            with archive.open(member, "w", force_zip64=True) as out:
                out.write(content)
    (folder / "forced64.zip").write_bytes(buf.getvalue())

    data, contents = gen.make_zip(random.Random(7), n=6)
    modified = bytearray(data)
    directory = data.index(b"PK\x01\x02")
    length, = struct.unpack_from("<H", data, directory + 28)
    damaged_name = b"\xff" * length
    modified[directory + 46:directory + 46 + length] = damaged_name
    modified[30:30 + length] = damaged_name
    (folder / "renamed.xlsx").write_bytes(modified)
    changed = compare(folder, binary, ["renamed.xlsx"], ("--no-keystream",))
    report, = json.loads(changed[-1]["salvage-report.json"])
    renamed, = report["data_verified_name_unverified"]
    assert renamed["damaged_name"] == damaged_name.hex()
    assert renamed["written_as"] == "amanecer-unverified-name/member-at-0.bin"
    with zipfile.ZipFile(io.BytesIO(changed[-1]["renamed.salvaged.xlsx"])) as archive:
        assert archive.read(renamed["written_as"]) == next(iter(contents.values()))
    sources = ["signed.zip", "unsigned.zip", "forced64.zip"]
    recovered = compare(folder, binary, sources, ("--format=zip", "--no-keystream"))
    for filename in sources:
        saved = filename.replace(".zip", ".salvaged.zip")
        assert len(check_contents(recovered[-1][saved], named_members())) == 4
    for entry in json.loads(recovered[-1]["salvage-report.json"]):
        assert entry["members_intact"] == 4
    (folder / "empty.zip").touch()
    unresolved = compare(folder, binary, ["empty.zip"], status=3)
    report, = json.loads(unresolved[-1]["salvage-report.json"])
    assert report["members_intact"] == 0 and report["members_total"] is None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=Path)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-zip-") as tmp:
        folder = Path(tmp).resolve()
        tree, odf, repeated, office = fixtures(folder)
        sources = [tree.name]
        baseline = compare(folder, binary, sources)
        files = baseline[-1]
        odf_entries = check_contents(files["archives/part.salvaged.odt"], odf)
        assert odf_entries[0].filename == "mimetype" and odf_entries[0].compress_type == zipfile.ZIP_STORED
        assert len(odf_entries) < len(odf)
        assert check_contents(files["archives/reuse.salvaged.zip"], repeated)
        assert len(check_contents(files["archives/nested/masked.salvaged.docx"], office)) == len(office)
        reports = {Path(entry["input"]).name: entry for entry in json.loads(files["salvage-report.json"])}
        assert reports["reuse.zip"]["recovered_by_keystream_reuse"]
        assert reports["masked.docx"]["via_central_directory"]
        assert reports["masked.docx"]["prepended_header"]["length"] == 1024
        assert reports["masked.docx"]["appended_trailer"]["length"] == 58
        raw = compare(folder, binary, sources, ("--no-keystream",))
        orig_reports = {Path(entry["input"]).name: entry for entry in json.loads(raw[-1]["salvage-report.json"])}
        assert reports["reuse.zip"]["members_intact"] > orig_reports["reuse.zip"]["members_intact"]
        identified = compare(folder, binary, sources, ("--identify",))
        assert set(identified[-1]) == {"salvage-report.json", "output-safety.json"}
        edge_cases(folder, binary)
        print("Standalone ZIP/ODF/Office salvage matches bytes, member CRCs, reports, and deterministic manifests.")
        if not args.repeats:
            return
        engines = ("python", "standalone")
        if importlib.util.find_spec("amanecer_engine"):
            engines = ("python", "python_rust", "standalone")
        samples = {engine: [] for engine in engines}
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, actual = command(folder, binary, sources, engine)
                assert actual == baseline
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            size = sum(path.stat().st_size for path in tree.rglob("*") if path.is_file())
            workload = dict(workload="damaged ODF, Office central-directory recovery and ZIP keystream recovery",
                            input_bytes=size, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          zlib=zlib.ZLIB_RUNTIME_VERSION, repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
