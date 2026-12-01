"""Compare standalone carving, recovered bytes, verdicts, and manifests with Python."""

import argparse
import csv
import hashlib
import io
import json
import os
import platform
import random
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tests" / "fuzz"), str(ROOT / "tests" / "gen")]

from amanecer.carve.cli import unallocated_runs
from amanecer.fs import ntfs
from carve_samples import samples
from sparse import unpack
from test_carve_containers import asf, au, mp3_cut, mpeg, pcx, tar_v7, wav_whole_size, wim
from test_carve_fragments import flv, pdf, png, qt
from test_carve_gapfill import bmp as gap_bmp, fragmented, gif as gap_gif, jpeg as gap_jpeg

SAMPLES = (
    "chart.png", "anim.gif", "scan.bmp", "sound.wav", "pic.webp", "archive.7z", "archive.rar",
    "notes.txt.gz", "notes.txt.bz2", "files.tar", "message.eml", "inbox.mbox", "data.sqlite",
    "page.html", "data.json", "cert.pem", "cert.cer", "mail.pst",
)
MIB = 1 << 20


def jpeg_restarts():
    # Single-symbol DC and AC tables encode three MCUs in six bits followed by ones.
    dht = b"\xff\xc4" + struct.pack(">H", 2 + 2 * 18)
    for tables in (0x00, 0x10):
        dht += bytes([tables]) + bytes([1] + [0] * 15) + b"\x00"
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, 8, 8, 1) + b"\x01\x11\x00"
    dri = b"\xff\xdd\x00\x04\x00\x03"
    sos = b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00" + b"\x00\x3f\x00"
    data = b"\xff\xd8" + sof + dht + dri + sos
    data += b"".join(bytes((3, 0xFF, 0xD0 + i % 8)) for i in range(3000))
    return data + b"\x03\xff\xd9"


def fixture(path, size):
    known = {}
    expected = samples(732)
    with path.open("wb") as f:
        f.truncate(size)
        for i, name in enumerate(SAMPLES, 1):
            data = expected[name]
            start = i * MIB
            f.seek(start)
            f.write(data)
            known[start] = data
        for i, (maker, split, gap) in enumerate(((png, 4096, 1024), (flv, 512 * 37, 512 * 5)), 19):
            data = maker(random.Random(4), 120)
            start = i * MIB
            f.seek(start)
            f.write(data[:split])
            f.write(random.Random(5).randbytes(gap))
            f.write(data[split:])
            known[start] = data
        f.seek(21 * MIB)
        f.write(b"QFI\xfb" + struct.pack(">I", 3))
        plain = b"This text is outside every declared format.\n" * 31
        f.seek(22 * MIB)
        f.write(plain)
        known[22 * MIB] = plain
        more = ("bundle.zip", "report.docx", "sheet.xlsx", "text.odt", "photo.jpg", "page.tif",
                "raw.cr2", "raw.nef", "raw.arw", "raw.dng", "notes.txt.xz")
        for i, name in enumerate(more, 23):
            start = i * MIB
            f.seek(start)
            f.write(expected[name])
            known[start] = expected[name]
        data = jpeg_restarts()
        f.seek(35 * MIB)
        f.write(data[:4096])
        f.write(bytes(4096))
        f.write(data[4096:])
        known[35 * MIB] = data
        for i, name in enumerate(("tool.exe", "tool.elf", "tool.macho"), 36):
            start = i * MIB
            f.seek(start)
            f.write(expected[name])
            known[start] = expected[name]
        for i, name in enumerate(("movie.mp4", "movie.mov", "image.heic", "video.mkv", "video.webm", "song.mp3", "noise.flac"), 39):
            start = i * MIB
            f.seek(start)
            f.write(expected[name])
            known[start] = expected[name]
        for i, name in enumerate(("legacy.doc", "legacy.xls", "summary.pdf"), 46):
            start = i * MIB
            f.seek(start)
            f.write(expected[name])
            known[start] = expected[name]
        document = pdf(random.Random(6), 60)
        f.seek(49 * MIB)
        split = 512 * 11
        f.write(document[:split])
        f.write(random.Random(7).randbytes(512 * 3))
        f.write(document[split:])
        known[49 * MIB] = document
        movie = qt(random.Random(8), 60)
        f.seek(50 * MIB)
        f.write(movie)
        known[50 * MIB] = movie
        svg = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><title>disk</title></svg>\n'
        f.seek(51 * MIB)
        f.write(svg + b"<!-- original trailer -->\nstray > trailer")
        known[51 * MIB] = svg + b"<!-- original trailer -->\n"
        f.seek(52 * MIB)
        split = 512 * 40
        gap = bytearray(random.Random(9).randbytes(512 * 9))
        gap[:11] = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"
        f.write(movie[:split])
        f.write(gap)
        f.write(movie[split:])
        known[52 * MIB] = movie
        rand = random.Random(53)
        record = tar_v7(rand)
        for i, data in enumerate((au(rand), asf(rand), asf(rand, video=True, index=False), mpeg(rand),
                                  mpeg(rand, end=False), wim(rand), pcx(rand), pcx(rand, planes=3, palette=False),
                                  record + bytes(-len(record) % 10240), wav_whole_size(rand), mp3_cut(rand)), 53):
            start = i * MIB
            f.seek(start)
            f.write(data)
            known[start] = data
        # out of order, far apart and nested: placed by central directory, chunk CRCs, a cut claim
        rand = random.Random(91)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipout:
            for name in ("alpha.txt", "ledger.csv", "notes.xml", "column.bin"):
                zipout.writestr(name, b"ledger alpha " * 300 + rand.randbytes(3000))
        data = archive.getvalue()
        first, middle, last = data[:512 * 6], data[512 * 6:512 * 13], data[512 * 13:]
        f.seek(64 * MIB)
        f.write(last)
        f.seek(64 * MIB + 512 * 40)
        f.write(first)
        f.seek(64 * MIB + 512 * 47)
        f.write(middle)
        known[64 * MIB + 512 * 40] = data
        picture = png(random.Random(92), 200)
        f.seek(65 * MIB)
        f.write(picture[512 * 50:])
        f.seek(65 * MIB + 512 * 600)
        f.write(picture[:512 * 50])
        known[65 * MIB + 512 * 600] = picture
        pixels = rand.randbytes(600 * 100)
        bitmap = (b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
                  + struct.pack("<IiiHHIIiiII", 40, 200, 100, 1, 24, 0, len(pixels), 2835, 2835, 0, 0) + pixels)
        inner = png(random.Random(93), 30)
        f.seek(66 * MIB)
        f.write(bitmap[:512 * 20])
        f.write(inner + bytes(-len(inner) % 512))
        f.write(bitmap[512 * 20:])
        known[66 * MIB + 512 * 20] = inner
        # one chunk over three fragments (middle piece by CRC algebra), and printable samples
        # with no word separators, which are not text
        def chunk(kind, body):
            return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        rand = random.Random(94)
        picture = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
                   + chunk(b"IDAT", rand.randbytes(40000)) + chunk(b"IDAT", rand.randbytes(900)) + chunk(b"IEND", b""))
        f.seek(67 * MIB)
        f.write(picture[512 * 61:])
        f.seek(67 * MIB + 512 * 90)
        f.write(picture[:512 * 20])
        f.seek(67 * MIB + 512 * 300)
        f.write(picture[512 * 20:512 * 61])
        known[67 * MIB + 512 * 90] = picture
        f.seek(68 * MIB)
        f.write(bytes(rand.randrange(0x21, 0x7f) for _ in range(8192)))
        # text between sector-aligned fragments, removed on the file's own check
        for i, data in enumerate((gap_jpeg(random.Random(95)), gap_gif(random.Random(96)),
                                  gap_bmp(random.Random(97))), 69):
            n = len(data) // 512
            layout = fragmented(random.Random(i), data, [n // 5 * 512, n // 2 * 512, n * 4 // 5 * 512],
                                [12, 3, 2], 0)
            f.seek(i * MIB)
            f.write(layout[:len(layout) - 8192])
            known[i * MIB] = data
        archive = io.BytesIO()
        rand = random.Random(78)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as zipout:
            zipout.writestr("a", rand.randbytes(4065))
            zipout.writestr("b", rand.randbytes(9900))
        data = archive.getvalue()
        assert data[4096:4100] == b"PK\x03\x04"
        start = size - (32 << 10)
        f.seek(start)
        f.write(data[:4096])
        f.write(rand.randbytes(1024))
        f.write(data[4096:])
        known[start] = data
    return known


def unaligned_fixture(path):
    """Files whose first byte is off a sector boundary: whole, in two and three pieces that break
    and resume on sector boundaries, and a PNG written over the middle of a broken FLV."""
    rand = random.Random(91)
    disk = bytearray(rand.randbytes(8 * MIB))
    expected = samples(732)
    known = {}
    for i, name in enumerate(("chart.png", "anim.gif", "scan.bmp", "photo.jpg", "page.tif", "bundle.zip",
                              "summary.pdf", "archive.7z", "notes.txt.gz"), 1):
        start = i * 256 * 1024 + 37 * i
        disk[start:start + len(expected[name])] = expected[name]
        known[start] = expected[name]
    for k, (data, cuts) in enumerate(((flv(random.Random(92), 120), (512 * 20,)),
                                      (png(random.Random(93), 60), (512 * 10, 512 * 26)),
                                      (jpeg_restarts(), (4096,))), 1):
        start = (3 + k) * MIB + 141 * k
        at, prev = start, 0
        for cut in cuts:
            piece = data[prev:cut - start % 512]            # each piece ends on a sector boundary
            disk[at:at + len(piece)] = piece
            at += len(piece) + 512 * (3 + k)
            prev = cut - start % 512
        disk[at:at + len(data) - prev] = data[prev:]
        known[start] = data
    inner = png(random.Random(94), 2)
    outer = flv(random.Random(95), 60)
    broken = 7 * MIB + 61                                  # an FLV whose tag chain breaks, holding a PNG
    disk[broken:broken + 6000] = outer[:6000]
    disk[broken + 3000:broken + 3000 + len(inner)] = inner
    path.write_bytes(disk)
    return known


def allocated_fixture(path):
    seed = ROOT / "tests" / "fuzz" / "corpus" / "ntfs.raw.seed"
    size, pieces = unpack(seed.read_bytes())
    disk = bytearray(size)
    for start, data in pieces:
        disk[start:start + len(data)] = data

    def read(start, size):
        return bytes(disk[start:start + size]).ljust(size, b"\0")

    runs, cluster = unallocated_runs(read, size, lambda _: None)
    free = next(start for start, length in runs if length >= cluster * 3)
    volume = ntfs.GuestVolume(read, 0)
    attribute = volume.record(6).data_attr()
    bitmap_offset = attribute.runs[0][1] * cluster
    used = free + 2 * cluster
    unit = used // cluster
    disk[bitmap_offset + unit // 8] |= 1 << (unit % 8)
    raw = png(random.Random(4), 1)
    disk[free:free + len(raw)] = raw
    disk[used:used + len(raw)] = raw
    path.write_bytes(disk)
    return {free: raw}, {free: raw, used: raw}


def run(cmd, image, output, flags, expected, backend, expected_code=0):
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE=backend)
    args = [*cmd, "carve", str(image), "-o", str(output), "--no-run-summary",
            "--no-hash-inputs", "--json", *flags]
    before = time.perf_counter()
    completed = subprocess.run(args, capture_output=True, env=env, cwd=ROOT, timeout=120)
    elapsed = (time.perf_counter() - before) * 1000
    assert completed.returncode == expected_code, (args, completed.returncode, completed.stdout, completed.stderr)
    wrapper = json.loads(completed.stdout)
    assert wrapper["ok"] == (expected_code == 0)
    report = (output / "carved.csv").read_bytes()
    csv_rows = list(csv.DictReader(report.decode().splitlines()))
    observed = {}
    for row in csv_rows:
        offset = int(row["offset"])
        if row["file"]:
            data = (output / row["file"]).read_bytes()
            if offset in expected:
                assert data == expected[offset], (row, len(data), len(expected[offset]))
                observed[offset] = data
        else:
            assert row["status"] == "handoff", row
    assert observed == expected, csv_rows
    data = json.loads((output / "amanecer-run.json").read_bytes())
    normalized = data["deterministic"]
    digest = hashlib.sha256(json.dumps(normalized, ensure_ascii=False, sort_keys=True, indent=2).encode()).hexdigest()
    assert data["deterministic_sha256"] == digest
    for entry in normalized["outputs"]:
        body = (output / entry["path"]).read_bytes()
        assert hashlib.sha256(body).hexdigest() == entry["sha256"]
    normalized.pop("software")
    lines = wrapper["result"]["lines"]
    # The timed line exposes runtime and the manifest hashes it verbatim.
    stdout = normalized.pop("stdout")
    assert stdout["sha256"] == hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()
    lines = [re.sub(r"^carved (\d+) files in [\d.]+s:", r"carved \1 files:", line) for line in lines]
    shutil.rmtree(output)
    return elapsed, (report, normalized, lines, wrapper["error"])



def photorec_check(root, commands):
    if os.name == "nt":
        return
    tools = root / "tools"
    tools.mkdir()
    routine = tools / "photorec"
    routine.write_text(
        '#!/bin/sh\n'
        'test "$1" = /log && test "$2" = /d && test "$4" = /cmd || exit 13\n'
        'test "$6" = "wholespace,fileopt,everything,enable,search" || exit 14\n'
        'mkdir "$3.1" || exit 15\n'
        'cp "$5" "$3.1/f0000003.PNG" || exit 16\n'
        'printf "opaque" > "$3.1/f0000004.bin"\n'
        'printf "report" > "$3.1/report.xml"\n'
        'exit 4\n',
        encoding="utf-8",
    )
    routine.chmod(0o755)
    image = root / "photo.img"
    picture = samples(732)["chart.png"]
    image.write_bytes(picture)
    target = root / "photorec-out"
    flags = ["carve", str(image), "-o", str(target), "--engine", "photorec", "--no-run-summary",
             "--no-hash-inputs", "--json"]
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    observed = []
    for cmd in commands:
        result = subprocess.run([*cmd, *flags], cwd=ROOT, capture_output=True, env=env, timeout=30)
        assert result.returncode == 0, (result.stdout, result.stderr)
        wrapper = json.loads(result.stdout)
        assert wrapper["ok"] and wrapper["result"]["lines"] == ["photorec: 2 files"]
        rows = list(csv.DictReader((target / "carved.csv").open(newline="", encoding="utf-8")))
        assert len(rows) == 2
        assert (rows[0]["offset"], rows[0]["check"], rows[0]["extents"]) == ("1536", "checked", "")
        assert (target / rows[0]["file"]).read_bytes() == picture
        assert (rows[1]["offset"], rows[1]["check"]) == ("2048", "unchecked")
        assert (target / rows[1]["file"]).read_bytes() == b"opaque"
        for row in rows:
            source = Path(json.loads(row["metadata"])["photorec_file"])
            assert source.parts[0].startswith("photorec-")
            assert (target / source).read_bytes() == (target / row["file"]).read_bytes()
            row["metadata"] = "/".join(source.parts[1:])
        observed.append(rows)
        shutil.rmtree(target)
    assert observed[0] == observed[1]
    print("carve: external PhotoRec arguments, recovered contents, and validated verdicts agree")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda p: str(Path(p).absolute()))
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    py = [sys.executable, "-m", "amanecer"]
    rust = [args.rust]
    with tempfile.TemporaryDirectory(prefix="amanecer-carve-") as folder:
        root = Path(folder)
        image = root / "raw.img"
        output = root / "recovered"
        size = 72 * MIB
        expected = fixture(image, size)
        opts = ["--max-gap", "8"]
        reference = run(py, image, output, opts, expected, "0")[1]
        assert run(rust, image, output, opts, expected, "0")[1] == reference
        print("carve: all supported families, joins, out-of-order and nested reassembly, text, and VM handoff agree")
        fs_image = root / "ntfs.img"
        free, all_space = allocated_fixture(fs_image)
        for flags, expected_bytes in (
            (["--types", "png", "--no-text"], free),
            (["--types", "png", "--no-text", "--all-space"], all_space),
        ):
            oracle = run(py, fs_image, output, flags, expected_bytes, "0")[1]
            assert run(rust, fs_image, output, flags, expected_bytes, "0")[1] == oracle
        print("carve: NTFS unallocated and all-space runs match")
        odd = root / "unaligned.img"
        known = unaligned_fixture(odd)
        for flags, expected_bytes in (([], known), (["--aligned-only"], {}), (["--search-budget", "1"], {})):
            oracle = run(py, odd, output, flags, expected_bytes, "0")[1]
            assert run(rust, odd, output, flags, expected_bytes, "0")[1] == oracle, flags
        print("carve: files off sector boundaries, their fragment joins and the work budget match")
        blank = root / "blank.img"
        blank.write_bytes(bytes(4096))
        flags = ["--types", "png", "--no-text"]
        assert run(py, blank, output, flags, {}, "0", 3)[1] == run(rust, blank, output, flags, {}, "0", 3)[1]
        print("carve: empty results retain their reference verdict and manifest")
        assert run(rust, image, output, opts + ["--types", "unknown"], expected, "0")[1][0] == reference[0]
        checksum = hashlib.sha256(image.read_bytes()).digest()
        overlap = subprocess.run([*rust, "carve", str(image), "-o", str(root), "--types", "png", "--json"],
                                 capture_output=True, cwd=ROOT, timeout=30)
        assert overlap.returncode == 2 and not (root / "carved.csv").exists()
        assert hashlib.sha256(image.read_bytes()).digest() == checksum
        photorec_check(root, (py, rust))
        if args.repeats:
            all_samples = {"python": [], "rust": []}
            for index in range(args.repeats):
                engines = ("python", "rust") if index % 2 == 0 else ("rust", "python")
                for name in engines:
                    elapsed, result = run(py if name == "python" else rust, image, output, opts, expected, "0")
                    assert result == reference
                    all_samples[name].append(round(elapsed, 4))
            medians = {name: statistics.median(values) for name, values in all_samples.items()}
            print(medians)
            if args.output:
                payload = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                               workload="64 MiB raw, known formats, fragmentation, text and handoff",
                               bytes=size, median_ms=medians, samples_ms=all_samples)
                args.output.write_text(json.dumps(payload, indent=2) + "\n")


if __name__ == "__main__":
    main()
