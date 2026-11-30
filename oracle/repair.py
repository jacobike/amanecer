"""Compare VHDX damage examination and full repair through Python and the Rust engine."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from uuid import UUID

from ntfs_mft import Image, LIVE_NAME, PAYLOAD, ROOT, file_outputs, fixture
from diffgen import write_vhdx
from amanecer.containers import repair
from amanecer.containers.vhdx import format as vhdx
from amanecer.containers.vhdx import rebuild
from amanecer.core import entropy
import amanecer_engine

MIB = 1 << 20
OBSERVE = """
import os
from pathlib import Path
import runpy
import amanecer_engine
examine = amanecer_engine.examine_vhdx_repair
def probe(*args):
    report = examine(*args)
    if report is not None:
        Path(os.environ["AMANECER_REPAIR_OBSERVED"]).write_text(str(sorted(report["unknown"])))
    return report
amanecer_engine.examine_vhdx_repair = probe
runpy.run_module("amanecer", run_name="__main__")
"""


def blocks(lost):
    if lost is None:
        return ()
    return (lost,) if isinstance(lost, int) else lost


def setup_image(root, lost=0):
    volume, *_ = fixture(root)
    guest = volume.read_bytes()
    image = root / "damaged.vhdx"
    write_vhdx(image, len(guest), MIB, {
        offset // MIB: (guest[offset:offset + MIB], None)
        for offset in range(0, len(guest), MIB)
    })
    original = image.read_bytes()
    with image.open("r+b") as output:
        # The damaged file identifier causes repair to read the container as a file.
        output.write(b"bad-vhdx")
        for index in blocks(lost):
            output.seek(3 * MIB + index * 8)
            output.write(struct.pack("<Q", 0xffffffffffffffff))
    return image, guest, original


def examinations(root, original):
    candidate = root / "damage-study.raw"
    damage = (
        ("file identifier and BAT", [(0, b"bad-vhdx"), (3 * MIB, b"\xff" * 8)]),
        ("both region CRCs", [(192 * 1024 + 4, bytes(4)), (256 * 1024 + 4, bytes(4))]),
        ("lost regions", [(192 * 1024, bytes(65536)), (256 * 1024, bytes(65536))]),
        ("lost metadata", [(2 * MIB, bytes(65536))]),
        ("duplicate BAT slots", [(3 * MIB + 8, original[3 * MIB:3 * MIB + 8])]),
        ("lost structure blocks", [(0, random.Random(8121).randbytes(4 * MIB))]),
    )
    for name, edits in damage:
        candidate.write_bytes(original)
        with candidate.open("r+b") as stream:
            for offset, data in edits:
                stream.seek(offset)
                stream.write(data)
        with Image(candidate, "raw") as image:
            with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"):
                expected = repair.examine_vhdx(image)
                expected_bat = repair._find_bat(image, image.size)
            actual = amanecer_engine.examine_vhdx_repair(image.read, image.size)
            assert actual == expected, (name, actual, expected)
            actual_bat = amanecer_engine.find_vhdx_repair_bat(image.read, image.size)
            assert actual_bat == (expected_bat,), (name, actual_bat, expected_bat)
    print("VHDX examination matched for missing, damaged, and conflicting structures")


def direct_kernels():
    args = UUID(int=1234567), UUID(int=8912346)
    calls = (
        (rebuild.file_identifier, ("Récupération 🚀" * 30,)),
        (rebuild.header, (123, *args, MIB, 2 * MIB)),
        (rebuild.region_table, (3 * MIB, MIB, 2 * MIB, MIB)),
        (rebuild.metadata_region, (MIB, False, True, 8 * MIB, 512, 4096, b"test", b"parent")),
    )
    for function, arguments in calls:
        with patch.dict(os.environ, AMANECER_IMPL="python"):
            expected = function(*arguments)
        with patch.dict(os.environ, AMANECER_IMPL="rust"):
            assert function(*arguments) == expected, function
    random_data = random.Random(643).randbytes(8192)
    patterned = b"\x00" * 4096 + b"edge " * 768 + random_data[:256] + random_data

    def read(offset, length):
        return patterned[offset:offset + length].ljust(length, b"\0")

    with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"):
        for first, end in ((0, len(patterned)), (92, 6123), (88, len(patterned) - 415)):
            expected = entropy.flagged(read, first, end)
            assert amanecer_engine.repair_ciphertext_ranges(read, first, end) == expected
    print("VHDX patch bytes and ciphertext confidence windows matched")


def cli(root, image, guest, engine, lost=0, observe=False, rust=None, options=(),
        rebuilt_headers=False, fresh_metadata=False, container_guest=None, expect_live=True,
        expected_bat=None, checkpoint_copy=None, missing_locator=False):
    output = root / "repaired"
    stamp = root / "probe.txt"
    env = dict(os.environ, AMANECER_IMPL=engine, AMANECER_NATIVE="1", AMANECER_REPAIR_OBSERVED=str(stamp))
    input_digest = hashlib.sha256(image.read_bytes()).digest()
    launcher = [sys.executable, "-c", OBSERVE] if observe else [sys.executable, "-m", "amanecer"]
    if engine == "standalone":
        launcher = [str(rust)]
    argv = ["repair", str(image), "-o", str(output), "--format", "vhdx",
            "--extract", "--write-container", "--json", *options]
    start = time.perf_counter()
    done = subprocess.run([*launcher, *argv], cwd=ROOT, capture_output=True, env=env, check=True, timeout=60)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert hashlib.sha256(image.read_bytes()).digest() == input_digest
    reply = json.loads(done.stdout)
    assert reply["ok"]
    if observe:
        assert stamp.read_text() == str(list(blocks(lost)))
    recovered = output / "guest00"
    if "--read-only-outputs" in options and os.name != "nt":
        assert all((path.stat().st_mode & 0o777) == 0o444 for path in recovered.rglob("*") if path.is_file())
    if "--no-guest" in options:
        assert not (recovered / "guest.raw").exists()
    else:
        assert (recovered / "guest.raw").read_bytes() == guest
    if expect_live:
        assert (recovered / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    else:
        assert not list((recovered / "files-0").rglob("*"))
    report = json.loads((recovered / "report.json").read_bytes())
    if expected_bat is None:
        expected_bat = {str(index): (4 + index) * MIB for index in blocks(lost)}
    assert report["bat_entries_recovered"] == expected_bat
    with Image(recovered / "repaired.vhdx") as view:
        expected = guest if container_guest is None else container_guest
        assert view.size == len(expected) and view.read(0, view.size) == expected
    if checkpoint_copy is not None:
        rebuilt = recovered / "repaired.vhdx"
        assert rebuilt.read_bytes() == checkpoint_copy
        assert report["container_rebuild"]["differencing"]
        facts = report["container_rebuild"]
        with Image(rebuilt, "raw") as view:
            metadata = vhdx.parse(view.read)
        assert metadata.has_parent
        if missing_locator:
            assert metadata.parent_locator == {}
            assert facts["metadata_sources"]["parent_locator"] == "none"
            assert facts["parent_locator"] == (
                "differencing disk whose parent locator did not survive: written without one"
            )
        else:
            assert metadata.parent_locator
            assert facts["metadata_sources"]["parent_locator"] == "surviving metadata item"
            assert "parent_locator" not in facts
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    outputs = file_outputs(output)
    if rebuilt_headers or fresh_metadata:
        # Both implementations intentionally choose fresh GUIDs when rebuilding a header.
        container = bytearray((recovered / "repaired.vhdx").read_bytes())
        if rebuilt_headers:
            for header in (64 * 1024, 128 * 1024):
                assert vhdx.parse_header(container[header:header + 4096], header).valid
                container[header + 4:header + 8] = bytes(4)
                container[header + 16:header + 48] = bytes(32)
        if fresh_metadata:
            metadata = report["container_rebuild"]["metadata_offset"]
            entries, = struct.unpack_from("<H", container, metadata + 10)
            for entry in range(metadata + 32, metadata + 32 + entries * 32, 32):
                if container[entry:entry + 16] == rebuild.PAGE83.bytes_le:
                    offset, length = struct.unpack_from("<II", container, entry + 16)
                    assert length == 16
                    container[metadata + offset:metadata + offset + length] = bytes(length)
                    break
            else:
                raise AssertionError("rebuilt metadata lacks its page 83 identifier")
        digest = hashlib.sha256(container).hexdigest()
        outputs["guest00/repaired.vhdx"] = digest
        for record in manifest["outputs"]:
            if record["path"] == "guest00/repaired.vhdx":
                for algorithm in manifest["hash_algorithms"]:
                    record[algorithm] = hashlib.new(algorithm, container).hexdigest()
    comparison = reply["result"], manifest, outputs, done.stderr
    shutil.rmtree(output)
    return elapsed_ms, comparison


def standalone_edges(root, rust):
    image, guest, _ = setup_image(root, lost=(3, 5))
    _, python = cli(root, image, guest, "python", lost=(3, 5))
    _, native = cli(root, image, guest, "standalone", lost=(3, 5), rust=rust)
    assert native == python, (native, python)

    image, guest, _ = setup_image(root, lost=1)
    for start in (192 * 1024 + 4, 256 * 1024 + 4, 64 * 1024 + 4):
        with image.open("r+b") as output:
            output.seek(start)
            output.write(bytes(4))
    with image.open("r+b") as output:
        # A payload range with no structural anchors still requires a conservative verdict.
        output.seek(8 * MIB + 4096)
        altered = random.Random(517).randbytes(4096)
        output.write(altered)
    offset = 4 * MIB + 4096
    guest = guest[:offset] + altered + guest[offset + len(altered):]
    flags = ("--no-guest", "--no-hash-inputs", "--read-only-outputs", "--no-run-summary", "--extra-hashes")
    _, python = cli(root, image, guest, "python", lost=1, options=flags, rebuilt_headers=True)
    _, native = cli(root, image, guest, "standalone", lost=1, options=flags, rust=rust, rebuilt_headers=True)
    assert native == python, (native, python)

    # The failed entry is the one for the block that holds the boot sector and MFT record 0.
    image, guest, _ = setup_image(root)
    _, python = cli(root, image, guest, "python")
    _, native = cli(root, image, guest, "standalone", rust=rust)
    for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
        assert expected == actual, ("boot block entry lost", title, expected, actual)
    print("Standalone rebuilt separate BAT gaps and structural copies, kept conservative confidence through ciphertext, "
          "and placed the block of the boot sector and MFT by the guest's own seeds")


def stable_container(path, facts):
    """A rebuilt container without what each run chooses freshly: header GUIDs and the page 83 identifier."""
    container = bytearray(path.read_bytes())
    if "headers" in facts:
        for header in vhdx.HEADER_OFFSETS:
            assert vhdx.parse_header(container[header:header + 4096], header).valid
            container[header + 4:header + 8] = bytes(4)
            container[header + 16:header + 48] = bytes(32)
    if "metadata" in facts and facts["metadata_sources"]["page83"] == "new GUID":
        metadata = facts["metadata_offset"]
        entries, = struct.unpack_from("<H", container, metadata + 10)
        for entry in range(metadata + 32, metadata + 32 + entries * 32, 32):
            if container[entry:entry + 16] == rebuild.PAGE83.bytes_le:
                offset, length = struct.unpack_from("<II", container, entry + 16)
                container[metadata + offset:metadata + offset + length] = bytes(length)
    return bytes(container)


def whole_repair(root, image, launcher, options=()):
    """Everything one repair run reports and writes, for any number of reconstructed guests."""
    output = root / "repaired-all"
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    before = hashlib.sha256(image.read_bytes()).digest()
    done = subprocess.run([*launcher, "repair", str(image), "-o", str(output), "--format", "vhdx", "--extract",
                           "--write-container", "--json", *options],
                          cwd=ROOT, capture_output=True, env=env, timeout=120)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert hashlib.sha256(image.read_bytes()).digest() == before
    reply = json.loads(done.stdout)
    assert reply["ok"]
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    outputs = file_outputs(output)
    reports, media, rebuilt = {}, {}, {}
    for report in sorted(output.glob("guest*/report.json")):
        name = report.parent.name
        reports[name] = json.loads(report.read_bytes())
        if (report.parent / "guest.raw").exists():
            media[name] = (report.parent / "guest.raw").read_bytes()
        container = report.parent / "repaired.vhdx"
        if container.exists():
            with Image(container) as view:
                rebuilt[name] = view.read(0, view.size)
            stable = stable_container(container, reports[name]["container_rebuild"])
            outputs[f"{name}/repaired.vhdx"] = hashlib.sha256(stable).hexdigest()
            for record in manifest["outputs"]:
                if record["path"] == f"{name}/repaired.vhdx":
                    for algorithm in manifest["hash_algorithms"]:
                        record[algorithm] = hashlib.new(algorithm, stable).hexdigest()
    shutil.rmtree(output)
    return dict(stdout=reply["result"], reports=reports, manifest=manifest, files=outputs, stderr=done.stderr,
                media=media, rebuilt=rebuilt)


def same_repair(root, image, rust, case, options=()):
    python = whole_repair(root, image, [sys.executable, "-m", "amanecer"], options)
    native = whole_repair(root, image, [str(rust)], options)
    for title, expected in python.items():
        assert expected == native[title], (case, title, expected, native[title])
    return python


def lose_entries(image, lost, identifier=True):
    with image.open("r+b") as stream:
        if identifier:
            stream.write(b"bad-vhdx")
        for index in lost:
            stream.seek(3 * MIB + index * 8)
            stream.write(b"\xff" * 8)


def every_geometry(root, rust):
    """Inputs outside the one shape of intact neighbours, one guest and one MFT: each is repaired the same."""
    volume, *_ = fixture(root)
    guest = volume.read_bytes()
    image = root / "geometry.vhdx"
    blocks = {offset // MIB: (guest[offset:offset + MIB], None) for offset in range(0, len(guest), MIB)}

    # Two NTFS volumes behind one partition table; the first block of the second lost its entry.
    sectors = len(guest) // 512
    table = bytearray(MIB)
    table[510:512] = b"\x55\xaa"
    disk = bytearray()
    for index, serial in enumerate((0x11, 0x22)):
        start = 2048 + index * sectors
        table[446 + 16 * index + 4] = 7
        struct.pack_into("<II", table, 446 + 16 * index + 8, start, sectors)
        part = bytearray(guest)
        struct.pack_into("<I", part, 0x1c, start)
        part[0x48] ^= serial
        if guest[-512:] == guest[:512]:
            part[-512:] = part[:512]
        disk += part
    disk = bytes(table) + bytes(disk)
    write_vhdx(image, len(disk), MIB, {offset // MIB: (disk[offset:offset + MIB], None)
                                       for offset in range(0, len(disk), MIB)})
    lose_entries(image, (9, 12))
    got = same_repair(root, image, rust, "two guest volumes")
    assert {offset for facts in got["reports"].values() for offset in facts["guest_ntfs_volumes"]} == {MIB, 9 * MIB}
    assert len(got["reports"]) >= 2 and got["media"]["guest00"] == disk
    assert all(any("files {" in line for line in got["stdout"]["lines"] if f"volume {offset:#x}" in line)
               for offset in (MIB, 9 * MIB))

    # An older copy of the block with MFT record 0 lies in a slot that no entry names.
    write_vhdx(image, len(guest), MIB, blocks)
    with image.open("ab") as stream:
        stream.write(guest[:MIB])
    lose_entries(image, (3,))
    got = same_repair(root, image, rust, "two copies of MFT record 0")
    assert len(got["reports"]) == 2
    assert {facts["format_details"]["mft0_host"] for facts in got["reports"].values()} == {
        4 * MIB + 16 * 1024, 12 * MIB + 16 * 1024}
    assert all(media == guest for media in got["media"].values())
    assert all(facts["bat_entries_recovered"] == {"3": 7 * MIB} for facts in got["reports"].values())

    # Several blocks that the BAT says are not present, and two entries that failed.
    empty = [index for index, (data, _) in blocks.items() if not any(data)]
    stored = {index: value for index, value in blocks.items() if index not in empty}
    size = len(guest) + 2 * MIB
    write_vhdx(image, size, MIB, stored)
    kept = sorted(stored)
    lose_entries(image, (kept[1], kept[-1]))
    got = same_repair(root, image, rust, "several absent blocks")
    absent = empty + [len(blocks), len(blocks) + 1]
    facts = got["reports"]["guest00"]
    assert facts["format_details"]["examination"]["absent"] == absent and len(absent) > 1
    assert facts["format_details"]["absent_blocks"] == "{" + ", ".join(map(str, absent)) + "}"
    assert got["media"]["guest00"] == guest + bytes(2 * MIB) == got["rebuilt"]["guest00"]

    # The file ends inside its last payload slot.
    write_vhdx(image, len(guest), MIB, blocks)
    lose_entries(image, (1,))
    cut = 300_000
    with image.open("r+b") as stream:
        stream.truncate(image.stat().st_size - cut)
    got = same_repair(root, image, rust, "truncated payload slot")
    assert got["media"]["guest00"] == guest[:-cut] + bytes(cut)
    assert got["reports"]["guest00"]["bat_entries_recovered"] == {"1": 5 * MIB}

    # A virtual size that is no multiple of the block size.
    write_vhdx(image, len(guest) - 4096, MIB, blocks)
    lose_entries(image, (1,))
    got = same_repair(root, image, rust, "virtual size inside a block")
    assert got["media"]["guest00"] == guest[:-4096]
    assert got["reports"]["guest00"]["bat_entries_recovered"] == {"1": 5 * MIB}

    # Blocks stored out of order: no failed entry has a slot that follows from its neighbours'.
    order = [3, 0, 6, 1, 7, 2, 5, 4]
    write_vhdx(image, len(guest), MIB, blocks, order=order)
    lose_entries(image, (0, 5, 6))
    got = same_repair(root, image, rust, "failed entries without adjacent slots")
    media = got["media"]["guest00"]
    assert media[:MIB] == guest[:MIB]
    assert all(media[at:at + MIB] in (guest[at:at + MIB], bytes(MIB)) for at in range(0, len(guest), MIB))
    assert got["reports"]["guest00"]["bat_entries_recovered"].get("0") == (4 + order.index(0)) * MIB

    # A BAT entry that passes its checks names the slot where the log would go; no header survives.
    write_vhdx(image, len(guest), MIB, blocks)
    lose_entries(image, (3,))
    spare = empty[0]
    with image.open("r+b") as stream:
        stream.seek(3 * MIB + spare * 8)
        stream.write(struct.pack("<Q", MIB | 6))
        for header in vhdx.HEADER_OFFSETS:
            stream.seek(header)
            stream.write(bytes(4096))
    got = same_repair(root, image, rust, "log slot taken by a payload block")
    facts = got["reports"]["guest00"]["container_rebuild"]
    # The log goes to the first slot that no entry names: the one the redirected entry left.
    assert (facts["log"], facts["log_offset"], facts["headers"]) == (
        "free slot", (4 + spare) * MIB, "rebuilt (none survived)")
    assert got["rebuilt"]["guest00"] == got["media"]["guest00"] == guest

    # Metadata items that are present but hold no usable value are rebuilt, not copied or refused.
    write_vhdx(image, len(guest), MIB, blocks)
    lose_entries(image, (3,))
    with Image(image, "raw") as view:
        table = view.read(2 * MIB, 65536)
    count, = struct.unpack_from("<H", table, 10)
    with image.open("r+b") as stream:
        for entry in range(32, 32 + count * 32, 32):
            offset, _ = struct.unpack_from("<II", table, entry + 16)
            if table[entry:entry + 16] == vhdx.MD_LOGICAL_SECTOR.bytes_le:
                stream.seek(2 * MIB + offset)
                stream.write(struct.pack("<I", 520))
            elif table[entry:entry + 16] == vhdx.MD_PHYSICAL_SECTOR.bytes_le:
                stream.seek(2 * MIB + entry + 20)
                stream.write(struct.pack("<I", 2))
    got = same_repair(root, image, rust, "unusable metadata items")
    facts = got["reports"]["guest00"]["container_rebuild"]
    assert facts["metadata"] == "rebuilt" and (facts["logical_sector"], facts["physical_sector"]) == (512, 4096)
    assert facts["metadata_sources"]["logical_sector"] == "default 512"
    assert facts["metadata_sources"]["physical_sector"] == "default 4096"
    assert got["rebuilt"]["guest00"] == guest

    # A stored virtual disk size beyond what the format allows did not survive.
    write_vhdx(image, len(guest), MIB, blocks)
    lose_entries(image, (3,))
    with image.open("r+b") as stream:
        for entry in range(32, 32 + count * 32, 32):
            if table[entry:entry + 16] == vhdx.MD_VIRTUAL_DISK_SIZE.bytes_le:
                stream.seek(2 * MIB + struct.unpack_from("<I", table, entry + 16)[0])
                stream.write(struct.pack("<Q", 1 << 62))
    got = same_repair(root, image, rust, "virtual size beyond the format")
    facts = got["reports"]["guest00"]
    assert facts["virtual_size"] == len(guest) and got["media"]["guest00"] == guest
    assert facts["format_details"]["examination"]["virtual_size"] == len(guest)
    assert facts["container_rebuild"]["metadata"] == "rebuilt"
    assert facts["container_rebuild"]["metadata_sources"]["virtual_disk_size"] == (
        "NTFS volume size + backup boot sector")
    assert got["rebuilt"]["guest00"] == guest

    # A damaged boot sector names a volume offset far beyond the virtual disk.
    moved = bytearray(guest)
    struct.pack_into("<I", moved, 0x1c, 0x10000000)
    write_vhdx(image, len(guest), MIB, {offset // MIB: (bytes(moved[offset:offset + MIB]), None)
                                        for offset in range(0, len(guest), MIB)})
    lose_entries(image, (0,))
    got = same_repair(root, image, rust, "volume offset beyond the disk")
    assert [0] in [facts["guest_ntfs_volumes"] for facts in got["reports"].values()]
    assert any(piece["file_offset"] >= len(guest) for facts in got["reports"].values()
               for piece in facts["fragments"])
    assert all(piece["file_offset"] < len(guest) or piece["source"].startswith("seed")
               for facts in got["reports"].values() for piece in facts["fragments"])

    # The one surviving header cannot be followed by a newer one: the guest is still recovered.
    write_vhdx(image, len(guest), MIB, blocks)
    lose_entries(image, (3,))
    with image.open("r+b") as stream:
        stream.seek(vhdx.HEADER_OFFSETS[0])
        stream.write(rebuild.header(2 ** 64 - 1, UUID(int=1), UUID(int=2), MIB, MIB))
        stream.seek(vhdx.HEADER_OFFSETS[1])
        stream.write(bytes(4096))
    got = same_repair(root, image, rust, "container that cannot be rebuilt")
    assert ("   repaired.vhdx not written: the surviving structures leave no valid block size, disk size or "
            "header sequence") in got["stdout"]["lines"]
    assert not got["rebuilt"] and "container_rebuild" not in got["reports"]["guest00"]
    assert got["media"]["guest00"] == guest
    assert got["reports"]["guest00"]["bat_entries_recovered"] == {"3": 7 * MIB}
    print("Standalone repaired two volumes, two MFT copies, absent and truncated blocks, entries without adjacent "
          "slots, unusable metadata items and containers that cannot be rebuilt, as the reference does")


def generic_capture(root, image, guest, launcher, flags, mft_missing=False, vhdx_without_bat=False):
    output = root / "generic-repaired"
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    before = hashlib.sha256(image.read_bytes()).hexdigest()
    reply = subprocess.run(
        [*launcher, "repair", str(image), "-o", str(output), "--extract", "--json", *flags],
        cwd=ROOT, capture_output=True, env=env, timeout=60,
    )
    assert reply.returncode == 0, (reply.stdout, reply.stderr)
    assert hashlib.sha256(image.read_bytes()).hexdigest() == before
    got = json.loads(reply.stdout)
    recovered = output / "guest00"
    assert got["ok"]
    if not mft_missing:
        assert (recovered / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    assert not (recovered / "repaired.vhdx").exists()
    media = recovered / "guest.raw"
    if "--no-guest" in flags:
        assert not media.exists()
    else:
        assert media.read_bytes() == guest + bytes(MIB)
    report = json.loads((recovered / "report.json").read_bytes())
    kind = "vhdx-repair" if vhdx_without_bat else "guest-dense" if mft_missing else "repair"
    assert report["container"] == kind
    assert (report["format_details"]["mft0_host"] is None) == mft_missing
    if vhdx_without_bat:
        assert report["bat_entries_recovered"] == {}
        assert report["format_details"]["examination"]["bat_offset"] is None
    else:
        assert "bat_entries_recovered" not in report
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    snapshot = got["result"], report, manifest, file_outputs(output), reply.stderr
    shutil.rmtree(output)
    return snapshot


def generic_repair(root, rust):
    image, guest, original = setup_image(root, lost=None)
    # Destroy all of the container's identifying metadata while preserving its payload.
    image.write_bytes(bytes(4 * MIB) + original[4 * MIB:])
    for flags in ((), ("--format", "other", "--write-container", "--no-guest")):
        python = generic_capture(root, image, guest, [sys.executable, "-m", "amanecer"], flags)
        native = generic_capture(root, image, guest, [str(rust)], flags)
        for title, expected, actual in zip(("stdout", "report", "manifest", "files", "stderr"),
                                            python, native, strict=True):
            assert expected == actual, (flags, title, expected, actual)
    # The mirror does not provide enough adjacent records to identify a complete MFT copy.
    with image.open("r+b") as stream:
        stream.seek(4 * MIB + 16 * 1024)
        stream.write(bytes(1024))
    flags = ("--no-guest",)
    python = generic_capture(root, image, guest, [sys.executable, "-m", "amanecer"],
                             flags, mft_missing=True)
    native = generic_capture(root, image, guest, [str(rust)], flags, mft_missing=True)
    for title, expected, actual in zip(("stdout", "report", "manifest", "files", "stderr"),
                                        python, native, strict=True):
        assert expected == actual, (title, expected, actual)
    print("Standalone repaired payload with all container metadata lost; bytes, guest verdicts, and manifests match")


def metadata_rebuild(root, rust):
    for damage, lost in (("signature", 3), ("table", 3), ("both region copies", 5)):
        image, guest, _ = setup_image(root, lost=lost)
        with image.open("r+b") as stream:
            stream.seek(2 * MIB)
            stream.write(bytes(8 if damage == "signature" else MIB))
            if damage == "both region copies":
                stream.seek(192 * 1024)
                stream.write(bytes(128 * 1024))
        fresh = damage != "signature"
        _, python = cli(root, image, guest, "python", lost=lost, fresh_metadata=fresh)
        _, native = cli(root, image, guest, "standalone", lost=lost, rust=rust, fresh_metadata=fresh)
        for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
            assert expected == actual, (damage, title, expected, actual)
    print("Standalone rebuilt missing VHDX metadata using surviving items, BAT spacing, and the recovered guest")


def unusable_bat(root, rust):
    lost = tuple(range(8))
    image, guest, original = setup_image(root, lost=lost)
    _, python = cli(root, image, guest, "python", lost=lost)
    _, native = cli(root, image, guest, "standalone", lost=lost, rust=rust)
    for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
        assert expected == actual, ("all BAT words invalid", title, expected, actual)
    with image.open("r+b") as stream:
        stream.seek(3 * MIB)
        stream.write(bytes(MIB))
    boot_and_mft = bytearray(len(guest))
    boot_and_mft[:512] = guest[:512]
    mft, length = 16 * 1024, 8 * 1024
    boot_and_mft[mft:mft + length] = guest[mft:mft + length]
    absent = dict(lost=(), container_guest=bytes(len(guest)), expect_live=False)
    _, python = cli(root, image, boot_and_mft, "python", **absent)
    _, native = cli(root, image, boot_and_mft, "standalone", rust=rust, **absent)
    for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
        assert expected == actual, ("all BAT words absent", title, expected, actual)
    header_end = 192 * 1024
    image.write_bytes(b"bad-vhdx" + original[8:header_end] + bytes(4 * MIB - header_end) + original[4 * MIB:])
    flags = ("--write-container",)
    python = generic_capture(root, image, guest, [sys.executable, "-m", "amanecer"],
                             flags, vhdx_without_bat=True)
    native = generic_capture(root, image, guest, [str(rust)], flags, vhdx_without_bat=True)
    for title, expected, actual in zip(("stdout", "report", "manifest", "files", "stderr"),
                                        python, native, strict=True):
        assert expected == actual, ("no BAT location", title, expected, actual)

    order = [7, 5, 0, 4, 2, 6, 1, 3]
    payload = {index: (guest[index * MIB:(index + 1) * MIB], None) for index in order}
    write_vhdx(image, len(guest), MIB, payload, order=order)
    with image.open("r+b") as stream:
        stream.write(b"bad-vhdx")
        stream.seek(3 * MIB)
        stream.write(b"\xff" * (len(order) * 8))
    restored = (0, 1, 3, 7)
    expected_bat = {str(index): (4 + order.index(index)) * MIB for index in restored}
    expected_guest = b"".join(payload[index][0] if index in restored else bytes(MIB)
                              for index in range(len(order)))
    _, python = cli(root, image, expected_guest, "python", expected_bat=expected_bat)
    _, native = cli(root, image, expected_guest, "standalone", rust=rust, expected_bat=expected_bat)
    assert any("payload slot grid inferred" in line for line in native[0]["lines"])
    for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
        assert expected == actual, ("shuffled blocks with invalid BAT", title, expected, actual)
    print("Standalone repaired recognized VHDX with an entirely invalid BAT or no BAT location")


def differencing_repair(root, rust):
    volume, *_ = fixture(root)
    guest = volume.read_bytes()
    parent, checkpoint = root / "repair-parent.vhdx", root / "repair-child.avhdx"
    parent_guid = UUID(int=0x1234)
    payload = {index: (guest[index * MIB:(index + 1) * MIB], None)
               for index in range(len(guest) // MIB)}
    parent_payload = dict(payload)
    assert not any(guest[2 * MIB:3 * MIB])
    parent_payload[2] = (b"from parent only".ljust(MIB, b"P"), None)
    write_vhdx(parent, len(guest), MIB, parent_payload, dwg=parent_guid)
    child_payload = dict(payload)
    del child_payload[2]
    # Bytes exist physically in the child outside its recorded sector bitmap.
    start, end = 64 * 1024, 65 * 1024
    assert not any(guest[start:end])
    raw_guest = guest[:start] + b"outside child bitmap".ljust(end - start, b"X") + guest[end:]
    child_payload[0] = (raw_guest[:MIB], [(0, start), (end, MIB)])
    write_vhdx(checkpoint, len(guest), MIB, child_payload, has_parent=True,
               locator={"relative_path": parent.name, "parent_linkage": f"{{{parent_guid}}}"})
    original = checkpoint.read_bytes()
    checkpoint.write_bytes(b"bad-vhdx" + original[8:])
    checkpoint.chmod(0o444)
    parent.chmod(0o444)
    parent_before = hashlib.sha256(parent.read_bytes()).digest()
    repaired = rebuild.file_identifier() + original[64 * 1024:]
    opts = dict(lost=(), container_guest=guest, checkpoint_copy=repaired)
    _, python = cli(root, checkpoint, raw_guest, "python", **opts)
    _, native = cli(root, checkpoint, raw_guest, "standalone", rust=rust, **opts)
    for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
        assert expected == actual, ("differencing child", title, expected, actual)
    original_verdicts = python[2]["guest00/files-0.csv"]
    assert hashlib.sha256(parent.read_bytes()).digest() == parent_before
    print("Stand-alone repair matched Python's raw-child view and preserved VHDX parent locator and sector bitmap")

    metadata = 2 * MIB
    without_locator = bytearray(original)
    count, = struct.unpack_from("<H", without_locator, metadata + 10)
    for entry in range(metadata + 32, metadata + 32 + count * 32, 32):
        if without_locator[entry:entry + 16] == vhdx.MD_PARENT_LOCATOR.bytes_le:
            start, length = struct.unpack_from("<II", without_locator, entry + 16)
            without_locator[metadata + start:metadata + start + length] = bytes(length)
            without_locator[entry:entry + 32] = bytes(32)
            break
    else:
        raise AssertionError("test checkpoint lacks its recorded parent locator")
    items = rebuild.read_items(lambda offset, length: original[offset:offset + length], metadata)
    recovered_metadata = rebuild.metadata_region(
        MIB, False, True, len(guest), 512, 4096, items[rebuild.PAGE83], None,
    )
    for damaged_signature in (False, True):
        acquired = bytearray(without_locator)
        acquired[:8] = b"bad-vhdx"
        rebuilt = bytearray(without_locator)
        rebuilt[:64 * 1024] = rebuild.file_identifier()
        if damaged_signature:
            acquired[metadata:metadata + 8] = bytes(8)
            rebuilt[metadata:metadata + MIB] = recovered_metadata
        path = root / f"repair-child-lost-locator-{int(damaged_signature)}.avhdx"
        path.write_bytes(acquired)
        path.chmod(0o444)
        opts = dict(lost=(), container_guest=guest, checkpoint_copy=rebuilt, missing_locator=True)
        _, python = cli(root, path, raw_guest, "python", **opts)
        _, native = cli(root, path, raw_guest, "standalone", rust=rust, **opts)
        assert python[2]["guest00/files-0.csv"] == original_verdicts
        for title, expected, actual in zip(("stdout", "manifest", "files", "stderr"), python, native, strict=True):
            assert expected == actual, ("lost parent locator", damaged_signature, title, expected, actual)
    assert hashlib.sha256(parent.read_bytes()).digest() == parent_before
    print("Stand-alone repair matched Python when the locator alone or its metadata signature were lost")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-repair-") as folder:
        root = Path(folder)
        lost = 3 if args.rust else 0
        image, guest, original = setup_image(root, lost=lost)
        examinations(root, original)
        direct_kernels()
        _, expected = cli(root, image, guest, "python", lost=lost)
        _, checked = cli(root, image, guest, "rust", lost=lost, observe=True)
        assert checked == expected
        print("VHDX repair matched rebuilt guest and container bytes, file verdicts, and manifest")
        if args.rust:
            _, standalone = cli(root, image, guest, "standalone", lost=lost, rust=args.rust)
            if standalone != expected:
                for label, py, rs in zip(("result", "manifest", "files", "stderr"), expected, standalone, strict=True):
                    if py != rs:
                        print(label, "Python", py, "Rust", rs, sep="\n")
                raise AssertionError("standalone repair differs from Python")
            print("Standalone VHDX repair matched the same bytes, verdicts, and manifest")
        if args.repeats:
            samples = {engine: [] for engine in ("python", "rust")}
            if args.rust:
                samples["standalone"] = []
            for i in range(args.repeats):
                for engine in samples if i % 2 == 0 else reversed(samples):
                    elapsed, actual = cli(root, image, guest, engine, lost=lost, rust=args.rust)
                    assert actual == expected
                    samples[engine].append(round(elapsed, 4))
            medians = {engine: statistics.median(values) for engine, values in samples.items()}
            print("VHDX repair median ms", medians)
            if args.output:
                result = dict(platform=platform.platform(), python=platform.python_version(),
                              repeats=args.repeats, input_bytes=image.stat().st_size, guest_bytes=len(guest),
                              median_ms=medians, samples_ms=samples)
                args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        if args.rust:
            standalone_edges(root, args.rust)
            every_geometry(root, args.rust)
            generic_repair(root, args.rust)
            metadata_rebuild(root, args.rust)
            unusable_bat(root, args.rust)
            differencing_repair(root, args.rust)


if __name__ == "__main__":
    main()
