"""Check the Rust MFT scanner through the NTFS undelete command."""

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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "fuzz"), str(ROOT / "tests" / "gen")]

from amanecer.fs import ntfs  # noqa: E402
from amanecer.core.image import Image  # noqa: E402
from amanecer.fs.deleted.ntfs import allocation, deleted, scan_native  # noqa: E402
from amanecer_engine import decode_ntfs_compressed, discover_ntfs_deleted, list_ntfs_files, parse_ntfs_records  # noqa: E402
import sparse  # noqa: E402
from diffgen import write_vhdx  # noqa: E402

PAYLOAD = b"amanecer NTFS resident recovery fixture.\n"
NAME = "resident-café.txt"
LIVE_NAME = "/vacant/live-café.txt"
COMPRESSED = "/compact.bin"
DECODED = b"A" * 4096 + b"B" * 4096


def resident_attr(kind, value, attr_id):
    length = (24 + len(value) + 7) & ~7
    attr = bytearray(length)
    struct.pack_into("<II", attr, 0, kind, length)
    struct.pack_into("<HIH", attr, 14, attr_id, len(value), 24)
    attr[24:24 + len(value)] = value
    return attr


def filename_value(name, parent, size):
    name = name.encode("utf-16-le")
    filename = bytearray(66) + name
    struct.pack_into("<Q", filename, 0, parent)
    struct.pack_into("<QQ", filename, 40, size, size)
    filename[64:66] = bytes((len(name) // 2, 1))
    return filename


def nonresident_attr(kind, name, start_vcn, cluster, logical_size, compressed=False):
    name = name.encode("utf-16-le")
    run = bytes((0x21, 1)) + struct.pack("<h", cluster)
    if compressed:
        run += b"\x01\x01"
    run += b"\0"
    mapping_start = (64 + len(name) + 7) & ~7
    attr = bytearray((mapping_start + len(run) + 7) & ~7)
    struct.pack_into("<IIBBH", attr, 0, kind, len(attr), 1, len(name) // 2, 64)
    struct.pack_into("<QQH", attr, 16, start_vcn, start_vcn + int(compressed), mapping_start)
    struct.pack_into("<QQQ", attr, 40, 4096, logical_size, logical_size)
    attr[64:64 + len(name)] = name
    attr[mapping_start:mapping_start + len(run)] = run
    if compressed:
        struct.pack_into("<H", attr, 12, 1)
        attr[34] = 1
    return attr


def put_fixups(block, sector_size, at):
    nsectors = len(block) // sector_size
    struct.pack_into("<HH", block, 4, at, nsectors + 1)
    block[at:at + 2] = b"\x54\x18"
    for i in range(1, nsectors + 1):
        end = i * sector_size
        block[at + i * 2:at + i * 2 + 2] = block[end - 2:end]
        block[end - 2:end] = block[at:at + 2]


def mft_record(number, record_size, sector_size, attrs, flags=0, base=0):
    record = bytearray(record_size)
    record[:4] = b"FILE"
    first = 64
    record[first:first + len(attrs)] = attrs
    struct.pack_into("<I", record, first + len(attrs), 0xffffffff)
    struct.pack_into("<HHHH", record, 16, 3, 0, first, flags)
    struct.pack_into("<II", record, 24, first + len(attrs) + 8, record_size)
    struct.pack_into("<Q", record, 32, base)
    struct.pack_into("<I", record, 44, number)
    put_fixups(record, sector_size, 48)
    return record


def index_slack(directory, sector_size, index_size):
    key = filename_value("index-only.txt", directory, 77)
    for offset in (8, 16, 24, 32):
        struct.pack_into("<Q", key, offset, 130000000000000000)
    block = bytearray(index_size)
    block[:4] = b"INDX"
    struct.pack_into("<III", block, 24, 40, 152, index_size - 24)
    entry_at = 176
    struct.pack_into("<QHH", block, entry_at, (1 << 48) | 16, 112, len(key))
    block[entry_at + 16:entry_at + 16 + len(key)] = key
    put_fixups(block, sector_size, 40)
    return block


def split_mft_bitmap(disk, volume):
    """Move $MFT's only bitmap attribute into an extension FILE record."""
    size, sector = volume.boot.record_size, volume.boot.bytes_per_sector
    start = volume.mft_offset(0)
    raw = bytearray(disk[start:start + size])
    assert ntfs.apply_fixups(raw, sector)
    first, = struct.unpack_from("<H", raw, 20)
    offset = first
    keep, bitmap = bytearray(), None
    while offset + 16 <= size:
        kind, n = struct.unpack_from("<II", raw, offset)
        if kind == 0xffffffff:
            break
        assert 16 <= n <= size - offset
        if kind == ntfs.AT_BITMAP:
            assert bitmap is None
            bitmap = raw[offset:offset + n]
        else:
            keep += raw[offset:offset + n]
        offset += n
    assert bitmap is not None
    slot = 19
    entry = struct.pack("<IHBBQQH", ntfs.AT_BITMAP, 32, 0, 0, 0, (3 << 48) | slot, 0)
    keep += resident_attr(ntfs.AT_ATTRIBUTE_LIST, entry.ljust(32, b"\0"), 7)
    disk[start:start + size] = mft_record(0, size, sector, keep, flags=1)
    start = volume.mft_offset(slot)
    disk[start:start + size] = mft_record(slot, size, sector, bitmap, flags=1, base=3 << 48)


def fixture(root):
    packed = ROOT / "tests" / "fuzz" / "corpus" / "ntfs.raw.seed"
    image_size, segments = sparse.unpack(packed.read_bytes())
    disk = bytearray(image_size)
    for offset, piece in segments:
        disk[offset:offset + len(piece)] = piece

    def read(offset, n):
        return bytes(disk[offset:offset + n]).ljust(n, b"\0")

    volume = ntfs.GuestVolume(read, 0)
    size = volume.boot.record_size
    sector = volume.boot.bytes_per_sector
    start = volume.mft_offset(20)
    logfile = volume.mft_offset(2)
    deleted = bytearray(disk[logfile:logfile + size])
    flags, = struct.unpack_from("<H", deleted, 22)
    struct.pack_into("<H", deleted, 22, flags & ~1)
    struct.pack_into("<I", deleted, 44, 20)
    disk[start:start + size] = deleted
    resident = volume.mft_offset(21)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(NAME, 5, len(PAYLOAD)), 0)
             + resident_attr(ntfs.AT_DATA, PAYLOAD, 1))
    disk[resident:resident + size] = mft_record(21, size, sector, attrs)

    free = [o // volume.cluster for o, length in volume.free_extents() if length >= 4 * volume.cluster]
    assert free
    index_cluster = free[0]
    cluster0, cluster1 = index_cluster + 1, index_cluster + 2
    index = volume.mft_offset(17)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value("vacant", 5, 0), 0)
             + nonresident_attr(ntfs.AT_INDEX_ALLOCATION, "$I30", 0, index_cluster, volume.cluster))
    disk[index:index + size] = mft_record(17, size, sector, attrs, flags=3)
    live = volume.mft_offset(18)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value("live-café.txt", (3 << 48) | 17, len(PAYLOAD)), 0)
             + resident_attr(ntfs.AT_DATA, PAYLOAD, 1))
    disk[live:live + size] = mft_record(18, size, sector, attrs, flags=1)
    folder_index = index_cluster * volume.cluster
    disk[folder_index:folder_index + volume.boot.index_size] = index_slack(17, sector, volume.boot.index_size)
    start_vcn = 2
    file_size = 3 * volume.cluster
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value("gapped.bin", (7 << 48) | 17, file_size), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, cluster0, file_size))
    base = volume.mft_offset(22)
    disk[base:base + size] = mft_record(22, size, sector, attrs)
    ext = volume.mft_offset(23)
    attrs = nonresident_attr(ntfs.AT_DATA, "", start_vcn, cluster1, file_size)
    disk[ext:ext + size] = mft_record(23, size, sector, attrs, base=22)
    compressed_cluster = index_cluster + 3
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(COMPRESSED[1:], 5, len(DECODED)), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, compressed_cluster, len(DECODED), compressed=True))
    compressed_record = volume.mft_offset(16)
    disk[compressed_record:compressed_record + size] = mft_record(16, size, sector, attrs, flags=1)
    compressed_data = b"".join(struct.pack("<HBBH", 0xb003, 2, b, 4092) for b in b"AB")
    offset = compressed_cluster * volume.cluster
    disk[offset:offset + volume.cluster] = compressed_data.ljust(volume.cluster, b"\0")
    assert volume.mft_in_use()
    split_mft_bitmap(disk, volume)
    mft_bitmap = next(attr for attr in volume.record(0).attrs if attr.type == ntfs.AT_BITMAP)
    assert not mft_bitmap.resident and mft_bitmap.runs
    mft_bitmap_start = mft_bitmap.runs[0][1] * volume.cluster
    disk[mft_bitmap_start + 2] |= 0x07
    assert {16, 17, 18} <= volume.mft_in_use()
    path = root / "ntfs.img"
    path.write_bytes(disk)
    native = discover_ntfs_deleted(read, 0)
    assert native is not None and any(row[1] == "/vacant/index-only.txt" for row in native[0])
    live = list_ntfs_files(read, 0)
    assert live is not None and (LIVE_NAME, len(PAYLOAD), [], PAYLOAD, None) in live
    assert any(f[0] == COMPRESSED and f[4] == ("lznt1", 8192) for f in live)
    assert list_ntfs_files(lambda offset, length: bytearray(read(offset, length)), 0) is None
    expected = allocation(volume)
    assert native[1] == (expected.unit, expected.n, expected.bm)
    bitmap = volume.record(6).data_attr()
    bitmap_start = bitmap.runs[0][1] * volume.cluster
    index, bit = divmod(volume.boot.mft_lcn, 8)
    previous = disk[bitmap_start + index]
    disk[bitmap_start + index] &= ~(1 << bit)
    assert allocation(volume) is None
    damaged = discover_ntfs_deleted(read, 0)
    assert damaged is not None and damaged[1] is None
    disk[bitmap_start + index] = previous
    return path, volume, bytes(disk[logfile:logfile + size]), bytes(disk[resident:resident + size]), size, sector


def mapping_pair(length, lcn_step=None, length_bytes=1, step_bytes=1):
    if lcn_step is None:
        return bytes((length_bytes,)) + length.to_bytes(length_bytes, "little")
    return (bytes((step_bytes << 4 | length_bytes,)) + length.to_bytes(length_bytes, "little")
            + lcn_step.to_bytes(step_bytes, "little", signed=True))


def mapped_attr(pairs, logical_size, start_vcn=0):
    """An unnamed non-resident $DATA attribute with the mapping pairs given."""
    attr = bytearray((64 + len(pairs) + 8) & ~7)
    struct.pack_into("<IIBBH", attr, 0, ntfs.AT_DATA, len(attr), 1, 0, 64)
    struct.pack_into("<QQH", attr, 16, start_vcn, start_vcn, 64)
    struct.pack_into("<QQQ", attr, 40, logical_size, logical_size, logical_size)
    attr[64:64 + len(pairs)] = pairs
    return attr


def damaged(root, image):
    """Copies of the fixture, each with one stale or damaged record of the kind a used disk holds:
    {name: (image, path of the deleted file it adds, its status, its recovered bytes)}. The last
    two have a system file placed before the volume and add no file."""
    disk = bytearray(image.read_bytes())
    volume = ntfs.GuestVolume(lambda offset, n: bytes(disk[offset:offset + n]).ljust(n, b"\0"), 0)
    size, sector, cluster = volume.boot.record_size, volume.boot.bytes_per_sector, volume.cluster
    start, length = max(volume.free_extents(), key=lambda extent: extent[1])
    lcn = (start + length) // cluster - 2
    kept = (b"kept " * cluster)[:2 * cluster]
    disk[lcn * cluster:(lcn + 2) * cluster] = kept
    assert volume.mft_offset(27) is not None
    cases = {}

    def case(name, records, status=None, content=None):
        changed = bytearray(disk)
        for number, raw in records.items():
            offset = volume.mft_offset(number)
            changed[offset:offset + size] = raw
        path = root / f"damaged-{name}.img"
        path.write_bytes(changed)
        cases[name] = path, f"/{name}.bin", status, content

    def deleted(name, pairs):
        attrs = resident_attr(ntfs.AT_FILE_NAME, filename_value(f"{name}.bin", 5, len(kept)), 0)
        return mft_record(26, size, sector, attrs + mapped_attr(pairs, len(kept)))

    # An attribute whose header the end of the record cuts short, after a whole resident file.
    attrs = bytearray(resident_attr(ntfs.AT_FILE_NAME, filename_value("cut.bin", 5, 5), 0)
                      + resident_attr(ntfs.AT_DATA, b"whole", 1))
    last = len(attrs) - 32
    stub = size - 16 - 64
    struct.pack_into("<I", attrs, last + 4, stub - last)
    attrs += bytes(stub - len(attrs)) + struct.pack("<II", ntfs.AT_DATA, 16) + bytes(8)
    raw = bytearray(size)
    raw[:4] = b"FILE"
    raw[64:64 + len(attrs)] = attrs
    struct.pack_into("<HHHH", raw, 16, 3, 0, 64, 0)
    struct.pack_into("<III", raw, 24, size, size, 0)
    struct.pack_into("<I", raw, 44, 26)
    put_fixups(raw, sector, 48)
    # The $MFT bitmap still marks record 26 in use, so its resident content is not taken as whole.
    case("cut", {26: raw}, "partial", b"whole")
    far = 1 << 70
    # Mapping pair fields wider than eight bytes: small values, then a length past 64 bits.
    case("wide", {26: deleted("wide", mapping_pair(2, lcn, 9, 9))}, "complete (unchecked)", kept)
    case("long", {26: deleted("long", mapping_pair(far, lcn, 9, 2))}, "complete (unchecked)", kept)
    # Runs that start before the volume, or past what a 64-bit offset reaches: no location.
    case("before", {26: deleted("before", mapping_pair(2, -5))}, "lost")
    case("past", {26: deleted("past", mapping_pair(2, 1 << 60, 1, 8))}, "lost")
    step = (1 << 63) - 1
    case("sum", {26: deleted("sum", mapping_pair(1, step, 1, 8) + mapping_pair(1, step, 1, 8))}, "lost")
    # An LCN that leaves the 64-bit range and comes back: the second cluster is where it says.
    pairs = mapping_pair(1, far, 1, 9) + mapping_pair(1, lcn + 1 - far, 1, 9)
    case("back", {26: deleted("back", pairs)}, "partial", bytes(cluster) + kept[cluster:])
    # Run lengths that add up past 64 bits, with a later segment in an extension record.
    pairs = mapping_pair(1 << 63, None, 8) + mapping_pair(1 << 63, None, 8) + mapping_pair(2, lcn, 1, 2)
    later = mapped_attr(mapping_pair(1, lcn, 1, 2), len(kept), start_vcn=(1 << 64) - 1)
    case("vcn", {26: deleted("vcn", pairs), 27: mft_record(27, size, sector, later, base=26)}, "lost")
    for name, pairs in (("system", mapping_pair(4, -(1 << 40), 1, 6)), ("system-near", mapping_pair(4, -5))):
        case(name, {10: mft_record(10, size, sector, mapped_attr(pairs, 4 * cluster), flags=1)})
    return cases


def file_outputs(root):
    return {
        str(file.relative_to(root)): hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted(root.rglob("*"))
        if file.is_file() and file.name not in ("amanecer-run.json", "amanecer-run.txt")
    }


def image_with_container(root, image):
    media = image.read_bytes()
    block = 1 << 20
    container = root / "guest.vhdx"
    write_vhdx(container, len(media), block,
               {start // block: (media[start:start + block], None) for start in range(0, len(media), block)})
    host = root / "container-host.raw"
    offset = 1 << 20
    host.write_bytes(bytes(offset) + container.read_bytes() + bytes(1 << 20))
    return host, offset


def run_recover(root, host, offset, mode):
    result_dir = root / "container-recovered"
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    args = [sys.executable, "-m", "amanecer", "recover", str(host), "-o", str(result_dir),
            "--format", "vhdx", "--only", str(offset), "--no-host-fs", "--no-headerless",
            "--capacity", "none", "--extract", "--deleted", "--json"]
    start = time.perf_counter()
    proc = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, check=True, timeout=60)
    elapsed = (time.perf_counter() - start) * 1000
    assert json.loads(proc.stdout)["ok"], proc.stdout
    guest = result_dir / f"vhdx00_{offset:x}"
    assert (guest / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    assert (guest / "files-0" / COMPRESSED[1:]).read_bytes() == DECODED
    assert (guest / "deleted-0" / NAME).read_bytes() == PAYLOAD
    deterministic = json.loads((result_dir / "amanecer-run.json").read_bytes())["deterministic"]
    del deterministic["software"]
    snapshot = file_outputs(result_dir), deterministic
    shutil.rmtree(result_dir)
    return elapsed, snapshot


def run(root, image, mode):
    result_dir = root / "recovered"
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    args = [sys.executable, "-m", "amanecer", "undelete", str(image), "-o", str(result_dir), "--json"]
    start = time.perf_counter()
    proc = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, check=True, timeout=60)
    elapsed = (time.perf_counter() - start) * 1000
    assert json.loads(proc.stdout)["ok"], proc.stdout
    report = json.loads((result_dir / "deleted.json").read_bytes())["0x0"]
    resident = next(record for record in report if record["ident"] == "mft:21")
    assert resident["status"] == "intact (resident)", resident
    assert (result_dir / "deleted-0" / NAME).read_bytes() == PAYLOAD
    non_resident = next(record for record in report if record["ident"] == "mft:20")
    assert non_resident["status"] == "partial", non_resident
    name_only = next(record for record in report if record["ident"] == "mft:16")
    assert (name_only["path"], name_only["status"], name_only["source"]) == (
        "/vacant/index-only.txt", "lost", "i30-slack")
    gapped = next(record for record in report if record["ident"] == "mft:22")
    assert (gapped["path"], gapped["status"], gapped["notes"]) == (
        "/$Orphan/gapped.bin", "partial", ["runlist gap at VCN 1"])
    snapshot = file_outputs(result_dir)
    shutil.rmtree(result_dir)
    return elapsed, snapshot


def check_volume_image(path):
    with Image(str(path)) as image:
        volume = ntfs.GuestVolume(image.read, 0)
        os.environ["AMANECER_IMPL"] = "python"
        live = volume.files()
        expected_map = allocation(volume)
        expected_files = deleted(volume, expected_map)
        native = scan_native(volume)
        assert native is not None
        actual_files, actual_map = native
        assert expected_files == actual_files
        assert (vars(expected_map) if expected_map else None) == (vars(actual_map) if actual_map else None)
        os.environ["AMANECER_IMPL"] = "rust"
        assert volume.files() == live
        print(f"{path.name}: {len(live)} live files, {len(actual_files)} deleted candidates and allocation map match")


def check_lznt1(rounds=3000):
    """Compressed files made of random LZNT1 chunks, sound or not, decode alike or fail alike:
    chunks that decode past 4096 bytes, tokens cut short or pointing before the chunk, units of
    any size."""
    rng = random.Random(1)
    cluster = 4096
    lengths, long = {}, 0
    for _ in range(rounds):
        stream = bytearray()
        for _ in range(rng.randrange(1, 4)):
            body, produced = bytearray(), 0
            for _ in range(rng.randrange(1, 60)):
                flags = len(body)
                body.append(0)
                for bit in range(8):
                    if rng.random() < (.3 if produced else .002):
                        position, shift = produced - 1, 12
                        while position >= 0x10:
                            shift -= 1
                            position >>= 1
                        longest = (1 << shift) + 2
                        length = rng.choice((3, rng.randrange(3, longest + 1), longest))
                        back = rng.randrange(1, min(produced, 1 << 16 - shift) + 1) if produced else 1
                        token = back - 1 << shift | length - 3
                        if rng.random() < .002:
                            token = rng.randrange(1 << 16)      # may point before the chunk
                        body += struct.pack("<H", token)
                        body[flags] |= 1 << bit
                        produced += length
                    else:
                        body.append(rng.randrange(256))
                        produced += 1
            if rng.random() < .3:
                body = body[:rng.randrange(1, len(body) + 1)]   # may cut a token short
            body = body[:4096]
            stream += struct.pack("<H", rng.choice((0xb000, 0xb000, 0x3000)) | len(body) - 1) + body
        held = -(-len(stream) // cluster)
        disk = bytes(stream).ljust(held * cluster, b"\0") + bytes(range(256)) * 64
        unit = rng.choice((2 * cluster, 16 * cluster, cluster << 20, (1 << 64) - 1))
        size = rng.randrange(1, 40000)
        extents = [(0, held * cluster, 0), (held * cluster, cluster, None),
                   ((held + 1) * cluster, 4 * cluster, held * cluster)]

        def read(offset, n):
            return disk[offset:offset + n].ljust(n, b"\0")

        results = []
        for decode in (ntfs.decode_compressed, decode_ntfs_compressed):
            try:
                results.append(decode(read, extents, size, unit))
            except ValueError as error:
                results.append(str(error))
        assert results[1] is not None and results[0] == results[1], (stream.hex(), size, unit, results)
        kind = results[0] if isinstance(results[0], str) else "decoded"
        lengths[kind] = lengths.get(kind, 0) + 1
        long += produced > 4096
    assert len(lengths) == 3 and min(lengths.values()) > rounds // 100 and long > rounds // 100, (lengths, long)
    print(f"LZNT1: {rounds} random compressed files decode or fail alike {lengths}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path, help="write benchmark sample times as JSON")
    parser.add_argument("--volume-image", action="append", type=Path, default=[],
                        help="also compare an NTFS volume at byte offset zero in an existing image")
    args = parser.parse_args()
    if args.repeats < 0:
        parser.error("--repeats must be nonnegative")
    if args.output is not None and args.repeats == 0:
        parser.error("--output requires a positive number of repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-mft-") as folder:
        root = Path(folder)
        image, volume, nonresident, resident, size, sector = fixture(root)
        host, offset = image_with_container(root, image)
        four_mib = (nonresident + resident) * ((4 << 20) // (2 * size))
        parsed = parse_ntfs_records(four_mib, size, sector)
        assert parsed is not None and len(parsed) == len(four_mib) // size
        torn = resident[:sector - 1] + bytes([resident[sector - 1] ^ 1]) + resident[sector:]
        torn_result = parse_ntfs_records(torn, size, sector)
        assert len(torn_result) == 1 and torn_result[0][-1] and ntfs.parse_record(torn, 0, sector).torn
        saved = os.environ.get("AMANECER_IMPL")
        native = os.environ.get("AMANECER_NATIVE")
        os.environ["AMANECER_NATIVE"] = "1"
        try:
            batches, live = {}, {}
            for mode in ("python", "rust"):
                os.environ["AMANECER_IMPL"] = mode
                batches[mode] = list(ntfs.parse_record_batch(four_mib, 4096, size, sector))
                live[mode] = volume.files()
            assert batches["python"] == batches["rust"]
            assert live["python"] == live["rust"]
            assert any(f.path == LIVE_NAME and f.resident == PAYLOAD for f in live["rust"])
            _, want = run(root, image, "python")
            _, got = run(root, image, "rust")
            assert got == want, (want, got)
            _, recover_want = run_recover(root, host, offset, "python")
            _, recover_got = run_recover(root, host, offset, "rust")
            assert recover_got == recover_want, (recover_want, recover_got)
            print(f"NTFS: {len(parsed)} MFT records, live files, reports, verdicts, recovered bytes and manifests match")
            os.environ["AMANECER_IMPL"] = "python"
            check_lznt1()
            for name, (path, *_) in damaged(root, image).items():
                # (where a length passes 64 bits the reference keeps it whole; oracle/undelete.py
                # compares what both make of those)
                if name not in ("long", "vcn"):
                    check_volume_image(path)
            for path in args.volume_image:
                check_volume_image(path)
            if args.repeats:
                parsing, recovery = {mode: [] for mode in batches}, {mode: [] for mode in batches}
                containers = {mode: [] for mode in batches}
                for i in range(args.repeats):
                    for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
                        os.environ["AMANECER_IMPL"] = mode
                        start = time.perf_counter()
                        records = list(ntfs.parse_record_batch(four_mib, 4096, size, sector))
                        parsing[mode].append((time.perf_counter() - start) * 1000)
                        assert records == batches[mode]
                        elapsed, snapshot = run(root, image, mode)
                        assert snapshot == want
                        recovery[mode].append(elapsed)
                        elapsed, snapshot = run_recover(root, host, offset, mode)
                        assert snapshot == recover_want
                        containers[mode].append(elapsed)
                workloads = []
                for name, values in (("MFT parse + Python records", parsing), ("undelete CLI (NTFS)", recovery),
                                      ("recover CLI (VHDX with NTFS)", containers)):
                    medians = {mode: round(statistics.median(samples), 2) for mode, samples in values.items()}
                    print(name, medians, "ms")
                    workloads.append(dict(workload=name, median_ms=medians, samples_ms=values))
                if args.output:
                    report = dict(platform=platform.platform(), python=platform.python_version(),
                                  repeats=args.repeats, mft_bytes=len(four_mib), image_bytes=image.stat().st_size,
                                  host_bytes=host.stat().st_size, workloads=workloads)
                    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        finally:
            if saved is None:
                os.environ.pop("AMANECER_IMPL", None)
            else:
                os.environ["AMANECER_IMPL"] = saved
            if native is None:
                os.environ.pop("AMANECER_NATIVE", None)
            else:
                os.environ["AMANECER_NATIVE"] = native


if __name__ == "__main__":
    main()
