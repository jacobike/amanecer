"""Compare standalone contiguous QCOW2 recovery against the Python CLI."""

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
from uuid import UUID
import zlib

from qcow2_views import fixture


MIB = 1 << 20
ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = {
    "selected snapshot name",
    "backing QCOW2 and saved view",
    "deflate compressed clusters",
    "zstd compressed clusters",
    "legacy AES encrypted guest",
    "LUKS1 encrypted guest from QEMU",
    "contiguous QCOW2 NTFS files",
    "inherited QCOW2 NTFS files",
    "QCOW2 over VHD NTFS",
    "QCOW2 over a VDI chain",
    "QCOW2 over a sector-mapped VHD chain",
    "QCOW2 over a VHDX chain",
    "QCOW2 over a sparse VMDK chain",
    "QCOW2 over a stream-optimized VMDK chain",
    "QCOW2 over a VMDK descriptor set",
    "QCOW2 over a VMDK extent set with NTFS",
}


def header(data, size, bits, l2, backing=b"", compression=0):
    struct.pack_into(">4sIQIIQIIQQIIQ", data, 0, b"QFI\xfb", 3, 256 if backing else 0,
                     len(backing), bits, size, 0, 1, l2, 0, 0, 0, 0)
    struct.pack_into(">II", data, 96, 4, 112 if compression else 104)
    if backing:
        data[256:256 + len(backing)] = backing
    if compression:
        struct.pack_into(">Q", data, 72, 8)
        data[104] = 1


def given_parent(path):
    cluster = 1 << 14
    payload = b"".join(bytes((byte,)) * cluster for byte in b"ABCD")
    image = bytearray(7 * cluster)
    header(image, len(payload), 14, cluster)
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    struct.pack_into(">4Q", image, 2 * cluster, *(i * cluster for i in range(3, 7)))
    image[3 * cluster:] = payload
    path.write_bytes(image)
    return payload


def compressed(path, codec):
    cluster = 1 << 16
    count = 128
    image = bytearray(cluster * 3)
    header(image, count * cluster, 16, cluster, compression=(codec == "zstd"))
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    if codec == "zstd":
        from zstandard import compress
    else:
        def compress(data):
            encoder = zlib.compressobj(wbits=-12)
            return encoder.compress(data) + encoder.flush()
    known = bytearray()
    for index in range(count):
        data = bytes([index + 1]) * cluster
        packed = compress(data)
        slots = (len(packed) + 511) // 512
        struct.pack_into(">Q", image, 2 * cluster + index * 8,
                         (1 << 62) | ((slots - 1) << 54) | len(image))
        image += packed.ljust(slots * 512, b"\0")
        known += data
    path.write_bytes(bytes(MIB) + image)
    return bytes(known)


def encrypted(root, qemu):
    from amanecer.containers.qcow2 import crypto

    if not crypto.available():
        return
    clear = bytes(4096) + random.Random(46).randbytes(MIB - 4096)
    secret, wrong = root / "fixture-key", root / "wrong-key"
    key = b"local-test-only"
    secret.write_bytes(key + b"\r\n")
    wrong.write_bytes(b"wrong key")

    cluster = 1 << 16
    image = bytearray(3 * cluster)
    header(image, len(clear), 16, cluster)
    struct.pack_into(">I", image, 32, 1)
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    cipher = crypto.legacy_aes(key).cipher
    for offset in range(0, len(clear), cluster):
        struct.pack_into(">Q", image, 2 * cluster + offset // cluster * 8, len(image))
        image += cipher.encrypt(clear[offset:offset + cluster], offset // 512)
    host = root / "host-aes.raw"
    host.write_bytes(bytes(MIB) + image)
    stored = "qcow200_100000/guest.raw"
    cipher_bytes = bytes(image[3 * cluster:])
    yield "legacy AES encrypted guest", host, ["--passphrase-file", str(secret)], {stored: clear}
    yield "legacy AES wrong passphrase", host, ["--passphrase-file", str(wrong)], {stored: cipher_bytes}
    yield "legacy AES ciphertext without passphrase", host, [], {stored: cipher_bytes}

    if qemu:
        raw, keyfile, disk = (root / name for name in ("clear.raw", "qemu-key", "luks.qcow2"))
        raw.write_bytes(clear)
        keyfile.write_bytes(key)
        subprocess.run([
            qemu, "convert", "-q", "-f", "raw", "-O", "qcow2",
            "--object", f"secret,id=fixture,file={keyfile}",
            "-o", "encrypt.format=luks,encrypt.key-secret=fixture,encrypt.iter-time=10",
            str(raw), str(disk),
        ], cwd=root, check=True, capture_output=True, timeout=60)
        host = root / "host-luks.raw"
        data = disk.read_bytes()
        host.write_bytes(bytes(MIB) + data)
        yield "LUKS1 encrypted guest from QEMU", host, ["--passphrase-file", str(secret)], {stored: clear}
        l1 = struct.unpack_from(">Q", data, 40)[0]
        l2 = struct.unpack_from(">Q", data, l1)[0] & 0x00FF_FFFF_FFFF_FE00
        ciphertext = bytearray()
        for index in range(len(clear) // cluster):
            offset = struct.unpack_from(">Q", data, l2 + index * 8)[0] & 0x00FF_FFFF_FFFF_FE00
            ciphertext += data[offset:offset + cluster] if offset else bytes(cluster)
        assert bytes(ciphertext) != clear
        yield "LUKS1 wrong passphrase", host, ["--passphrase-file", str(wrong)], {stored: ciphertext}


def stored_clusters(size, blocks, backing=b"", encryption=0):
    cluster = 1 << 16
    assert size <= cluster * (cluster // 8)
    image = bytearray(3 * cluster)
    header(image, size, 16, cluster, backing=backing)
    struct.pack_into(">I", image, 32, encryption)
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    for index, contents in blocks:
        struct.pack_into(">Q", image, 2 * cluster + index * 8, len(image))
        image += contents.ljust(cluster, b"\0")
    return image


def damaged_candidates(root):
    """A sound container and a damaged copy of it on one host: the damaged one is read as far as
    its metadata allows, or reported, and the run goes on."""
    cluster = 1 << 16
    payload = random.Random(912).randbytes(4 * cluster)
    good = stored_clusters(len(payload), [(i, payload[i * cluster:(i + 1) * cluster]) for i in range(4)])
    first, second = "qcow200_100000/guest.raw", "qcow201_200000/guest.raw"
    for name, fields, guest in (
            ("unknown incompatible feature bits", [(">Q", 72, 0x7FFFFFFF00000000)], payload),
            ("external data file bit", [(">Q", 72, 4)], payload),
            ("unknown compression type", [(">I", 100, 112), ("B", 104, 9)], payload),
            ("refcount order past any width", [(">I", 96, 200)], payload),
            ("header length past the first cluster", [(">I", 100, 1 << 24)], payload),
            ("extension running past the first cluster", [(">II", 104, 0xE2792ACA, 1 << 20)], payload),
            ("reserved L1 bits", [(">Q", cluster, 2 * cluster | 1 << 58)], payload),
            ("malformed L2 entry", [(">Q", 2 * cluster + 8, 4 * cluster | 2)], ...),
            # A candidate larger than the host image is reported, not assembled.
            ("data cluster past the host image", [(">Q", 2 * cluster + 8, 1 << 40)], None),
            ("compressed descriptor past the host image", [(">Q", 2 * cluster + 8, 1 << 62 | 1 << 40)], None),
            ("refcount table past the host image", [(">QI", 48, 1 << 62, 1)], None),
            ("L1 table past the host image", [(">Q", 40, 64 * MIB)], None),
            ("snapshot table past the host image", [(">IQ", 60, 2, 64 * MIB)], None)):
        bad = bytearray(good)
        for layout, at, *values in fields:
            struct.pack_into(layout, bad, at, *values)
        host = root / "host-damaged.raw"
        host.write_bytes(bytes(MIB) + good + bytes(2 * MIB - MIB - len(good)) + bad + bytes(MIB))
        yield f"damaged candidate: {name}", host, {first: payload, **({} if guest is ... else {second: guest})}


def guest_files(root, qemu):
    from amanecer.containers.qcow2 import crypto
    from guest_report import png_fixture
    from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, fixture, ntfs

    raw, *_ = fixture(root)
    clear = bytearray(raw.read_bytes())
    volume = ntfs.GuestVolume(lambda offset, length: bytes(clear[offset:offset + length]).ljust(length, b"\0"), 0)
    free = next(offset for offset, length in reversed(volume.free_extents()) if length >= 1 << 20)
    png = png_fixture()
    clear[free:free + len(png)] = png
    clear = bytes(clear)
    cluster = 1 << 16
    parent = root / "parent-ntfs.qcow2"
    parent.write_bytes(stored_clusters(len(clear), enumerate(clear[i:i + cluster] for i in range(0, len(clear), cluster))))
    prefix = "qcow200_100000"
    options = ["--extract", "--deleted", "--carve"]

    def expected(label, data):
        return {
            f"{label}/guest.raw": data,
            f"{label}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
            f"{label}/files-0/{COMPRESSED[1:]}": DECODED,
            f"{label}/deleted-0/{NAME}": PAYLOAD,
            f"{label}/carved-0/carved/png/{free:012x}.png": png,
        }

    single = root / "host-ntfs.raw"
    single.write_bytes(bytes(MIB) + parent.read_bytes())
    yield "contiguous QCOW2 NTFS files", single, options, expected(prefix, clear)
    yield "listed QCOW2 NTFS files without guest image", single, ["--no-guest"], {
        f"{prefix}/guest.raw": None,
    }
    child = root / "host-ntfs-child.raw"
    offset = (free + cluster - 1) // cluster * cluster + cluster
    changed = b"T" * cluster
    child.write_bytes(bytes(MIB) + stored_clusters(len(clear), [(offset // cluster, changed)], parent.name.encode()))
    merged = clear[:offset] + changed + clear[offset + cluster:]
    yield "inherited QCOW2 NTFS files", child, [*options, "--parent", str(parent)], expected(f"chain-{prefix}", merged)
    if crypto.available():
        secret = root / "ntfs-key"
        secret.write_bytes(b"local-test-only")
        cipher = crypto.legacy_aes(secret.read_bytes()).cipher
        coded = stored_clusters(
            len(clear),
            ((i // cluster, cipher.encrypt(clear[i:i + cluster].ljust(cluster, b"\0"), i // 512))
             for i in range(0, len(clear), cluster)),
            encryption=1,
        )
        encrypted = root / "host-ntfs-encrypted.raw"
        encrypted.write_bytes(bytes(MIB) + coded)
        yield "encrypted QCOW2 NTFS files", encrypted, [*options, "--passphrase-file", str(secret)], expected(prefix, clear)
    if qemu:
        disk = root / "compressed-ntfs.qcow2"
        raw.write_bytes(clear)
        subprocess.run([
            qemu, "convert", "-q", "-c", "-f", "raw", "-O", "qcow2", str(raw), str(disk),
        ], cwd=root, check=True, capture_output=True, timeout=60)
        compressed_host = root / "host-ntfs-compressed.raw"
        compressed_host.write_bytes(bytes(MIB) + disk.read_bytes())
        yield "compressed QCOW2 NTFS files", compressed_host, options, expected(prefix, clear)


def mixed_parents(root, *, guest):
    from differencing_views import fixed_vhd, write_vdi
    from diffgen import write_vhdx
    from recover_vmdk import write_stream
    from vmdk_views import GRAIN, write_sparse

    cluster = 1 << 16
    top = "qcow200_100000"
    merged = f"chain-{top}"

    def embed(name, size, backing, stored, zero=(), backing_format=b""):
        child = stored_clusters(size, stored, backing.encode())
        if backing_format:
            struct.pack_into(">II", child, 104, 0xe2792aca, len(backing_format))
            child[112:112 + len(backing_format)] = backing_format
        for index in zero:
            struct.pack_into(">Q", child, 2 * cluster + index * 8, 1)
        host = root / f"{name}.raw"
        host.write_bytes(bytes(MIB) + child)
        return host, {f"{top}/recovered.qcow2": child}

    letters = b"".join(bytes([value]) * MIB for value in b"ABCD")
    base, middle = (root / name for name in ("base.vdi", "middle.vdi"))
    vdi_ids = UUID(int=201), UUID(int=202)
    write_vdi(base, tuple(letters[i:i + MIB] for i in range(0, len(letters), MIB)), *vdi_ids)
    write_vdi(middle, (None, b"M" * MIB, 0, None), UUID(int=203), UUID(int=204), parent=vdi_ids)
    changed = b"T" * cluster
    host, expected = embed("vdi-chain", 4 * MIB, "MidDle.VDI", [(0, changed)], zero=[1])
    joined = changed + bytes(cluster) + b"A" * (MIB - 2 * cluster) + b"M" * MIB + bytes(MIB) + b"D" * MIB
    yield "QCOW2 over a VDI chain", host, ["--parent", str(base), "--parent", str(middle)], {
        **expected, f"{merged}/guest.raw": joined,
    }

    # Same-size matching is used only when exactly one eligible layer remains.
    host, expected = embed("missing-backing-name", 4 * MIB, "old path/renamed.vdi", [(0, changed)])
    small = root / "smaller.vdi"
    write_vdi(small, (b"S" * MIB,), UUID(int=205), UUID(int=206))
    yield "QCOW2 picks an unambiguous VDI by size", host, ["--parent", str(small), "--parent", str(base)], {
        **expected, f"{merged}/guest.raw": changed + letters[cluster:],
    }
    child_only = changed + bytes(4 * MIB - cluster)
    yield "QCOW2 ignores a nonmatching VDI size", host, ["--parent", str(small)], {
        **expected, f"{merged}/guest.raw": child_only,
    }
    named, known = embed("named-small", 4 * MIB, small.name, [(0, changed)])
    yield "QCOW2 matches a smaller VDI by recorded name", named, ["--parent", str(small)], {
        **known, f"{merged}/guest.raw": changed + b"S" * (MIB - cluster) + bytes(3 * MIB),
    }
    yield "QCOW2 ignores ambiguous same-sized backing files", host, ["--parent", str(middle), "--parent", str(base)], {
        **expected, f"{merged}/guest.raw": child_only,
    }

    vhdx_base, vhdx_middle = (root / name for name in ("base.vhdx", "middle.avhdx"))
    guid = UUID("da044b0d-dbbf-43b8-8295-88574db02bf7")
    write_vhdx(vhdx_base, len(letters), MIB,
               {i: (letters[i * MIB:(i + 1) * MIB], None) for i in range(4)}, dwg=guid)
    write_vhdx(vhdx_middle, len(letters), MIB, {0: (b"J" * MIB, [(512, 1024)])},
               has_parent=True, locator={"parent_linkage": "{" + str(guid).upper() + "}", "relative_path": "renamed.vhdx"})
    data = bytearray(vhdx_middle.read_bytes())
    struct.pack_into("<Q", data, 3 * MIB + 2 * 8, 2)  # PAYLOAD_BLOCK_ZERO
    vhdx_middle.write_bytes(data)
    host, expected = embed("vhdx-chain", len(letters), vhdx_middle.name, [(1, changed)])
    joined = b"A" * 512 + b"J" * 512 + b"A" * (cluster - 1024) + changed
    joined += letters[2 * cluster:2 * MIB] + bytes(MIB) + letters[3 * MIB:]
    yield "QCOW2 over a VHDX chain", host, ["--parent", str(vhdx_base), "--parent", str(vhdx_middle)], {
        **expected, f"{merged}/guest.raw": joined,
    }

    assert GRAIN == cluster
    grains = [bytes([letter]) * GRAIN for letter in b"ABCDEF"]
    sparse, stream, delta = (root / name for name in ("base.vmdk", "stream.vmdk", "delta.vmdk"))
    write_sparse(sparse, grains, "01234567")
    write_stream(stream, grains, True, "01234567")
    modified = b"M" * GRAIN
    write_sparse(delta, [None, 0, modified, None, None, None], "89abcd01",
                 ("01234567", "renamed.vmdk"))
    host, expected = embed("vmdk-chain", len(grains) * GRAIN, delta.name, [(0, changed)], zero=[3])
    joined = changed + bytes(GRAIN) + modified + bytes(GRAIN) + grains[4] + grains[5]
    for parent, mode in ((sparse, "sparse"), (stream, "stream-optimized")):
        yield f"QCOW2 over a {mode} VMDK chain", host, ["--parent", str(parent), "--parent", str(delta)], {
            **expected, f"{merged}/guest.raw": joined,
        }

    descriptor = root / "descriptor.vmdk"
    descriptor.write_text('# Disk DescriptorFile\nversion=1\nCID=ccddee01\nparentCID=ffffffff\n'
                          'createType="twoGbMaxExtentFlat"\nRW 128 FLAT "head-flat.vmdk" 0\n'
                          'RW 128 ZERO\nRW 256 FLAT "tail-flat.vmdk" 0\n', encoding="utf-8")
    (root / "head-flat.vmdk").write_bytes(grains[0])
    (root / "tail-flat.vmdk").write_bytes(grains[2] + grains[3])
    host, expected = embed("vmdk-set", 4 * GRAIN, descriptor.name, [(3, changed)])
    yield "QCOW2 over a VMDK descriptor set", host, ["--parent", str(descriptor)], {
        **expected, f"{merged}/guest.raw": grains[0] + bytes(GRAIN) + grains[2] + changed,
    }

    if not guest:
        return
    from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, fixture, ntfs
    from recover_vhd import dynamic_vhd

    raw, *_ = fixture(root)
    clear = bytearray(raw.read_bytes())
    volume = ntfs.GuestVolume(lambda offset, length: bytes(clear[offset:offset + length]).ljust(length, b"\0"), 0)
    free = next(offset for offset, length in reversed(volume.free_extents()) if length >= 1 << 20)
    offset = (free + cluster - 1) // cluster * cluster
    clear[offset + cluster:offset + 2 * cluster] = b"Z" * cluster
    fixed = root / "parent disk.café"
    fixed_vhd(fixed, bytes(clear), UUID(int=211))
    host, expected = embed("fixed-vhd", len(clear), "path\\PARENT DISK.CAFÉ",
                           [(offset // cluster, changed)], zero=[offset // cluster + 1], backing_format=b"vdi")
    joined = clear[:offset] + changed + bytes(cluster) + clear[offset + 2 * cluster:]
    recovered_files = {
        f"{merged}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
        f"{merged}/files-0/{COMPRESSED[1:]}": DECODED,
        f"{merged}/deleted-0/{NAME}": PAYLOAD,
    }
    yield "QCOW2 over VHD NTFS", host, ["--parent", str(fixed), "--extract", "--deleted"], {
        **expected, **recovered_files, f"{merged}/guest.raw": joined,
    }
    ntfs_set = root / "ntfs.vmdk"
    ntfs_set.write_text('# Disk DescriptorFile\nversion=1\nCID=ccddee02\nparentCID=ffffffff\n'
                        'createType="twoGbMaxExtentFlat"\nRW 128 FLAT "boot-flat.vmdk" 0\n'
                        f'RW {(len(clear) - cluster) // 512} FLAT "ntfs-flat.vmdk" 0\n', encoding="utf-8")
    (root / "boot-flat.vmdk").write_bytes(clear[:cluster])
    (root / "ntfs-flat.vmdk").write_bytes(clear[cluster:])
    host, expected = embed("ntfs-vmdk-set", len(clear), ntfs_set.name,
                           [(offset // cluster, changed)], zero=[offset // cluster + 1])
    yield "QCOW2 over a VMDK extent set with NTFS", host, ["--parent", str(ntfs_set), "--extract", "--deleted"], {
        **expected, **recovered_files, f"{merged}/guest.raw": joined,
    }
    overlay = root / "differencing.vhd"
    middle_guest = bytearray(clear)
    middle_guest[:512] = b"X" * 512
    middle_guest[-512:] = b"M" * 512
    overlay.write_bytes(dynamic_vhd(middle_guest, parent=fixed.name, uuid=212, parent_uuid=211, absent=[(0, 0)]))
    host, expected = embed("differencing-vhd", len(clear), overlay.name,
                           [(offset // cluster, changed)], zero=[offset // cluster + 1])
    yield "QCOW2 over a sector-mapped VHD chain", host, [
        "--parent", str(overlay), "--parent", str(fixed), "--extract", "--deleted",
    ], {
        **expected, **recovered_files, f"{merged}/guest.raw": joined[:-512] + b"M" * 512,
    }


def normalized_outputs(destination, manifest):
    normalized = {}
    for record in manifest["outputs"]:
        name = record["path"]
        source = destination / name
        raw = source.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == record["sha256"], name
        assert len(raw) == record["size"], name
        if source.name in ("report.json", "chain.json"):
            report = json.loads(raw)
            report.pop("amanecer_version")
            raw = json.dumps(report, ensure_ascii=True, indent=2).encode()
            record.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        normalized[name] = raw
    return normalized


def check_descriptor_segments(manifest):
    from amanecer.containers.vmdk import descriptor

    for record in manifest["inputs"]:
        if "segments" not in record:
            continue
        path = Path(record["path"])
        with path.open("rb") as source:
            header = source.read(descriptor.MAX_TEXT)
        if not header.startswith(descriptor.MAGIC):
            continue
        # Rust records the sibling extent files. Verify them independently before the
        # cross-engine comparison since the Python manifest lists only the descriptor.
        extents = descriptor.parse(descriptor.text_of(header)).extents
        files = {path.with_name(Path(part.filename).name)
                 for part in extents if part.type in (*descriptor.FLAT_TYPES, *descriptor.SPARSE_TYPES)}
        expected = [{"path": str(file), "size": file.stat().st_size, "type": "regular file",
                     "hash": "skipped (--no-hash-inputs)"} for file in sorted(files)]
        segments = record.pop("segments")
        assert segments == expected, (segments, expected)


def run(command, path, output, options, expected, *, header_offset=MIB, no_host_fs=True,
        container_format="qcow2"):
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    args = ["recover", str(path), "-o", str(output),
            *(["--format", container_format] if container_format else []),
            *(["--only", str(header_offset)] if header_offset is not None else []),
            *(["--no-host-fs"] if no_host_fs else []), "--no-headerless", "--capacity", "none", "--no-hash-inputs",
            "--json", *options]
    start = time.perf_counter()
    process = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    envelope = json.loads(process.stdout)
    assert process.returncode == 0 and envelope["ok"], (envelope, process.stderr)
    doc = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    doc.pop("software")
    check_descriptor_segments(doc)
    for relative, reference in expected.items():
        entry = output / relative
        if reference is None:
            assert not entry.exists(), relative
        else:
            assert entry.read_bytes() == reference, relative
    outputs = normalized_outputs(output, doc)
    shutil.rmtree(output)
    result = envelope["result"], doc, outputs
    return elapsed, result


def difference(reference, actual):
    r, rm, rf = reference
    a, am, af = actual
    d = {
        "result": None if r == a else (r, a),
        "manifest": {k: (rm.get(k), am.get(k)) for k in rm.keys() | am.keys()
                     if k != "outputs" and rm.get(k) != am.get(k)},
        "output_names": (sorted(rf.keys()), sorted(af.keys())),
        "changed_files": [name for name in rf.keys() & af.keys() if rf[name] != af[name]],
    }
    for name in d["changed_files"]:
        if name.endswith(".json") and not name.endswith("output-safety.json"):
            left, right = json.loads(rf[name]), json.loads(af[name])
            if isinstance(left, dict) and isinstance(right, dict):
                d[name] = {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                           if left.get(k) != right.get(k)}
    return d


def workloads(root, qemu, guest):
    cluster = 1 << 14
    fixture_root = root / "fixture"
    fixture_root.mkdir()
    top, raw_parent, expected = fixture(fixture_root)
    host = root / "acquisition.raw"
    host.write_bytes(bytes(MIB) + top.read_bytes())
    active_only = b"T" * 512 + bytes(512) + b"T" * 512 + bytes(4 * cluster - 1536)
    snapshot_only = bytes(2 * cluster) + b"H" * cluster
    yield "selected snapshot name", host, ["--snapshot", "old", "--no-chain"], {
        "qcow200_100000/guest.raw": active_only,
        "qcow200_100000-snapshot1/guest.raw": snapshot_only,
    }
    yield "all snapshots without an inferred chain", host, ["--snapshot", "all", "--no-chain"], {
        "qcow200_100000/guest.raw": active_only,
        "qcow200_100000-snapshot1/guest.raw": snapshot_only,
        "qcow200_100000-snapshot2/guest.raw": bytes(4 * cluster),
    }
    yield "raw parent is ignored", host, ["--parent", str(raw_parent)], {
        "chain-qcow200_100000/guest.raw": active_only,
    }
    parent = root / raw_parent.name
    given_parent(parent)
    yield "backing QCOW2 and saved view", host, ["--parent", str(parent), "--snapshot", "old"], {
        "chain-qcow200_100000/guest.raw": expected[0][1],
        "chain-qcow200_100000-snapshot1/guest.raw": expected[1][1],
        "qcow200_100000-snapshot1/guest.raw": snapshot_only,
    }
    yield "selected parent and no guest output", host, ["--parent", str(parent), "--no-guest"], {}
    for codec in ("deflate", "zstd"):
        source = root / f"host-{codec}.raw"
        try:
            data = compressed(source, codec)
        except ImportError:
            continue
        yield f"{codec} compressed clusters", source, [], {"qcow200_100000/guest.raw": data}
    yield from encrypted(root, qemu)
    yield from mixed_parents(root, guest=guest)
    if guest:
        yield from guest_files(root, qemu)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--qemu-img")
    parser.add_argument("--guest", action="store_true", help="exercise NTFS reports and guest output flags (requires the engine module for fixture validation)")
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-recover-qcow2-") as folder:
        root = Path(folder)
        for name, host, expected in damaged_candidates(root):
            output = root / "output with space"
            _, reference = run(commands["python"], host, output, [], expected, header_offset=None)
            _, actual = run(commands["rust"], host, output, [], expected, header_offset=None)
            assert actual == reference, (name, difference(reference, actual))
            print(name, "matched recovered bytes, stdout, reports and normalized manifest")
        for name, host, options, expected in workloads(root, args.qemu_img, args.guest):
            output = root / "output with space"
            _, reference = run(commands["python"], host, output, options, expected)
            _, actual = run(commands["rust"], host, output, options, expected)
            assert actual == reference, (name, difference(reference, actual))
            print(name, "matched recovered bytes, stdout, reports and normalized manifest")
            if args.repeats and name in BENCHMARKS:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for mode in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = run(commands[mode], host, output, options, expected)
                        assert actual == reference, (name, difference(reference, actual))
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=name, median_ms=medians, samples_ms=samples,
                                 recovered_bytes=sum(len(data) for data in expected.values() if data is not None)))
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
