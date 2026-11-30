"""Small XFS fixtures for stale extents, free-directory entries and the log."""

import bz2
import gzip
import hashlib
from io import BytesIO
import lzma
import struct
import tarfile
import zipfile
import zlib

from recovered_content import png_image
from amanecer.carve.validators import _crc8, crc16_flac, pe_checksum


def structured_payloads():
    jpeg = b"\xff\xd8\xff\xda\0\x02" + b"x" * 5000 + b"\xff\xd0image\xff\xd1\xff\xd9"
    tiff = (b"II*\0\x08\0\0\0" + struct.pack("<H", 2)
            + struct.pack("<HHII", 273, 4, 1, 64)
            + struct.pack("<HHII", 279, 4, 1, 3) + bytes(4)).ljust(64, b"\0") + b"RGB"
    mp4 = (struct.pack(">I4s4sI", 16, b"ftyp", b"mp42", 0)
           + struct.pack(">I4sQ", 1, b"moov", 16) + struct.pack(">I4s", 11, b"mdat") + b"abc")
    webm = b"\x1a\x45\xdf\xa3\x84webm\x18\x53\x80\x67\x84data"
    mp3 = (b"\xff\xfb\x90\x00" + bytes(413)) * 8 + b"TAG" + bytes(125)
    pe = bytearray(513)
    pe[:2], pe[64:68] = b"MZ", b"PE\0\0"
    struct.pack_into("<I", pe, 60, 64)
    struct.pack_into("<H", pe, 70, 1)
    struct.pack_into("<H", pe, 84, 224)
    struct.pack_into("<H", pe, 88, 0x10b)
    struct.pack_into("<I", pe, 148, 512)
    struct.pack_into("<II", pe, 328, 1, 512)
    pe[512] = 0x61
    struct.pack_into("<I", pe, 152, pe_checksum(bytes(pe), 152))
    elf = bytearray(301)
    elf[:7] = b"\x7fELF\x02\x02\x01"
    struct.pack_into(">QQ", elf, 32, 64, 128)
    struct.pack_into(">HHHH", elf, 54, 56, 1, 64, 2)
    struct.pack_into(">Q", elf, 72, 300)
    struct.pack_into(">Q", elf, 96, 1)
    struct.pack_into(">I", elf, 196, 8)  # SHT_NOBITS contributes no length.
    struct.pack_into(">QQ", elf, 216, 1024, 512)
    pst = bytearray(539)
    pst[:4] = b"!BDN"
    pst[8:10] = b"SO"
    struct.pack_into("<H", pst, 10, 36)
    struct.pack_into("<Q", pst, 184, len(pst))
    der = b"\x30\x81\x82\x30\x00\x30\x00\x03\x7c" + bytes(124)
    pdf = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n"
    pdf += (b"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
            b"trailer\n<< /Size 2 >>\nstartxref\n" + str(len(pdf)).encode() + b"\n%%EOF\r\n")
    ole = bytearray(1536)
    ole[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HH", ole, 28, 0xfffe, 9)
    struct.pack_into("<II", ole, 44, 1, 1)
    ole[76:512] = b"\xff" * (512 - 76)
    struct.pack_into("<I", ole, 76, 0)
    ole[512:1024] = b"\xff" * 512
    struct.pack_into("<II", ole, 512, 0xfffffffd, 0xfffffffe)
    root = "Root Entry\0".encode("utf-16le")
    ole[1024:1024 + len(root)] = root
    struct.pack_into("<H", ole, 1088, len(root))
    broken = b"\xff\xd8\xff\xda\0\x02entropy\xff\xd0text\xff\xd2\xff\xd9"
    flac = b"fLaC\x80\x00\x00\x22" + bytes(34)
    for frame in (0, 1):
        header = b"\xff\xf8\x19\x08" + bytes((frame,))
        audio = header + bytes((_crc8(header),)) + b"\x11\x22\x33\x44\x55\x66"
        flac += audio + struct.pack(">H", crc16_flac(audio))
    seven = struct.pack("<QQI", 3, 1, zlib.crc32(b"\0"))
    sevenzip = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(seven)) + seven + b"xyz\0"
    rar_end = b"\x02\x05\x00"
    rar = b"Rar!\x1a\x07\x01\x00" + struct.pack("<I", zlib.crc32(rar_end)) + rar_end
    flv = (b"FLV\x01\x01\0\0\0\x09" + bytes(4) + b"\x09\x00\x00\x03"
           + bytes(7) + b"abc" + struct.pack(">I", 14))
    payload = b"archive data with a nonzero final byte"
    with BytesIO() as stream:
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            entry = tarfile.TarInfo("notes.txt")
            entry.size = len(payload)
            tar.addfile(entry, BytesIO(payload))
        tar_contents = stream.getvalue()[:2048]
    with BytesIO() as stream:
        with zipfile.ZipFile(stream, mode="w") as archive:
            archive.writestr(zipfile.ZipInfo("mimetype"), b"application/vnd.oasis.opendocument.text")
            archive.writestr(zipfile.ZipInfo("content.xml"), payload, compress_type=zipfile.ZIP_DEFLATED)
        odt = stream.getvalue()
    return {
        "two-extents.jpg": jpeg, "scan.tiff": tiff, "video.mp4": mp4, "stream.webm": webm,
        "audio.mp3": mp3, "program.exe": bytes(pe), "module.so": bytes(elf),
        "mail.ost": bytes(pst), "certificate.der": der, "paper.pdf": pdf,
        "slides.ppt": bytes(ole), "broken.jpg": broken.ljust(4096, b"\0"),
        "sound.flac": flac, "packed.7z": sevenzip, "packed.rar": rar, "video.flv": flv,
        "compressed.gz": gzip.compress(payload, mtime=0), "compressed.bz2": bz2.compress(payload),
        "compressed.xz": lzma.compress(payload),
        "archive.odt": odt,
        "bag.tar": tar_contents, "key.crt": b"-----BEGIN CERTIFICATE-----\nYW1hbmVjZXJhcmNoaXZl\n-----END CERTIFICATE-----\n",
        "page.htm": b"<HTML><title>Recovered page</title><p>Text</p></html>\r\n",
        "report.json": b'{"study":"recovery", "entry":["saved file"]}\n',
        "records.xml": (b'<?xml version="1.0"?>\r\n'
                        b'<!DOCTYPE records [<!ENTITY item "archive">]>\r\n'
                        b'<records xmlns:n="urn:records"><n:item>&item;</n:item>'
                        b'<![CDATA[text > marker]]></records><!-- preserved -->\r\n'),
        "empty.xml": b'<?xml version="1.0"?><records/>\r\n',
        "broken.xml": b'<?xml version="1.0"?><records><item></records>\r\n'.ljust(4096, b"\0"),
        "unbound.xml": b'<?xml version="1.0"?><legacy:record legacy:id="1"/>\r\n',
        "unbound-nested.xml": (
            '<?xml version="1.0"?><legacy:records><old:name>résumé</old:name>'
            '</legacy:records><!-- saved > -->\r\n'.encode()
        ),
        "unbound-latin.xml": (
            '<?xml version="1.0" encoding="ISO-8859-1"?><legacy:résumé/>\r\n'.encode("latin-1")
        ),
        "unbound-broken.xml": (
            b'<?xml version="1.0"?><one:record></other:record>'.ljust(4096, b"\0")
        ),
    }


def fixture(root, version):
    block_size = 4096
    disk = bytearray(2048 * block_size)
    uuid = bytes(range(16))
    crc = version == 5
    core = 176 if crc else 100
    payload = b"recovered from an XFS log inode\n"
    chart = png_image()
    body = b"XFS stale inode bytes"
    bitmap = bytearray(58)
    bitmap[:2] = b"BM"
    struct.pack_into("<IIIIiiHH", bitmap, 2, len(bitmap), 0, 54, 40, 1, 1, 1, 24)
    gif = (b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff"
           b",\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0;")
    wave = b"RIFF" + struct.pack("<I", 14) + b"WAVEdata" + struct.pack("<I", 2) + b"\x01\x02"
    database = bytearray(512)
    database[:16] = b"SQLite format 3\0"
    struct.pack_into(">H", database, 16, 512)
    database[21:24] = b"\x40\x20\x20"
    struct.pack_into(">I", database, 28, 1)
    database[100] = 13
    sized = [(68, "draft.bmp", bytes(bitmap)), (69, "picture.gif", gif),
             (70, "sound.wav", wave), (71, "table.db", bytes(database))]
    sized += [(76 + i, name, data) for i, (name, data) in enumerate(structured_payloads().items())]
    disk[:4] = b"XFSB"
    struct.pack_into(">IQ", disk, 4, block_size, len(disk) // block_size)
    disk[32:48] = uuid
    struct.pack_into(">QQ", disk, 48, 30, 64)
    struct.pack_into(">II", disk, 84, 2048, 1)
    struct.pack_into(">IHHHH", disk, 96, 8, version, 512, 512, 8)
    disk[120] = 12
    disk[123:125] = bytes((3, 11))
    struct.pack_into(">I", disk, 216, 2 if crc else 0)

    disk[512:516] = b"XAGF"
    struct.pack_into(">I", disk, 512 + 16, 3)
    struct.pack_into(">I", disk, 512 + 28, 1)
    disk[1024:1028] = b"XAGI"
    struct.pack_into(">II", disk, 1024 + 20, 2, 1)
    for n, magic in ((2, b"IAB3" if crc else b"IABT"), (3, b"AB3B" if crc else b"ABTB")):
        at = n * block_size
        disk[at:at + 4] = magic
        struct.pack_into(">HH", disk, at + 4, 0, 1)
        if crc:
            struct.pack_into(">Q", disk, at + 16, at // 512)
            disk[at + 32:at + 48] = uuid
    tree_header = 56 if crc else 16
    struct.pack_into(">IH", disk, 2 * block_size + tree_header, 64, 4 if crc else 0)
    struct.pack_into(">II", disk, 3 * block_size + tree_header, 60, 2)

    def mapping(physical, logical=0):
        return struct.pack(">QQ", logical << 9, physical << 21 | 1)

    def inode(number, mode, size, location, continuation=None):
        entry = bytearray(512)
        entry[:2] = b"IN"
        struct.pack_into(">H", entry, 2, mode)
        entry[4:6] = bytes((3 if crc else 2, 2))
        struct.pack_into(">Q", entry, 56, size)
        struct.pack_into(">I", entry, 76, int(mode != 0))
        struct.pack_into(">Q", entry, 152, number)
        entry[core:core + 16] = mapping(location)
        if continuation is not None:
            entry[core + 16:core + 32] = mapping(continuation, 1)
        disk[number * 512:(number + 1) * 512] = entry

    directory_block = 20
    inode(64, 0x41ed, block_size, directory_block)
    inode(65, 0, 0, 60)
    inode(66, 0, len(body), 63)
    if crc:
        inode(72, 0, len(body), 63)
    for number, name, data in sized:
        if name in ("records.xml", "unbound-nested.xml", "unbound-latin.xml"):
            data += b"Unrelated printable bytes from sector slack >"
        block = number - 4
        continuation = block + 100 if len(data) > block_size else None
        inode(number, 0, 0, block, continuation)
        for location, piece in ((block, data[:block_size]), (continuation, data[block_size:])):
            if location is not None:
                disk[location * block_size:location * block_size + len(piece)] = piece
    disk[60 * block_size:60 * block_size + len(chart)] = chart
    disk[62 * block_size:62 * block_size + len(payload)] = payload
    disk[63 * block_size:63 * block_size + len(body)] = body
    directory = directory_block * block_size
    disk[directory:directory + 4] = b"XDD3" if crc else b"XD2D"
    at = directory + (64 if crc else 16)
    for ino, name in ((65, b"deleted.png"), (66, b"reused.bin"),
                      *((ino, name.encode()) for ino, name, _ in sized)):
        size = (11 + len(name) + 7) & ~7
        struct.pack_into(">HHIB", disk, at, 0xffff, size, ino, len(name))
        disk[at + 9:at + 9 + len(name)] = name
        at += size

    def log_item(tid, regions):
        return b"".join(struct.pack(">IIBBH", tid, len(region), 0x69, 0, 0) + region for region in regions)

    def log_inode(ino, fields, mode, form, length, fork, tid):
        fmt = bytearray(56)
        raw = bytearray(176)
        struct.pack_into("<HHI", fmt, 0, 0x123b, 3, fields)
        struct.pack_into("<Q", fmt, 16, ino)
        raw[:2] = b"NI"
        struct.pack_into("<H", raw, 2, mode)
        raw[5] = form
        struct.pack_into("<Q", raw, 56, length)
        return log_item(tid, (fmt, raw, fork))

    name = b"journal.txt"
    directory_fork = struct.pack(">BBI", 1, 0, 64) + struct.pack(">BH", len(name), 0) + name + struct.pack(">I", 67)
    log = (log_inode(67, 4, 0x81a4, 2, len(payload), mapping(62), 1)
           + log_inode(64, 2, 0x41ed, 1, len(directory_fork), directory_fork, 2))
    log = bytearray(log.ljust(1024, b"\0"))
    offset = 30 * block_size
    disk[offset:offset + 4] = b"\xfe\xed\xba\xbe"
    struct.pack_into(">IIQ", disk, offset + 8, 1, len(log), 3 << 32 | 30)
    struct.pack_into(">I", disk, offset + 40, 6)
    for sector in (0, 1):
        disk[offset + 44 + 4 * sector:offset + 48 + 4 * sector] = log[sector * 512:sector * 512 + 4]
        log[sector * 512:sector * 512 + 4] = b"\0\0\0\x03"
    disk[offset + 512:offset + 512 + len(log)] = log
    image = root / f"xfs{version}-deleted.raw"
    image.write_bytes(disk)
    return image, {name: hashlib.sha256(content).hexdigest() for name, content in
                   (("deleted.png", chart), ("reused.bin", body), ("journal.txt", payload),
                    *((name, data) for _, name, data in sized))}


def guest_fixture(root, version):
    """Live paths through block and short-form directories, with stale records still present."""
    image, _ = fixture(root, version)
    disk = bytearray(image.read_bytes())
    bs = 4096
    v5 = version == 5
    core = 176 if v5 else 100
    uuid = disk[32:48]
    if v5:
        struct.pack_into(">I", disk, 216, 3)  # FTYPE and sparse inode chunks.
        disk[512 + 64:512 + 80] = uuid
        disk[1024 + 296:1024 + 312] = uuid

    def mapping(block, logical=0):
        return struct.pack(">QQ", logical << 9, (block << 21) | 1)

    def inode(number, mode, kind, size, fork, count=0):
        at = number * 512
        disk[at:at + 512] = bytes(512)
        struct.pack_into(">2sHBB", disk, at, b"IN", mode, 3 if v5 else 2, kind)
        struct.pack_into(">Q", disk, at + 56, size)
        struct.pack_into(">I", disk, at + 76, count)
        if v5:
            struct.pack_into(">Q", disk, at + 152, number)
        disk[at + core:at + core + len(fork)] = fork

    def directory(block, entries, tail=b""):
        at = block * bs
        raw = bytearray(bs)
        raw[:4] = b"XDD3" if v5 else b"XD2D"
        if v5:
            struct.pack_into(">Q", raw, 8, at // 512)
            raw[24:40] = uuid
            struct.pack_into(">Q", raw, 40, 64)
        pos = 64 if v5 else 16
        for number, name, kind in entries:
            name = name.encode()
            struct.pack_into(">QB", raw, pos, number, len(name))
            raw[pos + 9:pos + 9 + len(name)] = name
            if v5:
                raw[pos + 9 + len(name)] = kind
            struct.pack_into(">H", raw, pos + 9 + len(name) + int(v5), pos)
            pos += (11 + len(name) + int(v5) + 7) & ~7
        assert pos + len(tail) <= bs
        raw[pos:pos + len(tail)] = tail
        disk[at:at + bs] = raw

    dir_header = 64 if v5 else 16
    tail = memoryview(disk)[20 * bs + dir_header:21 * bs]
    pos = 0
    while tail[pos:pos + 2] == b"\xff\xff":
        pos += struct.unpack_from(">H", tail, pos + 2)[0]
    stale = bytes(tail[:pos]).replace(b"report.json", b"backup.json")
    directory(20, [(64, ".", 2), (64, "..", 2), (110, "photo.png", 1),
                   (111, "docs", 2), (110, "duplicate.png", 1)], stale)
    directory(24, [(112, "inline.txt", 1), (113, "sparse.bin", 1), (114, "ignore-link", 7)])
    inode(64, 0x41ed, 2, 2 * bs, mapping(20) + mapping(24, 1), 2)

    chart = png_image()
    target, branch = 1000, 990
    fork = bytearray(512 - core)
    slots = (len(fork) - 4) // 16
    struct.pack_into(">HH", fork, 0, 1, 1)
    struct.pack_into(">Q", fork, 4 + slots * 8, branch)
    inode(110, 0x81a4, 3, len(chart), fork)
    table = bytearray(bs)
    struct.pack_into(">4sHH", table, 0, b"BMA3" if v5 else b"BMAP", 0, 1)
    if v5:
        struct.pack_into(">Q", table, 24, branch * bs // 512)
        table[40:56] = uuid
        struct.pack_into(">Q", table, 56, 110)
    header = 72 if v5 else 24
    table[header:header + 16] = mapping(target)
    disk[branch * bs:(branch + 1) * bs] = table
    disk[target * bs:target * bs + len(chart)] = chart

    name = "résumé.txt".encode()
    local = struct.pack(">BBI", 1, 0, 64) + struct.pack(">BH", len(name), 0)
    local += name + (b"\x01" if v5 else b"") + struct.pack(">I", 115)
    inode(111, 0x41ed, 1, len(local), local)
    inline = b"residency preserves the original data\n"
    inode(112, 0x81a4, 1, len(inline), inline)
    chip, end = b"Q" * bs, b"tail after a sparse block\n"
    inode(113, 0x81a4, 2, 2 * bs + len(end), mapping(1004) + mapping(1006, 2), 2)
    disk[1004 * bs:1005 * bs] = chip
    disk[1006 * bs:1006 * bs + len(end)] = end
    inode(114, 0xa1ff, 1, 9, b"photo.png")
    resume = b"the original short-form directory name\n"
    inode(115, 0x81a4, 2, len(resume), mapping(50), 1)
    disk[50 * bs:50 * bs + len(resume)] = resume
    if v5:
        for number in range(64, 128):
            at = number * 512
            if not 72 <= number < 76 and disk[at:at + 2] != b"IN":
                inode(number, 0, 0, 0, b"")
    return bytes(disk), target * bs, {"photo.png": chart, "duplicate.png": chart, "inline.txt": inline,
        "sparse.bin": chip + bytes(bs) + end, "docs/résumé.txt": resume}
