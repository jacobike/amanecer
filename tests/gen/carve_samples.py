"""Synthetic sample files for carving and undelete tests: one or more per family, every byte generated
(seeded), each built to its format's specification. Nothing here is real data.

  samples(seed) -> {filename: bytes}
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import random
import struct
import sys
import tarfile
import zipfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import salvage_gen as g  # noqa: E402


def _chunk(t, b):
    return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)


def png(R, w=200, h=160, title="Synthetic chart"):
    data, _raw, _ = g.make_png(R, w, h, 4096)
    i = data.index(b"IDAT") - 4
    return data[:i] + _chunk(b"tEXt", b"Title\0" + title.encode()) + data[i:]


def jpeg_exif(R, scan=60000, make=b"SYNTHCAM", model=b"Model 1"):
    j = g.make_jpeg(R, scan)
    # Exif APP1 with IFD0 Make/Model (TIFF little-endian)
    ents = [(0x10F, make + b"\0"), (0x110, model + b"\0")]
    ifd = struct.pack("<H", len(ents))
    data_off = 8 + 2 + 12 * len(ents) + 4
    blob = b""
    for tag, v in ents:
        ifd += struct.pack("<HHII", tag, 2, len(v), data_off + len(blob))
        blob += v
    tiffb = b"II*\0" + struct.pack("<I", 8) + ifd + b"\0\0\0\0" + blob
    app1 = b"Exif\0\0" + tiffb
    return j[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + j[2:]


def gif(R, w=64, h=48):
    lzw = bytes(R.getrandbits(8) for _ in range(3000))
    sub = b"".join(bytes([min(255, len(lzw) - i)]) + lzw[i:i + 255] for i in range(0, len(lzw), 255)) + b"\0"
    pal = bytes(R.getrandbits(8) for _ in range(3 * 256))
    return (b"GIF89a" + struct.pack("<HHBBB", w, h, 0xF7, 0, 0) + pal + b"!\xf9\x04\x00\x00\x00\x00\x00"
            + b"," + struct.pack("<HHHHB", 0, 0, w, h, 0) + b"\x08" + sub + b";")


def bmp(R, w=120, h=90):
    row = (w * 3 + 3) & ~3
    px = bytes(R.getrandbits(8) for _ in range(row * h))
    size = 54 + len(px)
    return (b"BM" + struct.pack("<IHHI", size, 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(px),
                                                                       2835, 2835, 0, 0) + px)


def tiff(R, make=b"SYNTHCAM", cr2=False, dng=False, w=64, h=64):
    """Little-endian TIFF with one strip; optional CR2 marker or DNGVersion tag."""
    strip = bytes(R.getrandbits(8) for _ in range(w * h * 3))
    tags = [(256, 3, 1, w), (257, 3, 1, h), (258, 3, 1, 8), (259, 3, 1, 1), (262, 3, 1, 2)]
    extra = []
    if dng:
        tags.append((50706, 1, 4, int.from_bytes(b"\x01\x04\x00\x00", "little")))
    hdr = 16 if cr2 else 8
    n = len(tags) + 4
    ifd_off = hdr
    after = ifd_off + 2 + 12 * n + 4
    mk = make + b"\0"
    strip_off = after + len(mk)
    tags += [(271, 2, len(mk), after), (273, 4, 1, strip_off), (277, 3, 1, 3), (279, 4, 1, len(strip))]
    tags.sort()
    ifd = struct.pack("<H", len(tags)) + b"".join(struct.pack("<HHII", *t) for t in tags) + b"\0\0\0\0"
    head = b"II*\0" + struct.pack("<I", ifd_off) + (b"CR\x02\0\0\0\0\0" if cr2 else b"")
    _ = extra
    return head + ifd + mk + strip


def wav(R, secs=0.5, rate=8000):
    pcm = bytes(R.getrandbits(8) for _ in range(int(rate * secs) * 2))
    fmt = struct.pack("<HHIIHH", 1, 1, rate, rate * 2, 2, 16)
    return b"RIFF" + struct.pack("<I", 4 + 8 + 16 + 8 + len(pcm)) + b"WAVE" + b"fmt " + struct.pack("<I", 16) + fmt + \
        b"data" + struct.pack("<I", len(pcm)) + pcm


def avi(R):
    def ck(i, b):
        return i + struct.pack("<I", len(b)) + b + (b"\0" if len(b) & 1 else b"")

    def lst(t, b):
        return ck(b"LIST", t + b)
    avih = ck(b"avih", struct.pack("<10I", 40000, 0, 0, 0x10, 4, 0, 1, 0, 64, 48) + bytes(16))
    strh = ck(b"strh", b"vids" + b"MJPG" + bytes(48))
    strf = ck(b"strf", struct.pack("<IiiHHI", 40, 64, 48, 1, 24, 0) + bytes(20))
    hdrl = lst(b"hdrl", avih + lst(b"strl", strh + strf))
    frames = b"".join(ck(b"00dc", bytes(R.getrandbits(8) for _ in range(R.randint(1500, 3000)))) for _ in range(4))
    movi = lst(b"movi", frames)
    idx = ck(b"idx1", bytes(64))
    body = b"AVI " + hdrl + movi + idx
    return b"RIFF" + struct.pack("<I", len(body)) + body


def webp(R):
    vp8 = bytes(R.getrandbits(8) for _ in range(5001))
    c = b"VP8L" + struct.pack("<I", len(vp8)) + vp8 + b"\0"
    return b"RIFF" + struct.pack("<I", 4 + len(c)) + b"WEBP" + c


def _box(t, b):
    return struct.pack(">I", 8 + len(b)) + t + b


def mp4(R, brand=b"isom", n=40000):
    ftyp = _box(b"ftyp", brand + b"\0\0\x02\0" + brand + b"mp41")
    mvhd = _box(b"mvhd", bytes(4) + bytes(8) + struct.pack(">II", 1000, 2000) + bytes(80))
    moov = _box(b"moov", mvhd + _box(b"trak", _box(b"tkhd", bytes(84))))
    mdat = _box(b"mdat", bytes(R.getrandbits(8) for _ in range(n)))
    return ftyp + moov + mdat


def heic(R):
    ftyp = _box(b"ftyp", b"heic\0\0\0\0mif1heic")
    meta = _box(b"meta", bytes(4) + _box(b"hdlr", bytes(8) + b"pict" + bytes(13)) + _box(b"pitm", bytes(6)))
    mdat = _box(b"mdat", bytes(R.getrandbits(8) for _ in range(20000)))
    return ftyp + meta + mdat


def _ebml_el(eid, data):
    n = len(data)
    return eid + bytes([0x01]) + n.to_bytes(7, "big") + data          # 8-byte size vint


def mkv(R, doctype=b"matroska"):
    head = _ebml_el(b"\x1a\x45\xdf\xa3", _ebml_el(b"\x42\x82", doctype))
    clusters = b"".join(_ebml_el(b"\x1f\x43\xb6\x75", bytes(R.getrandbits(8) for _ in range(3000))) for _ in range(5))
    return head + _ebml_el(b"\x18\x53\x80\x67", _ebml_el(b"\x15\x49\xa9\x66", bytes(20)) + clusters)


def mp3(R, frames=60, title=b"Synthetic tone"):
    t = b"TIT2" + struct.pack(">I", len(title) + 1) + b"\0\0" + b"\0" + title
    sz = len(t)
    id3 = b"ID3\x03\x00\x00" + bytes([(sz >> 21) & 0x7F, (sz >> 14) & 0x7F, (sz >> 7) & 0x7F, sz & 0x7F]) + t
    hdr = b"\xff\xfb\x90\x64"                                  # MPEG-1 L3 128 kbit/s 44.1 kHz
    flen = 144 * 128000 // 44100
    body = b"".join(hdr + bytes(R.getrandbits(8) for _ in range(flen - 4)) for _ in range(frames))
    return id3 + body


def _crc8(b):
    c = 0
    for x in b:
        c ^= x
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
    return c


def _crc16(b):
    c = 0
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x8005) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def flac(R, frames=6, bs=1152, rate=8000):
    """A decodable FLAC stream: mono 8-bit, VERBATIM subframes (RFC 9639)."""
    total = frames * bs
    si = struct.pack(">HH", bs, bs) + (0).to_bytes(3, "big") + (0).to_bytes(3, "big")
    x = (rate << 44) | (0 << 41) | (7 << 36) | total
    si += x.to_bytes(8, "big") + bytes(16)
    vc_vendor = b"amanecer-test"
    vc = struct.pack("<I", len(vc_vendor)) + vc_vendor + struct.pack("<I", 1)
    c = b"TITLE=Synthetic noise"
    vc += struct.pack("<I", len(c)) + c
    out = b"fLaC" + bytes([0x00]) + len(si).to_bytes(3, "big") + si + bytes([0x84]) + len(vc).to_bytes(3, "big") + vc
    for f in range(frames):
        # block-size code 7: 16-bit (bs-1) follows; sample-rate code 0: from STREAMINFO; mono, 8-bit
        h = bytes([0xFF, 0xF8, 0x70, 0x02, f]) + struct.pack(">H", bs - 1)
        h += bytes([_crc8(h)])
        sub = bytes([0x02]) + bytes(R.getrandbits(8) for _ in range(bs))    # VERBATIM, 8-bit samples
        frame = h + sub
        frame += struct.pack(">H", _crc16(frame))
        out += frame
    return out


def docx(R, title="Quarterly synthetic report", creator="Test Author"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("word/document.xml", "<w:document>" + g.text(R, 20000).decode() + "</w:document>")
        z.writestr("docProps/core.xml", f'<?xml version="1.0"?><cp:coreProperties><dc:title>{title}</dc:title>'
                                         f'<dc:creator>{creator}</dc:creator></cp:coreProperties>')
    return buf.getvalue()


def xlsx(R):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("xl/workbook.xml", "<workbook>" + g.text(R, 9000).decode() + "</workbook>")
    return buf.getvalue()


def odt(R):
    data, _m = g.make_zip(R, odf=True, n=6)
    return data


def sevenz(R):
    """A 7z archive with one stored ("copy" coder) file (7zFormat.txt)."""
    payload = g.text(R, 5000)
    # header: kHeader, MainStreamsInfo{PackInfo, UnpackInfo(copy), SubStreamsInfo(CRC)}, FilesInfo(name)

    def num(v):
        return bytes([v]) if v < 0x80 else bytes([0x80 | (v >> 8), v & 0xFF]) if v < 0x4000 else b"\xff" + struct.pack("<Q", v)
    name = "notes.txt".encode("utf-16-le") + b"\0\0"
    hdr = (b"\x01\x04"                                         # Header, MainStreamsInfo
           b"\x06" + num(0) + num(1) + b"\x09" + num(len(payload)) + b"\x00"       # PackInfo
           b"\x07\x0b" + num(1) + b"\x00" + num(1) + b"\x01\x00" + b"\x0c" + num(len(payload)) + b"\x00"
           b"\x08\x0a\x01" + struct.pack("<I", zlib.crc32(payload)) + b"\x00"       # SubStreamsInfo CRC
           b"\x00"
           b"\x05" + num(1) + b"\x11" + num(len(name) + 1) + b"\x00" + name + b"\x00"
           b"\x00")
    start = struct.pack("<QQI", len(payload), len(hdr), zlib.crc32(hdr))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + payload + hdr


def _vint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def rar5(R):
    """A RAR 5.0 archive with one stored file (rarlab.com/technote.htm)."""
    data = g.text(R, 4000)

    def block(typ, flags, body, extra=b"", data_size=None):
        inner = _vint(typ) + _vint(flags) + (_vint(len(extra)) if flags & 1 else b"") + \
            (_vint(data_size) if flags & 2 else b"") + body + extra
        h = _vint(len(inner)) + inner
        return struct.pack("<I", zlib.crc32(h)) + h
    main = block(1, 0, _vint(0))
    name = b"notes.txt"
    fbody = _vint(0x04) + _vint(len(data)) + _vint(0o644) + struct.pack("<I", zlib.crc32(data)) + _vint(0) + \
        _vint(0) + _vint(len(name)) + name
    fh = block(2, 2, fbody, data_size=len(data))
    end = block(5, 0, _vint(0))
    return b"Rar!\x1a\x07\x01\x00" + main + fh + data + end


def tarball(R):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for i in range(3):
            b = g.text(R, 3000 + i * 1000)
            ti = tarfile.TarInfo(f"dir/file{i}.txt")
            ti.size, ti.mtime = len(b), 1700000000
            t.addfile(ti, io.BytesIO(b))
    return buf.getvalue()


def ole(R, stream="WordDocument"):
    """A version-3 Compound File ([MS-CFB]) with one stream in regular sectors (512-byte sectors)."""
    ss = 512
    body = bytes(R.getrandbits(8) for _ in range(8 * ss))           # >= 4096: regular stream
    nsec = len(body) // ss
    # sectors: 0 = FAT, 1 = directory, 2.. = stream
    fat = [0xFFFFFFFD, 0xFFFFFFFE] + [3 + i for i in range(nsec - 1)] + [0xFFFFFFFE]
    fat += [0xFFFFFFFF] * (ss // 4 - len(fat))

    def dirent(name, typ, start, size, child=0xFFFFFFFF):
        n = name.encode("utf-16-le") + b"\0\0"
        return (n.ljust(64, b"\0") + struct.pack("<HBB", len(n), typ, 1) + struct.pack("<III", 0xFFFFFFFF, 0xFFFFFFFF, child)
                + bytes(16) + bytes(4) + bytes(16) + struct.pack("<IQ", start, size))
    d = dirent("Root Entry", 5, 0xFFFFFFFE, 0, 1) + dirent(stream, 2, 2, len(body))
    d = d.ljust(ss, b"\0")
    hdr = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
           + struct.pack("<IIIIIIII", 0, 1, 1, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE) + struct.pack("<I", 0))
    hdr += struct.pack("<109I", 0, *([0xFFFFFFFF] * 108))
    return hdr + struct.pack(f"<{ss // 4}I", *fat) + d + body


def sqlite_db(R):
    data, _ = g.make_sqlite(R, rows=300)
    return data


def pe(R, checksum=True):
    """A minimal PE32 image: headers, one section, valid CheckSum."""
    from amanecer.carve.validators import pe_checksum
    sect = bytes(R.getrandbits(8) for _ in range(1024))
    mz = b"MZ" + bytes(58) + struct.pack("<I", 64)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 32, 0x1000)                 # section alignment
    struct.pack_into("<I", opt, 36, 0x200)                  # file alignment
    struct.pack_into("<I", opt, 56, 0x2000)                 # size of image
    struct.pack_into("<I", opt, 60, 0x200)                  # size of headers
    struct.pack_into("<I", opt, 92, 16)                     # number of data directories
    sh = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x1000, 0x1000, len(sect), 0x200, 0, 0, 0, 0, 0x60000020)
    head = (mz + coff + bytes(opt) + sh).ljust(0x200, b"\0")
    img = bytearray(head + sect)
    if checksum:
        off = 64 + 24 + 64
        struct.pack_into("<I", img, off, pe_checksum(bytes(img), off))
    return bytes(img)


def elf(R):
    """ELF64 little-endian with one PT_LOAD and a section header table."""
    code = bytes(R.getrandbits(8) for _ in range(2000))
    shstr = b"\0.text\0.shstrtab\0"
    eh = 64
    ph_off, ph = eh, 56
    code_off = eh + ph
    shstr_off = code_off + len(code)
    sh_off = (shstr_off + len(shstr) + 7) & ~7
    hdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x400000, ph_off, sh_off, 0,
                                                            64, 56, 1, 64, 3, 2)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, code_off, 0x400000, 0x400000, len(code), len(code), 0x1000)
    sh0 = bytes(64)
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x400000 + code_off, code_off, len(code), 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    body = hdr + phdr + code + shstr
    body = body.ljust(sh_off, b"\0")
    return body + sh0 + sh1 + sh2


def macho(R):
    """Mach-O 64 with one LC_SEGMENT_64 covering the file."""
    data = bytes(R.getrandbits(8) for _ in range(3000))
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0, 0x1000, 0, 0, 5, 5, 0, 0)
    hdr_len = 32 + len(seg)
    total = hdr_len + len(data)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0, 0x1000, 0, total, 5, 5, 0, 0)
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, len(seg), 0, 0)
    return hdr + seg + data


def eml(R):
    return (b"Return-Path: <sender@example.invalid>\r\nFrom: Test Sender <sender@example.invalid>\r\n"
            b"To: recipient@example.invalid\r\nSubject: Synthetic message\r\nDate: Mon, 2 Mar 2026 10:00:00 +0000\r\n"
            b"Message-ID: <1@example.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n"
            + g.text(R, 3000).replace(b"\n", b"\r\n"))


def mbox(R):
    return b"From sender@example.invalid Mon Mar  2 10:00:00 2026\n" + eml(R).replace(b"\r\n", b"\n") + b"\n"


def html(R):
    return (b"<!DOCTYPE html>\n<html><head><title>Synthetic page</title></head><body><p>" + g.text(R, 4000)
            + b"</p></body></html>\n")


def xml(R):
    return b'<?xml version="1.0" encoding="UTF-8"?>\n<root>' + b"".join(
        b"<item n=\"%d\">%s</item>\n" % (i, g.text(R, 80).replace(b"\n", b" ")) for i in range(40)) + b"</root>\n"


def json_doc(R):
    import json
    return json.dumps({"items": [{"id": i, "text": g.text(R, 60).decode()} for i in range(40)]}, indent=1).encode() + b"\n"


def pem(R):
    import base64
    der = der_cert(R)
    b = base64.b64encode(der)
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + \
        b"\n-----END CERTIFICATE-----\n"


def _der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + ln + body


def der_cert(R):
    """A DER X.509-shaped SEQUENCE (tbs, algorithm, signature): structure only, random key material."""
    tbs = _der(0x30, _der(0x02, b"\x01") + _der(0x30, _der(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
               + bytes(R.getrandbits(8) for _ in range(0)) + _der(0x30, _der(0x31, _der(0x30, _der(0x06, b"\x55\x04\x03")
                                                                                   + _der(0x0c, b"synthetic test"))))
               + _der(0x30, _der(0x17, b"260101000000Z") + _der(0x17, b"270101000000Z"))
               + _der(0x30, _der(0x30, _der(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")) + _der(0x03, b"\0" + bytes(R.getrandbits(8) for _ in range(270)))))
    alg = _der(0x30, _der(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b") + b"\x05\x00")
    sig = _der(0x03, b"\0" + bytes(R.getrandbits(8) for _ in range(256)))
    return _der(0x30, tbs + alg + sig)


def pdf(R, title="Synthetic annual summary"):
    data, _ = g.make_pdf(R, pages=6)
    return data.replace(b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Catalog /Pages 2 0 R >>", 1).replace(
        b"trailer\n<< /Size", b"trailer\n<< /Title (" + title.encode() + b") /Size")


def samples(seed=1) -> dict:
    R = random.Random(seed)
    txt = g.text(R, 6000)
    s = {
        "photo.jpg": jpeg_exif(R), "chart.png": png(R), "anim.gif": gif(R), "scan.bmp": bmp(R),
        "page.tif": tiff(R), "raw.cr2": tiff(R, b"Canon", cr2=True), "raw.nef": tiff(R, b"NIKON CORPORATION"),
        "raw.arw": tiff(R, b"SONY"), "raw.dng": tiff(R, b"SYNTHCAM", dng=True), "sound.wav": wav(R),
        "clip.avi": avi(R), "pic.webp": webp(R), "movie.mp4": mp4(R), "movie.mov": mp4(R, b"qt  "),
        "image.heic": heic(R), "video.mkv": mkv(R), "video.webm": mkv(R, b"webm"), "song.mp3": mp3(R),
        "noise.flac": flac(R), "report.docx": docx(R), "sheet.xlsx": xlsx(R), "text.odt": odt(R),
        "bundle.zip": g.make_zip(R, n=5)[0], "archive.7z": sevenz(R), "archive.rar": rar5(R),
        "notes.txt.gz": gzip.compress(txt, mtime=0), "notes.txt.bz2": bz2.compress(txt),
        "notes.txt.xz": lzma.compress(txt), "files.tar": tarball(R), "legacy.doc": ole(R),
        "legacy.xls": ole(R, "Workbook"), "summary.pdf": pdf(R), "message.eml": eml(R), "inbox.mbox": mbox(R),
        "data.sqlite": sqlite_db(R), "tool.exe": pe(R), "tool.elf": elf(R), "tool.macho": macho(R),
        "page.html": html(R), "data.xml": xml(R), "data.json": json_doc(R), "cert.pem": pem(R),
        "cert.cer": der_cert(R),
    }
    try:
        import tempfile
        import pstgen
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "m.pst")
            pstgen.sample(p, messages=4)
            s["mail.pst"] = open(p, "rb").read()
    except Exception:                       # pstgen needs nothing extra, but keep samples usable alone
        pass
    return {k: v for k, v in s.items() if v}


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for k, v in samples(int(sys.argv[2]) if len(sys.argv) > 2 else 1).items():
        with open(os.path.join(out, k), "wb") as f:
            f.write(v)
