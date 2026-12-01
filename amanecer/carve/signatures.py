"""The carving signature table: data, not code. One row per family:

  name      family name, also the default output folder (carved/<type>/ uses the validator's refined type)
  ext       default extension when the validator does not refine it
  heads     [(offset of the pattern inside the file, pattern bytes)]
  validator name of a function in carve.validators (structure walk -> true length + check level)
  max_size  never read further than this from the start
  fragments True if fragment search may be tried when the walk breaks (validators whose check
            detects a wrong join: CRCs, JPEG restart intervals, FLV tag sizes, PDF xref offsets)
  align     required alignment of the file start in the source: 512 (a sector; files on a file
            system start on sector or cluster boundaries) or 1, for the binary families whose
            validator checks a structure and is also searched at any byte offset (files inside other
            files, unaligned archive members, memory and swap images; carve --aligned-only turns
            this off). Text, mail and certificate families stay at 512: their validators check
            little, and their headers occur inside other files all the time
  probe     name of a function in carve.validators for a header that has no fixed bytes: given a
            run of whole sectors it yields the offsets of the sectors that hold such a header

Add a family by adding a row and, when none of the existing validators fits, a validator.
The families follow the common-format checklist PhotoRec documents; signatures and validators are
written from each format's specification (see validators.py, media_walks.py and container_walks.py).
"""
from __future__ import annotations

from dataclasses import dataclass

MiB, GiB = 1 << 20, 1 << 30


@dataclass(frozen=True)
class Sig:
    name: str
    ext: str
    heads: tuple
    validator: str
    max_size: int
    fragments: bool = False
    align: int = 512
    probe: str = ""


TABLE = [
    # images
    Sig("jpeg", "jpg", ((0, b"\xff\xd8\xff\xe0"), (0, b"\xff\xd8\xff\xe1"), (0, b"\xff\xd8\xff\xdb"),
                        (0, b"\xff\xd8\xff\xee"), (0, b"\xff\xd8\xff\xc0"), (0, b"\xff\xd8\xff\xe2")),
        "jpeg", 64 * MiB, True, align=1),
    Sig("png", "png", ((0, b"\x89PNG\r\n\x1a\n"),), "png", 256 * MiB, True, align=1),
    Sig("gif", "gif", ((0, b"GIF87a"), (0, b"GIF89a")), "gif", 64 * MiB, align=1),
    Sig("bmp", "bmp", ((0, b"BM"),), "bmp", 256 * MiB, align=1),
    Sig("tiff", "tif", ((0, b"II*\x00"), (0, b"MM\x00*")), "tiff", 512 * MiB, align=1),  # also CR2, NEF, ARW, DNG
    Sig("pcx", "pcx", tuple((0, bytes((10, v, 1, d))) for v in (0, 2, 3, 4, 5) for d in (1, 2, 4, 8)),
        "pcx", 256 * MiB, align=1),                                             # manufacturer, version, RLE, depth
    Sig("riff", "riff", ((0, b"RIFF"),), "riff", 4 * GiB, align=1),             # WAV, AVI, WebP
    Sig("bmff", "mp4", ((4, b"ftyp"),), "bmff", 16 * GiB, align=1),             # MP4, MOV, 3GP, M4A, HEIC, AVIF
    Sig("qt", "mov", tuple((4, h) for h in (b"mdat", b"moov", b"wide", b"pnot", b"free", b"skip")),
        "qt", 16 * GiB, align=1),                                               # QuickTime without ftyp
    Sig("flv", "flv", ((0, b"FLV\x01"),), "flv", 4 * GiB, True, align=1),
    Sig("ebml", "mkv", ((0, b"\x1a\x45\xdf\xa3"),), "ebml", 16 * GiB, align=1),  # MKV, WebM
    Sig("asf", "asf", ((0, bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")),), "asf", 16 * GiB, align=1),  # WMA, WMV
    Sig("mpegps", "mpg", ((0, b"\x00\x00\x01\xba"),), "mpeg_ps", 16 * GiB, align=1),  # MPEG program stream, VOB
    # audio
    Sig("mp3", "mp3", ((0, b"ID3"),), "mp3", 512 * MiB, align=1),
    Sig("flac", "flac", ((0, b"fLaC"),), "flac", 2 * GiB, align=1),
    Sig("au", "au", ((0, b".snd"),), "au", 4 * GiB, align=1),
    # archives and office containers
    Sig("zip", "zip", ((0, b"PK\x03\x04"),), "zip_", 4 * GiB, True, align=1),   # DOCX/XLSX/PPTX, ODF, JAR, EPUB, APK
    Sig("7z", "7z", ((0, b"7z\xbc\xaf\x27\x1c"),), "sevenzip", 16 * GiB, align=1),
    Sig("rar", "rar", ((0, b"Rar!\x1a\x07\x00"), (0, b"Rar!\x1a\x07\x01\x00")), "rar", 16 * GiB, align=1),
    Sig("gzip", "gz", ((0, b"\x1f\x8b\x08"),), "gzip_", 4 * GiB, True, align=1),
    Sig("bzip2", "bz2", ((0, b"BZh"),), "bzip2", 4 * GiB, align=1),
    Sig("xz", "xz", ((0, b"\xfd7zXZ\x00"),), "xz", 4 * GiB, align=1),
    Sig("tar", "tar", ((257, b"ustar"),), "tar", 16 * GiB, probe="tar_probe", align=1),  # the probe finds V7 headers
    Sig("wim", "wim", ((0, b"MSWIM\0\0\0"),), "wim", 64 * GiB, align=1),
    Sig("ole", "ole", ((0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),), "ole", 2 * GiB, align=1),  # DOC, XLS, PPT, MSG
    Sig("pdf", "pdf", ((0, b"%PDF-"),), "pdf", 2 * GiB, True, align=1),
    # mail and databases
    Sig("pst", "pst", ((0, b"!BDN"),), "pst", 64 * GiB),
    Sig("eml", "eml", ((0, b"Return-Path: "), (0, b"Received: "), (0, b"Delivered-To: "), (0, b"Message-ID: "),
                       (0, b"MIME-Version: "), (0, b"From: ")), "eml", 256 * MiB),
    Sig("mbox", "mbox", ((0, b"From "),), "mbox", 4 * GiB),
    Sig("sqlite", "sqlite", ((0, b"SQLite format 3\x00"),), "sqlite", 64 * GiB, align=1),
    # executables
    Sig("pe", "exe", ((0, b"MZ"),), "pe", 2 * GiB, align=1),
    Sig("elf", "elf", ((0, b"\x7fELF"),), "elf", 2 * GiB, align=1),
    Sig("macho", "macho", ((0, b"\xcf\xfa\xed\xfe"), (0, b"\xce\xfa\xed\xfe"), (0, b"\xfe\xed\xfa\xcf"),
                           (0, b"\xfe\xed\xfa\xce"), (0, b"\xca\xfe\xba\xbe")), "macho", 2 * GiB, align=1),
    # text
    Sig("html", "html", tuple((0, p + t) for p in (b"", b"\n", b"\r\n")
                        for t in (b"<!DOCTYPE html", b"<!doctype html", b"<!DOCTYPE HTML", b"<html", b"<HTML")), "html", 64 * MiB),
    Sig("xml", "xml", ((0, b"<?xml"),), "xml", 64 * MiB),
    Sig("json", "json", ((0, b'{"'), (0, b"{\n"), (0, b"{\r\n"), (0, b"[{"), (0, b"[\n")), "json_", 64 * MiB),
    # certificates and keys
    Sig("pem", "pem", ((0, b"-----BEGIN "),), "pem", 1 * MiB),
    Sig("der", "cer", ((0, b"\x30\x82"),), "der", 1 * MiB),
    # virtual-disk containers: handed to `amanecer recover`
    Sig("vm", "vm", ((0, b"conectix"), (0, b"vhdxfile"), (0, b"KDMV"), (0, b"QFI\xfb"),
                     (64, b"\x7f\x10\xda\xbe")), "vm", 0),
]

BY_NAME = {s.name: s for s in TABLE}
