"""Treat everything amanecer writes out of evidence as untrusted: permissions, danger flags, virus scan,
quarantine archive. See docs/handling-recovered-files.md.

  harden_tree(out)       every file 0o644 (0o444 with read_only): no execute bits
  classify(path)         why a file is "potentially dangerous" (executable, script, macros, PDF
                         JavaScript, shortcut), or [] -- from its content, not only its name
  clamav_scan(paths)     run ClamAV (clamscan / clamdscan) if installed; results per file
  archive(out, files)    move outputs into a password-less, clearly named ZIP (members 0o644)

Nothing here ever opens, previews or executes an output.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import zipfile

from .safepath import harden_mode

ARCHIVE_NAME = "QUARANTINE-untrusted-recovered-files-DO-NOT-OPEN-ON-A-WORKSTATION.zip"
REPORT_NAME = "output-safety.json"
SCRIPT_EXT = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta", ".scr",
              ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".php", ".jar", ".msi", ".msp", ".reg", ".com",
              ".cpl", ".inf", ".application", ".appref-ms", ".url", ".scf", ".iqy", ".xll", ".lnk"}
MACRO_EXT = {".docm", ".dotm", ".xlsm", ".xltm", ".xlsb", ".xlam", ".pptm", ".potm", ".ppsm", ".ppam"}
SCAN_LIMIT = 64 << 20                 # bytes searched for PDF / OLE markers per file


def walk_files(out: str) -> list[str]:
    if os.path.isfile(out):
        return [out]
    res = []
    for root, dirs, files in os.walk(out):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            if not os.path.islink(p) and os.path.isfile(p):
                res.append(p)
    return res


def harden_tree(out: str, read_only: bool = False) -> int:
    n = 0
    for p in walk_files(out):
        try:
            harden_mode(p, read_only)
            n += 1
        except OSError:
            pass
    return n


def _pe(head: bytes) -> bool:
    if head[:2] != b"MZ" or len(head) < 64:
        return False
    lfa, = struct.unpack_from("<I", head, 60)
    return lfa + 4 <= len(head) and head[lfa:lfa + 4] == b"PE\0\0"


def classify(path: str) -> list[str]:
    """Reasons `path` is potentially dangerous to open, or []."""
    why = []
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return why
    if _pe(head):
        why.append("Windows executable (PE)")
    elif head[:2] == b"MZ":
        why.append("DOS/Windows executable (MZ)")
    if head[:4] == b"\x7fELF":
        why.append("ELF executable")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        why.append("Mach-O executable")
    if head[:4] == b"\xca\xfe\xba\xbe":
        why.append("Mach-O universal binary or Java class")
    if head[:2] == b"#!":
        why.append("script (#! interpreter line)")
    if head[:20] == b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46":
        why.append("Windows shortcut (LNK)")
    if ext in SCRIPT_EXT and not why:
        why.append(f"script or launcher by name ({ext})")
    if head[:4] == b"PK\x03\x04" or ext in MACRO_EXT:
        try:
            with zipfile.ZipFile(path) as z:
                names = [n.lower() for n in z.namelist()[:20000]]
            if any(n.endswith("vbaproject.bin") for n in names):
                why.append("Office document with macros (vbaProject.bin)")
            if any(os.path.splitext(n)[1] in {".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".lnk", ".hta", ".bat"}
                   for n in names):
                why.append("archive containing executables or scripts")
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, RuntimeError):
            if ext in MACRO_EXT:
                why.append(f"macro-enabled Office type by name ({ext})")
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        body = _body(path)
        if b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T" in body or b"VBA" in body and b"Attribut" in body:
            why.append("legacy Office document with macros (VBA project)")
    if head.lstrip()[:5] == b"%PDF-" or b"%PDF-" in head[:1024]:
        body = _body(path)
        found = [k.decode() for k in (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction", b"/AA")
                 if re.search(re.escape(k) + rb"[\s/<(\[]", body)]
        if any(k in found for k in ("/JavaScript", "/JS")):
            why.append("PDF with JavaScript")
        if "/Launch" in found:
            why.append("PDF with a Launch action")
        if "/EmbeddedFile" in found:
            why.append("PDF with embedded files")
    return why


def _body(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(SCAN_LIMIT)
    except OSError:
        return b""


def clamav_scan(paths: list[str], timeout: int = 3600) -> dict:
    """{"status": "clean" | "infected" | "error" | "not available", "engine", "infected": {path: sig}}"""
    exe = shutil.which("clamdscan") or shutil.which("clamscan")
    if not exe:
        return dict(status="not available", engine=None, infected={},
                    message="ClamAV is not installed (clamscan / clamdscan not on PATH); outputs were NOT scanned. "
                            "Install ClamAV (e.g. apt install clamav, brew install clamav) and run freshclam.")
    try:
        ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        ver = exe
    infected, errors, rcs = {}, [], set()
    for i in range(0, len(paths), 200):
        chunk = paths[i:i + 200]
        cmd = [exe, "--no-summary", "--stdout"] + (["--fdpass"] if exe.endswith("clamdscan") else []) + ["--"] + chunk
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as e:
            errors.append(str(e))
            continue
        rcs.add(r.returncode)
        for line in r.stdout.splitlines():
            m = re.match(r"(.*): (.+) FOUND$", line)
            if m:
                infected[m.group(1)] = m.group(2)
            elif line.endswith(" ERROR"):
                errors.append(line)
    status = "infected" if infected else "error" if errors or (rcs - {0, 1}) else "clean"
    return dict(status=status, engine=ver, infected=infected, errors=errors[:50], files_scanned=len(paths))


def is_report(out: str, p: str) -> bool:
    """amanecer's own top-level reports stay outside the archive."""
    return os.path.dirname(p) == out and os.path.splitext(p)[1].lower() in (".json", ".csv", ".txt", ".log", ".md")


def archive(out: str, files: list[str]) -> dict:
    """Move `files` (inside directory `out`) into the quarantine ZIP; the loose copies are removed."""
    from .safepath import open_new
    f, zpath = open_new(os.path.join(out, ARCHIVE_NAME))
    moved = []
    with f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        z.comment = (b"Untrusted files recovered from evidence by amanecer. Not password-protected. Open only "
                     b"in an isolated analysis environment.")
        for p in files:
            rel = os.path.relpath(p, out)
            zi = zipfile.ZipInfo.from_file(p, rel)
            zi.external_attr = (0o100644 << 16)
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as src, z.open(zi, "w", force_zip64=True) as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            moved.append(rel)
    for p in files:
        os.remove(p)
    for root, dirs, _files in os.walk(out, topdown=False):
        for d in dirs:
            dp = os.path.join(root, d)
            try:
                os.rmdir(dp)                    # only empty directories
            except OSError:
                pass
    return dict(path=zpath, members=len(moved), password=None,
                note="password-less ZIP: the name, not encryption, is the warning; extract only in an isolated VM")
