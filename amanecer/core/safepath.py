"""Output paths built from names found in evidence, and the rules that keep outputs away from inputs.

Names read from a disk image, a PST or an archive are hostile input: they may hold "..", absolute
paths, drive letters, NUL and control characters, Windows reserved device names, trailing dots or
spaces, or components longer than any file system accepts. `safe_component` turns one such name into
a single harmless path component; `safe_parts` does it for a whole "/"- or "\\"-separated path. Every
place where an evidence name reaches the output tree goes through these.

`refuse_overlap` rejects an output that equals, contains or lies inside any input (real paths, so
symlinks do not hide an overlap); `create_new` creates a file exclusively, adding " (2)", " (3)" ...
on a clash, so nothing is ever replaced, and with mode 0o644 whatever the umask (no execute bit on
anything recovered: see `OUTPUT_MODE`). `same_device` tells whether an output would land on the same
file system or physical disk as an input (writing there can overwrite the very blocks being recovered).
"""
from __future__ import annotations

import hashlib
import os
import re

MAX_COMPONENT_BYTES = 200          # well under the 255-byte limit of NTFS, ext4, APFS, XFS
_BAD = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {f"{p}{i}" for p in ("COM", "LPT")
                                                                for i in list("123456789") + ["¹", "²", "³"]}


def _cap_bytes(s: str, limit: int) -> str:
    b = s.encode("utf-8", "surrogatepass")
    if len(b) <= limit:
        return s
    tag = "~" + hashlib.sha256(b).hexdigest()[:12]
    stem, ext = os.path.splitext(s)
    if len(ext.encode("utf-8", "surrogatepass")) > 32:
        stem, ext = s, ""
    room = limit - len(tag.encode()) - len(ext.encode("utf-8", "surrogatepass"))
    cut = stem.encode("utf-8", "surrogatepass")[:max(room, 1)].decode("utf-8", "ignore")
    return cut + tag + ext


def safe_component(name, max_bytes: int = MAX_COMPONENT_BYTES, max_chars: int | None = None) -> str:
    """One harmless path component for `name` (never empty, never "." or "..")."""
    s = name if isinstance(name, str) else (name or b"").decode("utf-8", "replace") if isinstance(name, bytes) \
        else str(name or "")
    s = s.encode("utf-8", "replace").decode("utf-8")       # lone surrogates from UTF-16 names
    s = _BAD.sub("_", s)
    if max_chars is not None:
        s = s[:max_chars]
    # trailing dots and spaces (Windows drops them), leading spaces; a leading dot stays (".bashrc"):
    # "." and ".." are all dots, so they come out empty here
    s = s.rstrip(" .").lstrip(" ")
    if not s:
        return "_"
    if s.split(".")[0].upper().rstrip(" ") in _RESERVED:
        s = "_" + s
    return _cap_bytes(s, max_bytes)


def safe_parts(path, seps: str = "/\\", **kw) -> list[str]:
    """Components of an evidence path, each made safe; "", "." and ".." components are dropped, so
    the result never climbs out of the directory it is joined to. Drive letters ("C:") become "C_".
    seps: the separators the path uses. A guest file system's paths (built with "/") pass "/": on
    ext4 or XFS a backslash is an ordinary character of a name (systemd's "\\x2d" escapes), and
    safe_component turns it into "_" within the one component."""
    s = path if isinstance(path, str) else (path or b"").decode("utf-8", "replace")
    if not kw and seps and os.environ.get("AMANECER_IMPL") == "rust" and os.environ.get("AMANECER_NATIVE") != "0":
        try:
            from amanecer_engine import recovery_path_parts
            return recovery_path_parts(s, seps)
        except (ImportError, UnicodeEncodeError):
            pass
    parts = [p for p in re.split("[" + re.escape(seps) + "]+", s) if p not in ("", ".", "..")]
    return [safe_component(p, **kw) for p in parts] or ["_"]


def safe_join(base: str, path, **kw) -> str:
    return os.path.join(base, *safe_parts(path, **kw))


def inside(a: str, b: str) -> bool:
    """True if path a is b or lies under b (real paths)."""
    a, b = os.path.realpath(a), os.path.realpath(b)
    if os.path.exists(a) and os.path.exists(b):
        try:
            if os.path.samefile(a, b):
                return True
        except OSError:
            pass
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def refuse_overlap(output: str, inputs) -> None:
    """ValueError if `output` equals, contains or lies inside any of `inputs`."""
    for s in inputs:
        if s and (inside(output, s) or inside(s, output)):
            raise ValueError(f"output {output!r} overlaps input {s!r}; give a separate location")


def new_or_empty_dir(path: str) -> str:
    """Create `path` or accept it if it is an empty directory; ValueError otherwise."""
    if os.path.exists(path):
        if not os.path.isdir(path):
            raise ValueError(f"output {path!r} exists and is not a directory")
        if os.listdir(path):
            raise ValueError(f"output {path!r} is not empty; give a new or empty directory")
    os.makedirs(path, exist_ok=True)
    return path


OUTPUT_MODE, OUTPUT_MODE_READONLY = 0o644, 0o444


def harden_mode(path_or_fd, read_only: bool = False) -> None:
    """Give an output file mode 0o644 (or 0o444): never an execute bit, never group/world writable."""
    m = OUTPUT_MODE_READONLY if read_only else OUTPUT_MODE
    if isinstance(path_or_fd, int):
        if hasattr(os, "fchmod"):                 # absent on Windows before Python 3.13
            os.fchmod(path_or_fd, m)
    elif not os.path.islink(path_or_fd):          # never follow a link out of the output tree
        os.chmod(path_or_fd, m)


def open_new(path: str, mode: str = "xb", **kw):
    """Open a new file exclusively, adding " (2)", " (3)" ... before the extension on a clash.
    Returns (file object, path actually used). Missing parent directories are created."""
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    stem, ext = os.path.splitext(path)
    k = 1
    while True:
        p = path if k == 1 else f"{stem} ({k}){ext}"
        try:
            f = open(p, mode, **kw)
        except FileExistsError:
            k += 1
        except IsADirectoryError:
            k += 1
        else:
            try:
                harden_mode(f.fileno())
            except OSError:
                pass
            return f, p
        if k > 10000:
            raise FileExistsError(path)


def create_new(path: str, data) -> str:
    """Write `data` to a new file (see open_new); return the path used."""
    f, p = open_new(path, "xb" if isinstance(data, (bytes, bytearray, memoryview)) else "x",
                    **({} if isinstance(data, (bytes, bytearray, memoryview)) else {"encoding": "utf-8"}))
    with f:
        f.write(data)
    return p


def image_files(img) -> list[str]:
    """Every host file an opened input image reads: the path, split-raw / EWF segments, extents."""
    out = [getattr(img, "path", None)]
    out += list(getattr(img, "segments", None) or [])
    inner = getattr(img, "inner", None) or getattr(img, "_raw", None)
    if inner is not None and inner is not img:
        out += image_files(inner)
    for e in getattr(img, "extent_files", None) or []:
        out.append(e)
    return [p for p in dict.fromkeys(out) if p and p != "<mem>"]


def refuse_output_file(output: str, inputs) -> None:
    """ValueError if `output` exists, or names (or lies inside) any input file."""
    refuse_overlap(output, inputs)
    if os.path.lexists(output):
        raise ValueError(f"output {output!r} already exists; give a new file name")


# --- same file system / same disk ----------------------------------------------------------------
def _existing_ancestor(path: str) -> str:
    p = os.path.abspath(path)
    while not os.path.exists(p):
        q = os.path.dirname(p)
        if q == p:
            break
        p = q
    return p


def _linux_family(dev: int) -> set:
    """Device numbers related to block device `dev` on Linux: itself, its whole disk, its partitions,
    and the devices under it (dm-crypt, LVM, md: /sys/.../slaves), recursively."""
    out, todo = set(), [dev]
    while todo and len(out) < 256:
        d = todo.pop()
        if d in out:
            continue
        out.add(d)
        base = f"/sys/dev/block/{os.major(d)}:{os.minor(d)}"
        if not os.path.exists(base):
            continue
        real = os.path.realpath(base)
        rel = [real, os.path.dirname(real)]                     # partition -> whole disk
        try:
            rel += [os.path.join(real, c) for c in os.listdir(real)]                       # partitions
            for sub in ("slaves", "holders"):
                sd = os.path.join(real, sub)
                if os.path.isdir(sd):
                    rel += [os.path.realpath(os.path.join(sd, c)) for c in os.listdir(sd)]
        except OSError:
            pass
        for r in rel:
            try:
                with open(os.path.join(r, "dev")) as f:
                    ma, mi = f.read().strip().split(":")
                todo.append(os.makedev(int(ma), int(mi)))
            except (OSError, ValueError):
                pass
    return out


def _mac_disk_name(dev: int, char: bool) -> str | None:
    """The /dev/diskN[sM...] name of a device number on macOS."""
    import stat
    try:
        names = [n for n in os.listdir("/dev") if n.startswith("rdisk" if char else "disk")]
    except OSError:
        return None
    for n in names:
        try:
            st = os.stat("/dev/" + n)
        except OSError:
            continue
        if (stat.S_ISCHR(st.st_mode) if char else stat.S_ISBLK(st.st_mode)) and st.st_rdev == dev:
            return n[1:] if char else n
    return None


def _mac_family(name: str, depth: int = 0) -> set:
    """Whole-disk names related to diskN...: the whole disk itself and, for an APFS container, the
    physical stores it lives on (through `diskutil info -plist`)."""
    m = re.match(r"(disk\d+)", name or "")
    if not m:
        return set()
    out = {m.group(1)}
    if depth > 3:
        return out
    import plistlib
    import subprocess
    for target in {name, m.group(1)}:
        try:
            r = subprocess.run(["diskutil", "info", "-plist", "/dev/" + target], capture_output=True, timeout=15)
            info = plistlib.loads(r.stdout) if r.returncode == 0 else {}
        except (OSError, subprocess.SubprocessError, plistlib.InvalidFileException, ValueError):
            info = {}
        parents = [info.get("ParentWholeDisk")]
        parents += [s.get("APFSPhysicalStore") for s in info.get("APFSPhysicalStores") or [] if isinstance(s, dict)]
        for p in parents:
            if isinstance(p, str) and p.startswith("disk"):
                for q in _mac_family(p, depth + 1):
                    out.add(q)
    return out


def device_family(dev: int, char: bool = False) -> set:
    """Identifiers of everything on the same physical disk as device number `dev`."""
    import sys
    if sys.platform == "darwin":
        name = _mac_disk_name(dev, char)
        return {("disk", n) for n in _mac_family(name)} if name else {("dev", dev)}
    if sys.platform.startswith("linux"):
        return {("dev", d) for d in _linux_family(dev)}
    return {("dev", dev)}


def same_device(output: str, inputs) -> list[tuple[str, str]]:
    """[(input, reason)] for every input on the same file system or physical disk as `output`."""
    import stat
    hits = []
    try:
        odev = os.stat(_existing_ancestor(output)).st_dev
    except OSError:
        return hits
    ofam = None
    for i in inputs:
        try:
            st = os.stat(i)
        except OSError:
            continue
        if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            if ofam is None:
                ofam = device_family(odev)
            if device_family(st.st_rdev, stat.S_ISCHR(st.st_mode)) & ofam:
                hits.append((i, "the output is on a file system on this input device (or another partition of the "
                                "same disk)"))
        elif st.st_dev == odev:
            hits.append((i, "the output is on the same file system as this input"))
    return hits
