"""Run log / provenance manifest (`amanecer-run.json`) and `amanecer verify-output`.

Every command that reads evidence records, in one JSON file created exclusively:

  deterministic   everything that depends only on the inputs, the options and the software:
                  versions, platform, argv and parsed options, each input (size, type, SHA-256 and
                  optionally MD5/SHA-1, stored E01/AFF4 hashes and whether they were verified),
                  every output file (size, SHA-256), stdout digest, warnings, errors, exit code.
                  Serialised with sorted keys, so two identical runs give byte-identical content;
                  `deterministic_sha256` is the SHA-256 of that canonical serialisation.
  timing          start / end UTC timestamps and duration, kept apart on purpose.

Inputs are hashed by streaming reads of files opened read-only; nothing is ever written to them.
See docs/forensic-use.md.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import os
import platform
import stat
import subprocess
import sys
import time

MANIFEST = "amanecer-run.json"
SUMMARY = "amanecer-run.txt"
FORMAT_VERSION = 1
CHUNK = 8 << 20

# command path -> (argument names that are inputs, (output argument, "dir" | "file") or None)
COMMANDS = {
    "scan": (["image"], None),
    "capacity": (["image"], None),
    "recover": (["image", "parent"], ("output", "dir")),
    "repair": (["container"], ("output", "dir")),
    "shadows list": (["image"], None),
    "shadows extract": (["image"], ("output", "dir")),
    "image info": (["image"], None),
    "image verify": (["image"], None),
    "image convert": (["image"], ("output", "file")),
    "pst rebuild": (["input"], ("output", "file")),
    "pst export": (["input"], ("output", "dir")),
    "salvage": (["inputs"], ("output", "dir")),
    "match-attachments": (["encrypted", "source"], ("output", "dir")),
    "undelete": (["image"], ("output", "dir")),
    "carve": (["image"], ("output", "dir")),
    "probe": (["image"], None),
    "adapter run": (["input"], ("output", "dir")),
}

_current = None


def current():
    """The Run being recorded in this process, or None."""
    return _current


def record(key: str, value) -> None:
    """Let a command add a fact to the manifest (e.g. a stored-hash verification result)."""
    if _current is not None:
        _current.facts[key] = value


def hash_file(path: str, algos=("sha256",)) -> dict:
    """Streaming digests of a file or device opened read-only."""
    hs = {a: hashlib.new(a) for a in algos}
    n = 0
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb", buffering=0) as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            n += len(b)
            for h in hs.values():
                h.update(b)
    return dict(bytes_hashed=n, **{a: h.hexdigest() for a, h in hs.items()})


def _kind(st) -> str:
    m = st.st_mode
    return ("regular file" if stat.S_ISREG(m) else "directory" if stat.S_ISDIR(m) else
            "block device" if stat.S_ISBLK(m) else "character device" if stat.S_ISCHR(m) else "other")


def _size(path: str, st) -> int:
    if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
        from .image import _device_size
        fd = os.open(path, os.O_RDONLY)
        try:
            return _device_size(fd)
        finally:
            os.close(fd)
    return st.st_size


def describe_input(path: str, algos, do_hash: bool) -> dict:
    ent = dict(path=os.path.abspath(path))
    try:
        st = os.stat(path)
    except OSError as e:
        ent["error"] = f"{type(e).__name__}: {e.strerror or e}"
        return ent
    ent["type"] = _kind(st)
    if stat.S_ISDIR(st.st_mode):
        files = []
        for root, dirs, fs in os.walk(path):
            dirs.sort()
            for f in sorted(fs):
                p = os.path.join(root, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                files.append(dict(relpath=os.path.relpath(p, path).replace(os.sep, "/"),
                                  **_file_entry(p, algos, do_hash)))
        ent["files"] = files
        return ent
    ent.update(_file_entry(path, algos, do_hash, st))
    return ent


def _file_entry(p, algos, do_hash, st=None) -> dict:
    st = st or os.stat(p)
    ent = dict(size=_size(p, st))
    if not do_hash:
        ent["hash"] = "skipped (--no-hash-inputs)"
        return ent
    try:
        h = hash_file(p, algos)
    except OSError as e:
        ent["hash_error"] = f"{type(e).__name__}: {e.strerror or e}"
        return ent
    if h.pop("bytes_hashed") != ent["size"]:
        ent["hash_note"] = "bytes read differ from the reported size"
    ent.update(h)
    return ent


def _git_commit():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if not os.path.exists(os.path.join(root, ".git")):
        return None
    try:
        r = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return None
        d = subprocess.run(["git", "-C", root, "status", "--porcelain", "--untracked-files=no"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.strip() + ("-dirty" if d.stdout.strip() else "")
    except (OSError, subprocess.SubprocessError):
        return None


def software() -> dict:
    from .. import __version__
    from . import native
    nat = "pure python"
    if native.HAVE_NATIVE:
        v = getattr(native._mod, "__version__", None)
        if v is None:
            try:
                from importlib.metadata import version
                v = version("amanecer-native")
            except Exception:  # noqa: BLE001
                v = "unknown version"
        nat = f"amanecer_native {v}" + ("" if native.enabled() else " (installed, disabled)")
    return dict(amanecer_version=__version__, git_commit=_git_commit(),
                python=f"{platform.python_implementation()} {platform.python_version()}",
                native_extension=nat, platform=platform.platform())


def _jsonable(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    return str(v)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")


def _utc(t: float) -> str:
    return _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class _Tee(io.TextIOBase):
    """Passes text through to the real stream and keeps a digest (stdout) or the lines (stderr)."""

    def __init__(self, inner, keep_lines: bool):
        self.inner, self.keep, self.h, self.n, self.buf = inner, keep_lines, hashlib.sha256(), 0, []

    def write(self, s):
        b = s.encode("utf-8", "surrogateescape")
        self.h.update(b)
        self.n += len(b)
        self.buf.append(s)
        return self.inner.write(s)

    def flush(self):
        self.inner.flush()

    def isatty(self):
        return getattr(self.inner, "isatty", lambda: False)()

    @property
    def encoding(self):
        return getattr(self.inner, "encoding", "utf-8")

    def text(self):
        return "".join(self.buf)


def command_path(a) -> str:
    parts = [a.cmd]
    for k in ("image_cmd", "pst_cmd", "shadows_cmd", "job_cmd", "tools_cmd", "adapter_cmd", "evidence_cmd"):
        if getattr(a, k, None):
            parts.append(getattr(a, k))
    return " ".join(parts)


def _inputs(a, names):
    out = []
    for n in names:
        v = getattr(a, n, None)
        out += v if isinstance(v, list) else [v] if v else []
    return out


class Run:
    def __init__(self, a, argv):
        self.a, self.argv = a, list(argv)
        self.cmd = command_path(a)
        in_names, outspec = COMMANDS[self.cmd]
        self.inputs = _inputs(a, in_names)
        self.out_kind = outspec[1] if outspec else None
        self.output = getattr(a, outspec[0]) if outspec else None
        self.algos = ("sha256", "md5", "sha1") if getattr(a, "extra_hashes", False) else ("sha256",)
        self.facts: dict = {}
        self.t0 = time.time()
        self.manifest_path = self._manifest_path()

    def _manifest_path(self):
        log = getattr(self.a, "log", None)
        if log:
            return log
        if self.out_kind == "dir":
            return os.path.join(self.output, MANIFEST)
        if self.out_kind == "file":
            return self.output + "." + MANIFEST
        return None

    def begin(self):
        """Check the manifest location, then describe and hash the inputs (before the command runs)."""
        global _current
        from .safepath import refuse_output_file, refuse_overlap
        self.writable = self.manifest_path is not None
        if getattr(self.a, "log", None):
            refuse_output_file(self.a.log, self.inputs + ([self.output] if self.out_kind == "file" else []))
        if self.out_kind == "dir" and not getattr(self.a, "log", None):
            # never put a manifest into a folder the command will refuse (pre-existing, non-empty,
            # overlapping an input): the command's own check reports the problem
            try:
                refuse_overlap(self.output, self.inputs)
                if os.path.exists(self.output) and (not os.path.isdir(self.output) or os.listdir(self.output)):
                    self.writable = False
            except ValueError:
                self.writable = False
        if self.out_kind == "file" and not getattr(self.a, "log", None):
            if os.path.lexists(self.output) or os.path.lexists(self.manifest_path):
                self.writable = False
        do_hash = not getattr(self.a, "no_hash_inputs", False)
        self.input_records = [self._describe_input(p, do_hash) for p in self.inputs]
        self.out_tee, self.err_tee = _Tee(sys.stdout, False), _Tee(sys.stderr, True)
        self._saved = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = self.out_tee, self.err_tee
        _current = self

    def _describe_input(self, p, do_hash):
        ent = dict(argument=p, **describe_input(p, self.algos, do_hash))
        if self.cmd in ("pst rebuild", "pst export", "salvage", "match-attachments") or "error" in ent \
                or ent.get("type") == "directory":
            return ent
        # a disk image: every host file it reads (segments, extents) and the hashes it stores
        try:
            from .image import Image
            from .safepath import image_files
            with Image(p, getattr(self.a, "image_format", "auto")) as img:
                segs = [s for s in image_files(img) if os.path.abspath(s) != ent["path"]]
                if segs:
                    ent["segments"] = [describe_input(s, self.algos, do_hash) for s in segs]
                info = img.info()
                ent["image_format"] = info.get("kind")
                ent["media_size"] = getattr(img, "size", None)
                stored = {k: v for k, v in (info.get("stored_hashes") or {}).items() if v}
                for k in ("md5", "sha1"):
                    if info.get(f"stored_{k}"):
                        stored[k] = info[f"stored_{k}"]
                if stored:
                    ent["stored_hashes"] = stored
                    ent["stored_hashes_verified"] = "not checked (use --verify-stored-hash or `image verify`)"
                    if getattr(self.a, "verify_stored_hash", False):
                        r = img.verify(log=lambda *x: None)
                        ent["stored_hashes_verified"] = r.get("verified")
                        ent["stored_hash_check"] = _jsonable(r)
        except Exception as e:  # noqa: BLE001 - the command itself reports unreadable inputs
            ent["image_open_error"] = f"{type(e).__name__}: {e}"
        return ent

    def _outputs(self):
        if self.out_kind == "file":
            root = os.path.dirname(os.path.abspath(self.output))
            paths = [os.path.abspath(self.output)] if os.path.isfile(self.output) else []
        elif self.out_kind == "dir":
            root = os.path.abspath(self.output)
            paths = list(walk_outputs(root))
        else:
            return None, []
        mp = os.path.abspath(self.manifest_path) if self.manifest_path else None
        # (every command, salvage included, refuses a non-empty output folder, so all files under
        # the output root are this run's)
        skip = {mp, summary_path(mp) if mp else None}
        recs = []
        for p in paths:
            if p in skip:
                continue
            ent = dict(path=os.path.relpath(p, root).replace(os.sep, "/"), size=os.path.getsize(p))
            ent.update({k: v for k, v in hash_file(p, self.algos).items() if k != "bytes_hashed"})
            recs.append(ent)
        return root, recs

    def finish(self, code: int, error: str | None) -> int:
        global _current
        sys.stdout, sys.stderr = self._saved
        _current = None
        if not self.writable and self.manifest_path and code != 2:
            print(f"amanecer: note: run manifest not written: {self.output} was not a new or empty location "
                  "(give --log FILE)", file=sys.stderr)
        if not self.writable or (self.out_kind == "dir" and not getattr(self.a, "log", None)
                                 and not os.path.isdir(self.output)):
            return code
        t1 = time.time()
        root, outs = self._outputs()
        stdout = self.out_tee.text()
        warnings = [ln.strip() for ln in stdout.splitlines()
                    if ln.strip().lower().startswith(("note:", "warning", "damaged:"))]
        opts = {k: _jsonable(v) for k, v in sorted(vars(self.a).items()) if k != "fn" and not k.startswith("_")}
        det = dict(
            software=software(), command=self.cmd, argv=self.argv, options=opts,
            inputs=self.input_records, output_kind=self.out_kind, output_root=root, outputs=outs,
            hash_algorithms=list(self.algos), facts=_jsonable(self.facts),
            stdout=dict(bytes=self.out_tee.n, sha256=self.out_tee.h.hexdigest()),
            stderr=self.err_tee.text().splitlines(), warnings=warnings,
            errors=[error] if error else [], exit_code=code)
        doc = dict(amanecer_run_manifest=FORMAT_VERSION, deterministic=det,
                   deterministic_sha256=hashlib.sha256(canonical(det)).hexdigest(),
                   timing=dict(started_utc=_utc(self.t0), ended_utc=_utc(t1),
                               duration_seconds=round(t1 - self.t0, 3)))
        try:
            d = os.path.dirname(self.manifest_path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(self.manifest_path, "xb") as f:
                f.write(canonical(doc) + b"\n")
            if not getattr(self.a, "no_run_summary", False):
                with open(summary_path(self.manifest_path), "x", encoding="utf-8") as f:
                    f.write(summary_text(doc))
            # the manifest gets the same file mode as the outputs it describes (output safety)
            mode = 0o444 if getattr(self.a, "read_only_outputs", False) else 0o644
            for q in (self.manifest_path, summary_path(self.manifest_path)):
                if os.path.isfile(q):
                    os.chmod(q, mode)
        except OSError as e:
            print(f"amanecer: error: run manifest not written: {e.strerror or e}: {self.manifest_path}",
                  file=sys.stderr)
            return code or 2
        return code


def summary_path(manifest_path: str) -> str:
    p = os.path.splitext(manifest_path)[0] + ".txt"
    return p if p != manifest_path else manifest_path + ".txt"


def walk_outputs(root):
    for d, dirs, fs in os.walk(root):
        dirs.sort()
        for f in sorted(fs):
            p = os.path.join(d, f)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p


def summary_text(doc) -> str:
    d, t = doc["deterministic"], doc["timing"]
    s = d["software"]
    L = [f"amanecer run: {d['command']}  (exit code {d['exit_code']})",
         f"started {t['started_utc']}  ended {t['ended_utc']}  ({t['duration_seconds']} s)",
         f"amanecer {s['amanecer_version']}" + (f" (git {s['git_commit']})" if s["git_commit"] else "")
         + f"; {s['python']}; native: {s['native_extension']}; {s['platform']}",
         "command line: amanecer " + " ".join(d["argv"]), "", "Inputs (read only):"]
    for i in d["inputs"]:
        L.append(f"  {i['path']}  [{i.get('type', '?')}]  {i.get('size', '')} bytes  "
                 f"sha256 {i.get('sha256', i.get('hash', i.get('error', i.get('hash_error', '-'))))}")
        for sg in i.get("segments", []):
            L.append(f"    segment {sg['path']}  {sg.get('size', '')} bytes  sha256 {sg.get('sha256', '-')}")
        for fe in i.get("files", []):
            L.append(f"    {fe['relpath']}  {fe['size']} bytes  sha256 {fe.get('sha256', fe.get('hash', '-'))}")
        if i.get("stored_hashes"):
            L.append(f"    stored hashes {i['stored_hashes']}; verified: {i['stored_hashes_verified']}")
    L += ["", f"Outputs ({len(d['outputs'])} files under {d['output_root']}):" if d["output_root"] else
          "Outputs: none (results on stdout only)"]
    L += [f"  {o['path']}  {o['size']} bytes  sha256 {o['sha256']}" for o in d["outputs"]]
    L.append(f"stdout: {d['stdout']['bytes']} bytes, sha256 {d['stdout']['sha256']}")
    for k in ("warnings", "errors"):
        if d[k]:
            L += ["", k.capitalize() + ":"] + [f"  {w}" for w in d[k]]
    L += ["", f"deterministic_sha256 {doc['deterministic_sha256']}",
          "Check later with: amanecer verify-output <output folder or manifest>", ""]
    return "\n".join(L)


# -- verify-output -------------------------------------------------------------------------------

def verify_output(target: str) -> dict:
    """Recheck every output listed in a manifest. `target`: an output folder or a manifest file."""
    if os.path.isdir(target):
        mpath, root_override = os.path.join(target, MANIFEST), os.path.abspath(target)
    else:
        mpath, root_override = target, None
    with open(mpath, "rb") as f:
        doc = json.loads(f.read())
    det = doc["deterministic"]
    res = dict(manifest=os.path.abspath(mpath), modified=[], missing=[], extra=[], ok=0,
               manifest_self_consistent=hashlib.sha256(canonical(det)).hexdigest() == doc.get("deterministic_sha256"))
    root = det.get("output_root")
    if det.get("output_kind") == "dir" and root_override:
        root = root_override
    if not root:
        res["note"] = "this run wrote no output files"
        return res
    algos = det.get("hash_algorithms") or ["sha256"]
    listed = set()
    for o in det["outputs"]:
        p = os.path.join(root, *o["path"].split("/"))
        listed.add(os.path.abspath(p))
        if not os.path.isfile(p):
            res["missing"].append(o["path"])
            continue
        h = hash_file(p, algos)
        if h["bytes_hashed"] != o["size"] or any(h[a] != o.get(a, h[a]) for a in algos):
            res["modified"].append(dict(path=o["path"], expected_sha256=o["sha256"], actual_sha256=h["sha256"],
                                        expected_size=o["size"], actual_size=h["bytes_hashed"]))
        else:
            res["ok"] += 1
    if det.get("output_kind") == "dir":
        mine = {os.path.abspath(mpath), summary_path(os.path.abspath(mpath))}
        for p in walk_outputs(root):
            ap = os.path.abspath(p)
            if ap not in listed and ap not in mine:
                res["extra"].append(os.path.relpath(p, root).replace(os.sep, "/"))
    res["verified"] = not (res["modified"] or res["missing"] or res["extra"]) and res["manifest_self_consistent"]
    return res


def cmd_verify_output(a):
    r = verify_output(a.target)
    print(json.dumps(r, indent=2))
    return 0 if r.get("verified", True) else 1


def add_run_options(parser, suppress: bool) -> None:
    """Options every evidence-reading command accepts (also before the command name)."""
    kw = dict(default=__import__("argparse").SUPPRESS) if suppress else {}
    parser.add_argument("--log", metavar="FILE", help="write the run manifest (JSON) to FILE, created new; "
                        f"default: {MANIFEST} in the output folder, or OUTPUT.{MANIFEST} for a file output",
                        **kw)
    parser.add_argument("--no-hash-inputs", action="store_true",
                        help="do not hash the inputs (huge inputs); the manifest records that it was skipped",
                        **kw)
    parser.add_argument("--extra-hashes", action="store_true",
                        help="also record MD5 and SHA-1 of inputs and outputs", **kw)
    parser.add_argument("--verify-stored-hash", action="store_true",
                        help="recompute an E01/AFF4 image's stored hash before running and record the result",
                        **kw)
    parser.add_argument("--no-run-summary", action="store_true",
                        help=f"do not write the human-readable {SUMMARY} next to the manifest", **kw)


def register(sp):
    p = sp.add_parser("verify-output", help="recheck every output file against the run manifest",
                      description="Rehash every file listed in amanecer-run.json and report files that were "
                                  "modified, are missing, or were added. Exit 1 on any difference.")
    p.add_argument("target", help="output folder (holding amanecer-run.json) or a manifest file")
    p.set_defaults(fn=cmd_verify_output)
