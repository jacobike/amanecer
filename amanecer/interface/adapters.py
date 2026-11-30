"""The adapter runner: maintained external tools, run sandboxed, pinned and parsed.

A manifest adapters/<id>.json declares:
  id, catalogue           the adapter and its catalogue entry (catalogue/tools/<catalogue>.yaml)
  binaries                {name: {"version_cmd": [...], "version_regex": "...",
                                  "pinned": {"version": str|{platform: str}|null,
                                              "sha256": {platform: hex}, "status": "pinned"|"unpinned",
                                              "note": why}}}
  operations              {op: {"argv": [...template...], "input_types": [...], "output_types": [...],
                                "params": {name: {"type": "integer"|"enum"|"name", "values": [...],
                                                  "argv": [...template...]}},
                                "stdout_to": FILE|null, "parser": PARSER}}
  sandbox                 {"network": false, "max_runtime_s": N, "container_image": IMAGE|null}

argv is a template, never a shell string. Placeholders: {input}, {output}, {binary:NAME}, and the
declared params, each validated by type (integers, enum values, or a plain name [A-Za-z0-9._-]);
there is no way to pass a free-form argument.

Sandbox, in order: a throwaway container (docker or podman: --network none, input mounted
read-only, only the output folder writable) when the manifest names an image that is present
locally; on Linux, bubblewrap (bwrap) when installed; otherwise the step is refused unless
--unsandboxed is given, which the run manifest records.
"""
from __future__ import annotations

from contextlib import nullcontext
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

from .registry import DATA

ADAPTER_DIR = os.path.join(DATA, "adapters")
UNCHECKED = "complete (unchecked)"


def load_all() -> dict:
    out = {}
    for p in sorted(glob.glob(os.path.join(ADAPTER_DIR, "*.json"))):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        out[d["id"]] = d
    return out


def get(aid: str) -> dict:
    a = load_all()
    if aid not in a:
        raise ValueError(f"unknown adapter {aid!r}; one of {', '.join(a)}")
    return a[aid]


def plat() -> str:
    return f"{sys.platform}-{platform.machine().lower()}"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check_binary(name: str, spec: dict) -> dict:
    exe = shutil.which(name)
    r = dict(name=name, installed=bool(exe), path=exe, version=None, sha256=None, pin="unpinned")
    if not exe:
        return r
    r["sha256"] = _sha256(os.path.realpath(exe))
    vc = spec.get("version_cmd")
    if vc:
        try:
            p = subprocess.run([exe] + vc[1:], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
            txt = (p.stdout + p.stderr).decode("utf-8", "replace")
            m = re.search(spec.get("version_regex", r"(\d[\w.\-]*)"), txt)
            r["version"] = m.group(1) if m else None
        except (OSError, subprocess.SubprocessError):
            pass
    _mark_pin(r, spec, plat())
    return r


def _mark_pin(report, spec, system):
    pin = spec.get("pinned") or {}
    want_sha = (pin.get("sha256") or {}).get(system)
    want_ver = pin.get("version")
    if isinstance(want_ver, dict):          # {platform: version}; no entry for this platform = no pin here
        want_ver = want_ver.get(system)
    if want_ver or want_sha:
        bad = (want_ver and want_ver != report["version"]) or (want_sha and want_sha != report["sha256"])
        report["pin"] = "mismatch" if bad else "match"


def _require_pins(adapter, bins):
    for b in bins:
        if not b["installed"]:
            raise ValueError(f"adapter {adapter['id']}: {b['name']} is not installed (see `amanecer tools install "
                             f"{adapter['catalogue']}`)")
        if b["pin"] == "mismatch":
            raise ValueError(f"adapter {adapter['id']}: {b['name']} {b['version']} sha256 {b['sha256']} does not "
                             "match the pinned version/hash")


def check(aid: str) -> dict:
    a = get(aid)
    bins = [check_binary(n, s) for n, s in sorted(a["binaries"].items())]
    return dict(id=aid, catalogue=a["catalogue"], binaries=bins, installed=all(b["installed"] for b in bins),
                sandbox=sandbox_available(a))


# -- sandbox -----------------------------------------------------------------------------------------

def _container_engine():
    for e in ("podman", "docker"):
        if shutil.which(e):
            return e
    return None


def _image_present(engine, image) -> bool:
    try:
        return subprocess.run([engine, "image", "inspect", image], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def container_image(a: dict):
    """The manifest's image, or a local one named in AMANECER_ADAPTER_IMAGES ({"adapter id": "image"})."""
    try:
        over = json.loads(os.environ.get("AMANECER_ADAPTER_IMAGES") or "{}")
    except ValueError:
        over = {}
    return over.get(a["id"]) if isinstance(over, dict) and over.get(a["id"]) else \
        (a.get("sandbox") or {}).get("container_image")


def sandbox_available(a: dict) -> str:
    img = container_image(a)
    eng = _container_engine()
    if img and eng and _image_present(eng, img):
        return eng
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        return "bwrap"
    return "none"


_CONTAINER_CAPABILITIES = ["--pull=never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                           "--security-opt", "no-new-privileges"]


def _container_call(engine, args, action):
    try:
        p = subprocess.run([engine, *args], check=True, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"adapter container {action} failed") from None
    return p.stdout


def _verify_container(engine, image, adapter, name):
    raw = _container_call(engine, ["image", "inspect", "--format", "{{json .}}", image], "image inspection")
    try:
        info = json.loads(raw)
        digest = info["Id"].removeprefix("sha256:")
        arch = info["Architecture"]
        if (not re.fullmatch(r"[0-9a-f]{64}", digest) or info["Os"] != "linux"
                or arch not in ("amd64", "arm64", "386", "arm", "ppc64le", "s390x", "riscv64")):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("invalid adapter container image metadata") from None
    platform_name = f"linux/{arch}"
    pin_platform = "linux-" + {"amd64": "x86_64", "arm64": "aarch64", "386": "x86"}.get(arch, arch)
    image_id = "sha256:" + digest
    argument_image = digest if engine == "podman" else image_id

    def prefix(command, path):
        remove = ["--rm"] if command == "run" else []
        return [command, *remove, *_CONTAINER_CAPABILITIES, "--platform", platform_name,
                "--entrypoint", path, argument_image]

    path = _container_call(engine, [*prefix("run", "/bin/sh"), "-c", 'set -eu; command -v "$1"', "sh", name],
                           "executable lookup").decode("utf-8", "replace").rstrip("\r\n")
    if (len(path) > 1024 or not path.startswith("/") or path.rsplit("/", 1)[-1] != name
            or any(part in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", part) for part in path[1:].split("/"))):
        raise ValueError("invalid adapter executable path")

    cid = _container_call(engine, prefix("create", path), "inspection container creation").decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise ValueError("invalid adapter inspection container ID")
    try:
        with tempfile.TemporaryDirectory(prefix="amanecer-adapter-") as scratch:
            local = os.path.join(scratch, "binary")
            _container_call(engine, ["cp", "-L", f"{cid}:{path}", local], "executable copy")
            if not os.path.lexists(local):
                raise ValueError("adapter executable was not copied")
            if not os.path.isfile(local) or os.path.islink(local) or os.path.getsize(local) > 64 << 20:
                raise ValueError("invalid adapter executable in container image")
            sha = _sha256(local)
    finally:
        try:
            _container_call(engine, ["rm", "-fv", cid], "inspection container cleanup")
        except ValueError:
            pass

    spec = adapter["binaries"][name]
    binary = dict(name=name, path=path, installed=True, version=None, sha256=sha, pin="unpinned")
    want_sha = (spec["pinned"].get("sha256") or {}).get(pin_platform)
    if want_sha and want_sha != sha:
        binary["pin"] = "mismatch"
        _require_pins(adapter, [binary])
    if vc := spec.get("version_cmd"):
        try:
            p = subprocess.run([engine, *prefix("run", path), *vc[1:]], capture_output=True, timeout=30,
                               stdin=subprocess.DEVNULL)
            txt = (p.stdout + p.stderr).decode("utf-8", "replace")
            m = re.search(spec.get("version_regex", r"(\d[\w.\-]*)"), txt)
            binary["version"] = m.group(1) if m else None
        except (OSError, subprocess.SubprocessError):
            pass
    _mark_pin(binary, spec, pin_platform)
    _require_pins(adapter, [binary])
    return argument_image, platform_name, dict(container_image=image_id, container_platform=pin_platform, binary=binary)


def _container_argv(engine, image, argv, inp, out, target=None):
    # paths inside the container: /evidence/<name> read-only, /out writable
    m_in = "/evidence/" + os.path.basename(inp)
    inner = [x.replace(inp, m_in).replace(out, "/out") for x in argv]
    uid = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else None
    if target is not None:
        architecture, path = target
        selected = ["--platform", architecture, "--entrypoint", path, image, *inner[1:]]
    else:
        selected = [image, *inner]
    return ([engine, "run", "--rm", *_CONTAINER_CAPABILITIES, "--tmpfs", "/tmp", "-w", "/out",
             "-v", f"{os.path.abspath(inp)}:{m_in}:ro", "-v", f"{os.path.abspath(out)}:/out:rw"]
            + (["--user", uid] if uid else []) + selected)


def _stop_tool_container(engine, cidfile, cwd, env):
    try:
        with open(cidfile, "rb") as record:
            cid = record.read(128).rstrip(b"\r\n")
    except FileNotFoundError:
        # The engine writes the CID before starting the tool.
        return
    if not re.fullmatch(rb"[0-9a-f]{64}", cid):
        raise OSError("invalid adapter tool container ID")
    cid = cid.decode("ascii")

    def call(*args):
        try:
            return subprocess.run([engine, *args], check=True, capture_output=True,
                                  timeout=5, stdin=subprocess.DEVNULL, cwd=cwd, env=env).stdout
        except (OSError, subprocess.SubprocessError):
            return None

    if call("rm", "-fv", cid) is not None:
        return
    # The tool can exit and auto-remove while its deadline fires.
    remaining = call("ps", "-aq", "--filter", f"id={cid}")
    if remaining is None or remaining.strip():
        raise OSError(f"could not stop adapter tool container {cid}")


def _run_tool(argv, containerized, cwd, env, limit):
    # This engine bookkeeping lives outside both mounts and the portable argv.
    scratch = tempfile.TemporaryDirectory(prefix="amanecer-adapter-") if containerized else nullcontext()
    with scratch as control:
        cidfile = os.path.abspath(os.path.join(control, "tool.cid")) if control else None
        command = [*argv[:2], "--cidfile", cidfile, *argv[2:]] if cidfile else argv
        try:
            p = subprocess.run(command, capture_output=True, timeout=limit, stdin=subprocess.DEVNULL, cwd=cwd, env=env)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            if cidfile:
                _stop_tool_container(argv[0], cidfile, cwd, env)
            return 124, exc.stdout or b"", (exc.stderr or b"") + b"\ntimed out"


def _bwrap_argv(argv, inp, out):
    ro = []
    for d in ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc"):
        if os.path.exists(d):
            ro += ["--ro-bind", d, d]
    return (["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--proc", "/proc", "--dev", "/dev",
             "--tmpfs", "/tmp"] + ro + ["--ro-bind", os.path.abspath(inp), os.path.abspath(inp),
                                        "--bind", os.path.abspath(out), os.path.abspath(out), "--"] + argv)


# -- argv template -----------------------------------------------------------------------------------

_NAME = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$")


def _param_value(name, spec, v) -> str:
    t = spec["type"]
    if t == "integer":
        if isinstance(v, bool) or not re.fullmatch(r"\d{1,19}", str(v)):
            raise ValueError(f"adapter parameter {name}: expected a non-negative integer")
        return str(int(v))
    if t == "enum":
        if v not in spec["values"]:
            raise ValueError(f"adapter parameter {name}: one of {', '.join(spec['values'])}")
        return v
    if t == "name":
        if not isinstance(v, str) or not _NAME.match(v):
            raise ValueError(f"adapter parameter {name}: letters, digits, . _ - only")
        return v
    raise ValueError(f"adapter parameter {name}: unknown type {t}")


def build_argv(a: dict, op: str, inp: str, out: str, params: dict) -> list[str]:
    o = a["operations"].get(op)
    if o is None:
        raise ValueError(f"adapter {a['id']} has no operation {op!r}; one of {', '.join(a['operations'])}")
    ps = o.get("params", {})
    unknown = set(params) - set(ps)
    if unknown:
        raise ValueError(f"adapter {a['id']} {op}: unknown parameter(s) {', '.join(sorted(unknown))}")
    vals = {k: _param_value(k, ps[k], v) for k, v in params.items()}
    for k, s in ps.items():
        if s.get("required") and k not in vals:
            raise ValueError(f"adapter {a['id']} {op}: parameter {k} is required")

    def fill(tok):
        def rep(m):
            k = m.group(1)
            if k == "input":
                return inp
            if k == "output":
                return out
            if k in vals:
                return vals[k]
            raise ValueError(f"template placeholder {{{k}}} has no value")
        return re.sub(r"\{([a-z_]+)\}", rep, tok)

    argv = [fill(t) for t in o["argv"]]
    for k, s in ps.items():
        if k in vals:
            pos = s.get("position", "before_input")
            ins = [fill(t) for t in s["argv"]]
            if pos == "end":
                argv += ins
            else:
                i = argv.index(inp) if inp in argv else len(argv)
                argv[i:i] = ins
    return argv


# -- output parsers (amanecer code; they read untrusted tool output) ---------------------------------

def _files(root, skip=()):
    from ..core.provenance import walk_outputs
    out = []
    for p in walk_outputs(root):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel in skip:
            continue
        out.append(dict(path=rel, size=os.path.getsize(p), sha256=_sha256(p),
                        status=UNCHECKED if os.path.getsize(p) else "lost"))
    return out


def parse_photorec(stdout, out):
    files = [f for f in _files(out, ("adapter-result.json",)) if not f["path"].endswith(("report.xml", "photorec.log"))]
    return dict(records=[], files=files, summary=dict(files=len(files)))


def parse_tsk_bodyfile(stdout, out):
    """fls -m: MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime"""
    recs = []
    for ln in stdout.splitlines()[:1_000_000]:
        f = ln.split("|")
        if len(f) != 11:
            continue
        name = f[1]
        deleted = name.endswith(" (deleted)") or name.endswith("(deleted-realloc)")
        try:
            recs.append(dict(name=name.replace(" (deleted)", ""), inode=f[2], mode=f[3], size=int(f[6] or 0),
                             mtime=int(f[8] or 0), deleted=deleted))
        except ValueError:
            continue
    return dict(records=recs, files=[], summary=dict(entries=len(recs), deleted=sum(r["deleted"] for r in recs)))


def parse_mmls(stdout, out):
    recs = []
    for ln in stdout.splitlines()[:100000]:
        m = re.match(r"^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", ln)
        if m:
            recs.append(dict(slot=m.group(2), start_sector=int(m.group(3)), end_sector=int(m.group(4)),
                             length_sectors=int(m.group(5)), description=m.group(6).strip()))
    return dict(records=recs, files=[], summary=dict(partitions=len(recs)))


def parse_icat(stdout, out):
    files = _files(out, ("adapter-result.json",))
    return dict(records=[], files=files, summary=dict(files=len(files)))


def parse_key_values(stdout, out):
    """ewfinfo / vshadowinfo style 'Key : value' (or 'Key: value') lines, grouped by headings."""
    recs, sect = {}, "general"
    for ln in stdout.splitlines()[:100000]:
        if not ln.strip():
            continue
        if not ln.startswith(("\t", " ")):          # an unindented line opens a section
            sect = ln.strip().rstrip(":").strip()[:80] or sect
            recs.setdefault(sect, {})
            continue
        m = re.match(r"^\s*([^:\t]{1,80}?)\s*:\s*(.*)$", ln) or re.match(r"^\s*(.{1,80}?)\t+(.*)$", ln)
        if m:
            recs.setdefault(sect, {})[m.group(1).strip()] = m.group(2).strip()
    stores = sum(1 for k in recs if k.lower().startswith("store"))
    return dict(records=[dict(section=k, values=v) for k, v in recs.items()], files=[],
                summary=dict(sections=len(recs), stores=stores))


def parse_ewfverify(stdout, out):
    low = stdout.lower()
    m = re.search(r"md5 hash (?:calculated|computed) over data:\s*([0-9a-f]{32})", low)
    st = re.search(r"md5 hash stored in file:\s*([0-9a-f]{32}|n/a)", low)
    ok = "ewfverify: success" in low
    return dict(records=[], files=[], summary=dict(verified=ok if ("success" in low or "failure" in low) else None,
                                                   md5_computed=m.group(1) if m else None,
                                                   md5_stored=st.group(1) if st else None))


def parse_pffexport(stdout, out):
    files = _files(out, ("adapter-result.json",))
    msgs = sum(1 for f in files if f["path"].endswith(("Message.txt", "OutlookHeaders.txt")))
    return dict(records=[], files=files, summary=dict(files=len(files), messages=msgs))


def parse_qemu_info(stdout, out):
    try:
        d = json.loads(stdout)
    except ValueError:
        raise ValueError("qemu-img info did not print JSON") from None
    keep = {k: d.get(k) for k in ("format", "virtual-size", "actual-size", "cluster-size", "dirty-flag",
                                  "backing-filename", "encrypted")}
    return dict(records=[keep], files=[], summary=dict(format=d.get("format"), virtual_size=d.get("virtual-size")))


def parse_outputs(stdout, out):
    files = _files(out, ("adapter-result.json",))
    return dict(records=[], files=files, summary=dict(files=len(files)))


def parse_bulk_extractor(stdout, out):
    files = _files(out, ("adapter-result.json",))
    feats = {}
    for f in files:
        if f["path"].endswith(".txt") and "/" not in f["path"] and not f["path"].endswith("_histogram.txt"):
            n = 0
            with open(os.path.join(out, f["path"]), "rb") as fh:
                for ln in fh:
                    if ln.strip() and not ln.startswith(b"#"):
                        n += 1
            feats[f["path"][:-4]] = n
    return dict(records=[dict(feature_file=k, features=v) for k, v in sorted(feats.items())], files=files,
                summary=dict(feature_files=len(feats), features=sum(feats.values())))


PARSERS = {"photorec-dir-v1": parse_photorec, "tsk-bodyfile-v1": parse_tsk_bodyfile, "mmls-text-v1": parse_mmls,
           "icat-v1": parse_icat, "libyal-info-text-v1": parse_key_values, "ewfverify-text-v1": parse_ewfverify,
           "pffexport-dir-v1": parse_pffexport, "qemu-img-info-json-v1": parse_qemu_info,
           "outputs-v1": parse_outputs, "bulk-extractor-dir-v1": parse_bulk_extractor}


# -- run ---------------------------------------------------------------------------------------------

def run(aid: str, op: str, inp: str, out: str, params: dict, unsandboxed: bool = False,
        timeout: float | None = None, log=print) -> dict:
    from ..core import provenance
    from ..core.safepath import new_or_empty_dir, refuse_overlap
    a = get(aid)
    o = a["operations"].get(op)
    if o is None:
        raise ValueError(f"adapter {aid} has no operation {op!r}; one of {', '.join(a['operations'])}")
    if not os.path.exists(inp):
        raise ValueError(f"input not found: {inp}")
    refuse_overlap(out, [inp])
    sandbox = sandbox_available(a)
    if sandbox == "none" and not unsandboxed:
        raise ValueError(f"adapter {aid}: no sandbox available (container image "
                         f"{container_image(a) or 'not set'}, no bwrap); "
                         "refusing. Give --unsandboxed to run it directly, which the manifest records")
    inp, out = os.path.abspath(inp), os.path.abspath(out)
    argv = build_argv(a, op, inp, out, params)
    if sandbox in ("podman", "docker"):
        image, arch, bins = _verify_container(sandbox, container_image(a), a, argv[0])
        full = _container_argv(sandbox, image, argv, inp, out, (arch, bins["binary"]["path"]))
    else:
        bins = [check_binary(n, s) for n, s in a["binaries"].items()]
        _require_pins(a, bins)
        full = _bwrap_argv(argv, inp, out) if sandbox == "bwrap" else argv
    new_or_empty_dir(out)
    limit = timeout or (a.get("sandbox") or {}).get("max_runtime_s", 3600)
    t0 = time.time()
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "HOME", "TMPDIR", "SystemRoot") if k in os.environ}
    command = full
    if sandbox == "none":
        binary = next(b for b in bins if b["name"] == full[0])
        command = [os.path.abspath(binary["path"]), *full[1:]]
    code, so, se = _run_tool(command, sandbox in ("docker", "podman"), out, env, limit)
    stdout = so.decode("utf-8", "replace")
    if o.get("stdout_to") and so:
        from ..core.safepath import create_new
        create_new(os.path.join(out, o["stdout_to"]), so)
    parsed = PARSERS[o["parser"]](stdout, out) if code == 0 else dict(records=[], files=[], summary={})
    rec = dict(adapter=aid, operation=op, catalogue=a["catalogue"], argv=argv, sandbox=sandbox,
               unsandboxed=sandbox == "none", sandboxed_argv=full if full is not argv else None,
               binaries=bins,
               exit_code=code, stderr_tail=se.decode("utf-8", "replace")[-2000:],
               duration_seconds=round(time.time() - t0, 3), input_types=o.get("input_types", []),
               output_types=o.get("output_types", []), parser=o["parser"], **parsed)
    provenance.record("adapter", {k: v for k, v in rec.items() if k not in ("records", "files")})
    from ..core.safepath import create_new
    create_new(os.path.join(out, "adapter-result.json"),
               (json.dumps(rec, indent=2, sort_keys=True, default=str) + "\n").encode())
    log(f"adapter {aid} {op}: exit {code}, sandbox {sandbox}, {len(parsed['files'])} files, "
        f"{len(parsed['records'])} records")
    if code != 0:
        raise ValueError(f"adapter {aid} {op} failed with exit code {code}: "
                         f"{se.decode('utf-8', 'replace').strip().splitlines()[-1:] or ''}")
    return rec
