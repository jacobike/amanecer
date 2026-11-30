"""The command-line hooks for output safety, run around every command that writes an `--output`:

before:  register `--unlock` keys for the input image (crypto/unlock.py); warn, or with --strict refuse,
         when the output is on the same file system or physical disk as an input (safepath.same_device)
after:   no execute bits on any output, danger flags, optional ClamAV scan and quarantine archive,
         all recorded in OUTPUT/output-safety.json (core/quarantine.py)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import quarantine, safepath

_NOT_INPUTS = {"output", "fn", "cmd", "key_file", "passphrase_file", "engine", "types", "key_type", "key_stdin", "key_prompt", "unlock", "unlock_offset",
               "scan", "quarantine_archive", "strict", "read_only_outputs", "image_format", "_image_arg", "debug"}


def _parsers(p, seen=None):
    seen = seen if seen is not None else set()
    if id(p) in seen:
        return
    seen.add(id(p))
    yield p
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            for q in a.choices.values():
                yield from _parsers(q, seen)


def add_args(top) -> None:
    for p in _parsers(top):
        if any(a.dest == "output" for a in p._actions):
            g = p.add_argument_group("output safety")
            g.add_argument("--strict", action="store_true",
                           help="refuse (instead of warning) when the output is on the same file system or disk as "
                                "an input")
            g.add_argument("--scan", action="store_true",
                           help="scan every output with ClamAV (clamscan/clamdscan, if installed) and record the "
                                "result in output-safety.json")
            g.add_argument("--quarantine-archive", action="store_true",
                           help=f"move recovered files into {quarantine.ARCHIVE_NAME} (no password; the name is the "
                                f"warning)")
            g.add_argument("--read-only-outputs", action="store_true", help="outputs mode 0444 instead of 0644")


def inputs_of(a) -> list[str]:
    from . import provenance
    names = provenance.COMMANDS.get(provenance.command_path(a), (None, None))[0]
    out = []
    for k, v in vars(a).items():
        if (k not in names) if names is not None else (k in _NOT_INPUTS):
            continue
        for x in (v if isinstance(v, (list, tuple)) else [v]):
            if isinstance(x, str) and x and os.path.exists(x):
                out.append(x)
    return out


def before(a) -> None:
    name = getattr(a, "_image_arg", None)
    if name:
        from ..crypto.unlock import spec_from_args
        from .image import set_unlock
        spec = spec_from_args(a)
        if spec is not None:
            set_unlock(getattr(a, name), spec)
            a._unlock_path = getattr(a, name)
            from . import provenance        # what was unlocked and how; never the key itself
            provenance.record("unlock", dict(
                image=getattr(a, name), scheme=getattr(a, "unlock", None), key_type=getattr(a, "key_type", None),
                key_source=("prompt" if getattr(a, "key_prompt", False) else "stdin" if getattr(a, "key_stdin", False)
                            else "file" if getattr(a, "key_file", None) else "none"),
                key_file=getattr(a, "key_file", None), offset=getattr(a, "unlock_offset", None)))
    out = getattr(a, "output", None)
    a._same_device = []
    # the after-pass only ever touches an output this run creates: a new path or an empty directory,
    # never one that overlaps an input (the command refuses those; the after-pass must not chmod evidence)
    a._out_fresh = False
    if isinstance(out, str) and out:
        fresh = not os.path.lexists(out) or (os.path.isdir(out) and not os.path.islink(out) and not os.listdir(out))
        try:
            safepath.refuse_overlap(out, inputs_of(a))
        except ValueError:
            fresh = False
        a._out_fresh = fresh
        hits = safepath.same_device(out, inputs_of(a))
        a._same_device = [dict(input=i, reason=r) for i, r in hits]
        for i, r in hits:
            msg = (f"output {out!r} and input {i!r}: {r}. Writing there can overwrite deleted data that is still "
                   f"recoverable; use a different disk.")
            if getattr(a, "strict", False):
                raise ValueError(msg + " (refused because of --strict)")
            print(f"amanecer: warning: {msg}", file=sys.stderr)


def after(a) -> None:
    """Never raises: a failure here is reported, and must not hide the command's own result."""
    if getattr(a, "_unlock_path", None):
        from .image import set_unlock
        set_unlock(a._unlock_path, None)        # the key is dropped with the registration
        a._unlock_path = None
    try:
        _after(a)
    except (OSError, ValueError) as e:
        print(f"amanecer: warning: output safety pass failed: {e}", file=sys.stderr)


def _after(a) -> None:
    out = getattr(a, "output", None)
    if getattr(a, "_after_done", False) or not getattr(a, "_out_fresh", False) \
            or not (isinstance(out, str) and out and os.path.exists(out)) or not hasattr(a, "scan"):
        return
    a._after_done = True
    is_dir = os.path.isdir(out)
    files = [p for p in quarantine.walk_files(out) if os.path.basename(p) != quarantine.REPORT_NAME]
    quarantine.harden_tree(out, a.read_only_outputs)
    flagged = {}
    for p in files:
        why = quarantine.classify(p)
        if why:
            flagged[os.path.relpath(p, out) if is_dir else p] = why
    rep = dict(note="Every output is untrusted data from evidence. Nothing was opened or executed. See "
                    "docs/handling-recovered-files.md.",
               file_mode="0444" if a.read_only_outputs else "0644", files=len(files),
               potentially_dangerous=flagged, same_device_warnings=getattr(a, "_same_device", []))
    if flagged:
        print(f"amanecer: {len(flagged)} output(s) flagged potentially dangerous (executables, scripts, macros, PDF "
              f"JavaScript, shortcuts): see {quarantine.REPORT_NAME if is_dir else 'the list below'}", file=sys.stderr)
        if not is_dir:
            for p, why in flagged.items():
                print(f"  {p}: {', '.join(why)}", file=sys.stderr)
    if a.scan:
        res = quarantine.clamav_scan(files)
        if is_dir:
            res["infected"] = {os.path.relpath(k, out) if k.startswith(out) else k: v for k, v in res["infected"].items()}
        rep["clamav"] = res
        if res["status"] == "not available":
            print(f"amanecer: --scan: {res['message']}", file=sys.stderr)
        else:
            print(f"amanecer: ClamAV scan of {len(files)} file(s): {res['status']}"
                  + (f", {len(res['infected'])} infected" if res["infected"] else ""), file=sys.stderr)
    if a.quarantine_archive:
        if is_dir:
            inner = [p for p in files if not quarantine.is_report(out, p)]
            rep["archive"] = quarantine.archive(out, inner)
            print(f"amanecer: {len(inner)} recovered file(s) moved into {rep['archive']['path']}", file=sys.stderr)
        else:
            rep["archive"] = dict(skipped="the output is a single file; nothing to archive")
    if is_dir:
        f, p = safepath.open_new(os.path.join(out, quarantine.REPORT_NAME), "x", encoding="utf-8")
        with f:
            json.dump(rep, f, indent=2)
        quarantine.harden_tree(out, a.read_only_outputs)
