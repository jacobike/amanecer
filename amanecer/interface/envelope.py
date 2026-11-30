"""The `--json` result: one object on stdout, valid against the operation's output schema.

  {"op", "amanecer_version", "ok", "exit_code", "error": null | {"class", "message"},
   "result": ..., "manifest": null | {"path", "deterministic_sha256", "output_root", "outputs"}}

`result` comes from the command's own JSON on stdout (result_from = stdout_json), from its text
lines (stdout_lines: {"lines": [...]}) or from the value the command returns (native).
"""
from __future__ import annotations

import json
import os

ERROR_CLASS = {1: "check_failed", 2: "usage", 3: "nothing_found", 130: "interrupted"}


def error_obj(code: int, message: str | None):
    if code == 0:
        return None
    return dict(**{"class": ERROR_CLASS.get(code, "failed")}, message=message or f"exit code {code}")


def _manifest(run):
    if run is None or not run.manifest_path or not os.path.isfile(run.manifest_path):
        return None
    try:
        with open(run.manifest_path, "rb") as f:
            doc = json.loads(f.read())
    except (OSError, ValueError):
        return None
    det = doc.get("deterministic", {})
    if det.get("argv") != run.argv:         # a manifest from an earlier run at the same path
        return None
    return dict(path=os.path.abspath(run.manifest_path), deterministic_sha256=doc.get("deterministic_sha256"),
                output_root=det.get("output_root"),
                outputs=[dict(path=o["path"], size=o["size"], sha256=o["sha256"]) for o in det.get("outputs", [])])


def build(op: dict, a, code: int, err: str | None, stdout: str, run) -> dict:
    from .. import __version__
    how = op.get("result_from", "stdout_lines")
    result = None
    if how == "native":
        result = getattr(a, "_result", None)
    elif how == "stdout_json":
        try:
            result = json.loads(stdout) if stdout.strip() else None
        except ValueError:
            result = None
    if result is None and how != "native":
        result = dict(lines=[ln for ln in stdout.splitlines() if ln.strip()])
    if how == "stdout_json" and isinstance(result, dict) and "lines" in result and code == 0:
        code, err = 2, err or "command printed no JSON"
    return dict(op=op["id"], amanecer_version=__version__, ok=code == 0, exit_code=code,
                error=error_obj(code, err), result=result, manifest=_manifest(run))


def usage_error(op_id: str | None, message: str) -> dict:
    from .. import __version__
    return dict(op=op_id or "unknown", amanecer_version=__version__, ok=False, exit_code=2,
                error=error_obj(2, message), result=None, manifest=None)
