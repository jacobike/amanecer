"""The operation registry: loads schemas/ops/<id>.json (one file per operation, the single source of
truth for the CLI `--json` contract, the MCP tools and the UTCP manual) and turns validated
parameters into a command line.

Each operation file holds:
  id, summary            stable identifier (the CLI path joined by dots) and one line
  cli.path               the subcommand words; cli.positional the positional parameters in order;
                         cli.options {param: {"flag", "kind": bool|value|multi|append}}
  effects                reads_evidence, writes (none|output_file|output_dir|case_dir), needs_secret
                         (never|optional|always), long_running, network, destructive (always false)
  approval               approvals a step may need (needs-secret, large-write)
  expose                 {"mcp": bool, "utcp": bool}: offered to automation clients or human-only
  result_from            stdout_json | stdout_lines | native: where the --json `result` comes from
  input, output          JSON Schema (2020-12) for the parameters and for the --json envelope
"""
from __future__ import annotations

import functools
import glob
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Data files (operation schemas, adapter manifests, generated MCP/UTCP files, catalogue): the copy
# installed with the package (amanecer/_data, made by setup.py) or, in a source checkout, the
# repository folders themselves.
_PKG_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "_data")
DATA = _PKG_DATA if os.path.isdir(os.path.join(_PKG_DATA, "schemas")) else ROOT
OPS_DIR = os.path.join(DATA, "schemas", "ops")


@functools.lru_cache(maxsize=1)
def load() -> dict:
    ops = {}
    for p in sorted(glob.glob(os.path.join(OPS_DIR, "*.json"))):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        if os.path.basename(p)[:-5] != d["id"]:
            raise ValueError(f"{p}: file name differs from id {d['id']!r}")
        ops[d["id"]] = d
    if not ops:
        raise FileNotFoundError(f"no operation schemas under {OPS_DIR}")
    return ops


def get(op_id: str) -> dict:
    ops = load()
    if op_id not in ops:
        raise ValueError(f"unknown operation {op_id!r}")
    return ops[op_id]


def by_cli_path(path: str) -> dict | None:
    for d in load().values():
        if " ".join(d["cli"]["path"]) == path:
            return d
    return None


def op_id_for_args(a) -> str | None:
    words = [a.cmd] + [getattr(a, k) for k in ("image_cmd", "pst_cmd", "shadows_cmd", "job_cmd",
                                               "tools_cmd", "adapter_cmd", "evidence_cmd")
                       if getattr(a, k, None)]
    d = by_cli_path(" ".join(words))
    return d["id"] if d else None


# -- validation (the JSON Schema subset the operation schemas use) ---------------------------------

_PY = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float),
       "boolean": bool, "null": type(None)}


def validate(inst, schema: dict, path: str = "$", _depth: int = 0) -> list[str]:
    """Errors (empty when valid) for: type, enum, const, required, properties, additionalProperties,
    items, pattern, minimum, maximum, minLength, maxLength, maxItems, anyOf, oneOf."""
    if _depth > 32:
        return [f"{path}: schema too deep"]
    if schema is True or schema == {}:
        return []
    errs = []
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(isinstance(inst, _PY[x]) and not (x in ("integer", "number") and isinstance(inst, bool))
                   for x in types):
            return [f"{path}: expected {t}, got {type(inst).__name__}"]
    if "const" in schema and inst != schema["const"]:
        errs.append(f"{path}: {inst!r} != {schema['const']!r}")
    if "enum" in schema and inst not in schema["enum"]:
        errs.append(f"{path}: {inst!r} not in {schema['enum']}")
    for k in ("anyOf", "oneOf"):
        if k in schema:
            ok = [s for s in schema[k] if not validate(inst, s, path, _depth + 1)]
            if not ok or (k == "oneOf" and len(ok) > 1):
                errs.append(f"{path}: does not match {k}")
    if isinstance(inst, str):
        if "pattern" in schema and not re.search(schema["pattern"], inst):
            errs.append(f"{path}: {inst!r} does not match {schema['pattern']}")
        if len(inst) < schema.get("minLength", 0) or len(inst) > schema.get("maxLength", 1 << 62):
            errs.append(f"{path}: length out of range")
    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            errs.append(f"{path}: {inst} < {schema['minimum']}")
        if "maximum" in schema and inst > schema["maximum"]:
            errs.append(f"{path}: {inst} > {schema['maximum']}")
    if isinstance(inst, dict):
        for r in schema.get("required", []):
            if r not in inst:
                errs.append(f"{path}: missing {r}")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in inst.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}", _depth + 1)
            elif extra is False:
                errs.append(f"{path}: unexpected {k}")
            elif isinstance(extra, dict):
                errs += validate(v, extra, f"{path}.{k}", _depth + 1)
    if isinstance(inst, list):
        if "maxItems" in schema and len(inst) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, v in enumerate(inst):
                errs += validate(v, schema["items"], f"{path}[{i}]", _depth + 1)
    return errs


# -- parameters -> argv -----------------------------------------------------------------------------

_SAFE_VALUE = re.compile(r"^[^\x00\n\r]*$")


def argv_for(op_id: str, params: dict) -> list[str]:
    """The command line for an operation, from parameters validated against its input schema.
    Values are passed as separate argv words, never through a shell. A value that starts with '-'
    is passed after `--` (positionals) or attached with '=' (options), so it can't become a flag."""
    d = get(op_id)
    errs = validate(params, d["input"])
    if errs:
        raise ValueError(f"{op_id}: invalid parameters: " + "; ".join(errs[:5]))
    cli = d["cli"]
    argv = list(cli["path"])
    for name, val in params.items():
        if name in cli["positional"]:
            continue
        spec = cli["options"].get(name)
        if spec is None:
            raise ValueError(f"{op_id}: parameter {name!r} has no command-line form")
        flag, kind = spec["flag"], spec["kind"]
        if kind == "bool":
            if val:
                argv.append(flag)
        elif kind == "value":
            if val is not None:
                argv.append(f"{flag}={_word(val)}")
        elif kind == "multi":
            argv.append(flag)
            argv += [_word(v) for v in val]
        elif kind == "append":
            for v in val:
                argv.append(f"{flag}={_word(v)}")
    pos = []
    for name in cli["positional"]:
        if name not in params:
            continue
        v = params[name]
        pos += [_word(x) for x in v] if isinstance(v, list) else [_word(v)]
    if pos:
        argv += ["--"] + pos
    return argv


def _word(v) -> str:
    s = v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else str(v).lower() \
        if isinstance(v, bool) else str(v)
    if not _SAFE_VALUE.match(s):
        raise ValueError("parameter values may not contain NUL or line breaks")
    return s


def output_param(op_id: str) -> str | None:
    d = get(op_id)
    return "output" if "output" in d["input"].get("properties", {}) else None
