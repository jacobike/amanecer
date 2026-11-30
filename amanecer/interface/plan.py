"""plan(goal): a goal (free text or structured) becomes an ordered list of proposed steps.

Deterministic keyword rules, no learning and no network: the same goal and the same inputs give
the same plan, byte for byte. plan() executes nothing and writes nothing. Each step names the
operation, its parameters, the writes it may make, the approvals it needs and the tool that runs it.

Structured goal: {"want": WANT, "from": PATH or [PATHS], "into": DIR, "filter": {"types": "jpg,pdf"},
                  "key_file": PATH, "unlock": "bitlocker"|"luks"}
WANT: inspect, deleted-files, carve, containers, mail, mail-export, shadows, capacity, verify,
      convert, salvage, verify-output
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil

WANTS = ("inspect", "deleted-files", "carve", "containers", "mail", "mail-export", "shadows", "capacity",
         "verify", "convert", "salvage", "verify-output")

# (want, regex over the lower-cased free text); the first rule that matches decides, so the more
# specific rules come first. Every rule that matched is reported.
RULES = [
    ("verify-output", r"\b(verify|check)\b.*\b(output|recovered|results?)\b|\bverify-output\b"),
    ("mail-export", r"\b(export|extract)\b.*\b(pst|ost|outlook|e-?mails?|messages)\b"),
    ("mail", r"\b(pst|ost|outlook|mailbox|e-?mails?)\b"),
    ("salvage", r"\b(ransom\w*|intermittent(ly)? encrypted|encrypted files|\.locked|lockbit|blackcat|play)\b"),
    ("containers", r"\b(vhdx?|vmdk|qcow2?|vdi|virtual (disk|machine)|vm image|hyper-?v|container)s?\b"),
    ("shadows", r"\b(shadow cop(y|ies)|vss|volume shadow|previous versions?|snapshots?)\b"),
    ("capacity", r"\b(counterfeit|fake|bogus)\b.*\b(capacity|drive|usb|sd|card|stick)\b|\bcapacity\b"),
    ("convert", r"\b(convert|to raw|raw image|dd image)\b"),
    ("verify", r"\b(verify|check)\b.*\b(image|e01|hash|acquisition)\b"),
    ("carve", r"\b(carv\w+|photos?|pictures?|jpe?g|png|signatures?|formatted|unallocated|raw recovery)\b"),
    ("deleted-files", r"\b(deleted|undelete|lost|erased|removed|recover\w*|restore)\b.*\b(files?|documents?|folders?)?\b"),
    ("inspect", r"\b(what|inspect|probe|identify|look|layers?|partitions?|file ?systems?)\b"),
]

LARGE_WRITE_DEFAULT = 10 << 30


def large_write_threshold(into: str | None) -> int:
    env = os.environ.get("AMANECER_LARGE_WRITE_BYTES")
    if env and env.isdigit():
        return int(env)
    lim = LARGE_WRITE_DEFAULT
    if into:
        d = os.path.abspath(into)
        while d and not os.path.exists(d) and os.path.dirname(d) != d:
            d = os.path.dirname(d)
        try:
            lim = min(lim, shutil.disk_usage(d).free // 2)
        except OSError:
            pass
    return lim


def step_id(op: str, params: dict) -> str:
    return "s-" + hashlib.sha256(json.dumps(dict(op=op, params=params), sort_keys=True,
                                            separators=(",", ":")).encode()).hexdigest()[:16]


def _size(p) -> int:
    try:
        return sum(os.path.getsize(x) for x in (p if isinstance(p, list) else [p]) if os.path.isfile(x))
    except OSError:
        return 0


def needs(op: str, params: dict, threshold: int | None = None) -> tuple[list[str], int]:
    """(approvals, estimated write bytes) for a step: computed from the operation and its parameters
    only, never taken from the step's own claims."""
    from . import registry
    d = registry.get(op)
    eff = d["effects"]
    est = 0
    if eff["writes"] in ("output_file", "output_dir"):
        src = params.get("image") or params.get("input") or params.get("inputs") or params.get("container") or []
        est = _size(src)
        if op in ("salvage", "recover", "carve"):
            est = est * 11 // 10 + (1 << 20)
    appr = []
    secret_keys = ("key_file", "passphrase_file", "unlock", "key_stdin", "key_prompt")
    if eff["needs_secret"] == "always" or any(params.get(k) for k in secret_keys):
        appr.append("needs-secret")
    if est and est > (threshold if threshold is not None else large_write_threshold(params.get("output"))):
        appr.append("large-write")
    return appr, est


def make_step(op: str, params: dict, why: str, tool: str = "amanecer") -> dict:
    from . import registry
    params = {k: v for k, v in sorted(params.items()) if v is not None}
    appr, est = needs(op, params)
    eff = registry.get(op)["effects"]
    return dict(step_id=step_id(op, params), op=op, params=params, why=why, tool=tool,
                writes=eff["writes"], est_write_bytes=est, approvals_needed=appr,
                long_running=eff["long_running"])


def normalise(goal) -> tuple[dict, list[str]]:
    """(structured goal, matched rule names)."""
    if isinstance(goal, str):
        text = goal.strip()
        try:
            j = json.loads(text) if text.startswith("{") else None
        except ValueError:
            j = None
        if isinstance(j, dict):
            goal = j
        else:
            low = text.lower()[:4096]
            matched = [w for w, rx in RULES if re.search(rx, low)]
            want = matched[0] if matched else "inspect"
            g = dict(want=want, text=text[:4096])
            if re.search(r"\bbitlocker\b", low):
                g["unlock"] = "bitlocker"
            elif re.search(r"\bluks\b", low):
                g["unlock"] = "luks"
            m = re.search(r"\b(jpe?g|png|pdf|docx?|xlsx?|zip|mp4|mov|gif)\b", low)
            if want == "carve" and m:
                g["filter"] = dict(types="jpg" if m.group(1).startswith("jp") else m.group(1))
            return g, matched or ["default: inspect"]
    if not isinstance(goal, dict):
        raise ValueError("goal must be text or an object")
    from .registry import validate
    errs = validate(goal, GOAL_SCHEMA)
    if errs:
        raise ValueError("invalid goal: " + "; ".join(errs[:3]))
    want = goal["want"]
    return dict(goal), [f"structured: {want}"]


_PATH = {"type": "string", "minLength": 1, "maxLength": 4096, "pattern": "^[^\\x00]*$"}
GOAL_SCHEMA = {
    "type": "object", "required": ["want"], "additionalProperties": False,
    "properties": {
        "want": {"enum": list(WANTS)}, "text": {"type": "string", "maxLength": 4096},
        "from": {"anyOf": [_PATH, {"type": "array", "items": _PATH, "maxItems": 1024}]},
        "into": _PATH, "key_file": _PATH, "key_type": {"type": "string", "maxLength": 64},
        "unlock": {"enum": ["auto", "bitlocker", "luks"]},
        "filter": {"type": "object", "additionalProperties": False,
                   "properties": {"types": {"type": "string", "pattern": "^[a-z0-9,]{1,200}$"}}}}}


def plan(goal, src=None, into=None) -> dict:
    g, matched = normalise(goal)
    src = g.get("from", src)
    into = g.get("into", into)
    from .registry import validate
    errs = validate({k: v for k, v in dict(g, **{"from": src, "into": into}).items() if v is not None}, GOAL_SCHEMA)
    if errs:
        raise ValueError("invalid goal: " + "; ".join(errs[:3]))
    want = g["want"]
    notes = []
    if not src:
        notes.append("no input given (--from): steps use the placeholder {input}; fill it in before run")
    first = src[0] if isinstance(src, list) and src else src or "{input}"
    out = (lambda name: os.path.join(into, name)) if into else (lambda name: "{into}/" + name)
    if not into and want not in ("inspect", "shadows", "capacity", "verify", "verify-output"):
        notes.append("no output folder given (--into): steps use the placeholder {into}")
    unlock = {}
    if g.get("unlock") or g.get("key_file"):
        unlock = dict(unlock=g.get("unlock", "auto"), key_file=g.get("key_file", "{key_file}"),
                      key_type=g.get("key_type", "{key_type}"))
        if not g.get("key_file"):
            notes.append("encrypted volume: give the key in a file (key_file); the step needs a human "
                         "approval (`amanecer approve STEP_ID`)")
    steps = []
    image_ops = want not in ("mail", "mail-export", "salvage", "verify-output")
    if image_ops:
        steps.append(make_step("probe", dict(image=first), "identify the layers before choosing a method"))
    if want == "deleted-files":
        steps.append(make_step("undelete", dict(image=first, output=out("undelete"), **unlock),
                               "list and extract deleted files from the file system"))
        steps.append(make_step("carve", dict(image=first, output=out("carve"), **unlock),
                               "carve by signature what the file system no longer references"))
    elif want == "carve":
        steps.append(make_step("carve", dict(image=first, output=out("carve"),
                                             types=(g.get("filter") or {}).get("types"), **unlock),
                               "carve files by signature"))
    elif want == "containers":
        steps.append(make_step("scan", dict(image=first, **unlock), "list container headers"))
        steps.append(make_step("recover", dict(image=first, output=out("recover"), **unlock),
                               "reassemble deleted virtual disks and their guest files"))
    elif want == "shadows":
        steps.append(make_step("shadows.list", dict(image=first, **unlock), "list Volume Shadow Copies"))
    elif want == "capacity":
        steps.append(make_step("capacity", dict(image=first), "infer the real capacity of the medium"))
    elif want == "verify":
        steps.append(make_step("image.verify", dict(image=first), "recompute the stored media hash"))
    elif want == "convert":
        steps.append(make_step("image.convert", dict(image=first, output=out("image.raw")),
                               "write the media as a raw image"))
    elif want == "mail":
        steps.append(make_step("pst.rebuild", dict(input=first, output=out("rebuilt.pst")),
                               "rebuild a PST/OST whose header or tables are damaged"))
    elif want == "mail-export":
        steps.append(make_step("pst.export", dict(input=first, output=out("export")),
                               "export messages and attachments"))
    elif want == "salvage":
        steps.append(make_step("salvage", dict(inputs=src if isinstance(src, list) else [first],
                                               output=out("salvage")),
                               "recover the unencrypted parts of intermittently encrypted files"))
    elif want == "verify-output":
        steps.append(make_step("verify-output", dict(target=first), "recheck outputs against the manifest"))
    if into:
        for s in steps:
            o = s["params"].get("output")
            if o and os.path.lexists(o):
                notes.append(f"{s['step_id']}: output {o} already exists; the step will refuse it unless empty")
    return dict(goal=g, matched_rules=matched, steps=steps, notes=notes, executes_nothing=True)


def human(res: dict) -> str:
    L = [f"goal: {res['goal'].get('want')}  (rules: {', '.join(res['matched_rules'])})"]
    for i, s in enumerate(res["steps"], 1):
        appr = f"  approval: {', '.join(s['approvals_needed'])}" if s["approvals_needed"] else ""
        L.append(f"{i}. {s['step_id']}  {s['op']}  {json.dumps(s['params'], sort_keys=True)}{appr}")
        L.append(f"   {s['why']}")
    L += [f"note: {n}" for n in res["notes"]]
    return "\n".join(L)
