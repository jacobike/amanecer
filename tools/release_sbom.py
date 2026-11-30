# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate reproducible release sidecar SBOMs from Cargo's resolved graph."""

from datetime import datetime, timezone
import json
import os
import re
import subprocess


SCHEMA = "http://cyclonedx.org/schema/bom-1.5.schema.json"
PLUGIN_VERSION = "0.5.10"
UNORDERED = {"components", "dependencies", "dependsOn", "hashes", "licenses", "properties",
             "externalReferences"}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def stable_order(value, key=""):
    if isinstance(value, dict):
        return {name: stable_order(item, name) for name, item in value.items()}
    if isinstance(value, list):
        items = [stable_order(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True)) if key in UNORDERED else items
    return value


def check_refs(bom):
    refs = set()

    def add(component):
        ref = component["bom-ref"]
        if ref in refs:
            raise ValueError(f"duplicate SBOM component: {ref}")
        refs.add(ref)
        for child in component.get("components", []):
            add(child)

    add(bom["metadata"]["component"])
    for component in bom.get("components", []):
        add(component)
    graph = set()
    for edge in bom.get("dependencies", []):
        if edge["ref"] in graph or edge["ref"] not in refs or set(edge.get("dependsOn", [])) - refs:
            raise ValueError(f"inconsistent SBOM dependency graph: {edge['ref']}")
        graph.add(edge["ref"])


def generate(source, output, cargo, target, epoch, cargo_home=None):
    env = dict(os.environ, CARGO_NET_OFFLINE="true")
    if cargo_home is not None:
        env["CARGO_HOME"] = str(cargo_home)
    workspace = source / "rust"
    version = subprocess.check_output([cargo, "cyclonedx", "--version"], cwd=workspace, env=env, text=True).split()[-1]
    if version != PLUGIN_VERSION:
        raise ValueError(f"expected cargo-cyclonedx {PLUGIN_VERSION}, found {version}")
    stamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")
    lock = workspace / "Cargo.lock"
    original_lock = lock.read_bytes()
    files = {}
    for crate, binary, filename in (
        ("amanecer-cli", "amanecer_bin", "amanecer-cli.cdx.json"),
        ("amanecer-py", "amanecer_engine_cdylib", "amanecer-engine-wheel.cdx.json"),
    ):
        directory = workspace / "crates" / crate
        subprocess.run([cargo, "cyclonedx", "--manifest-path", str(directory / "Cargo.toml"),
                        "--format", "json", "--spec-version", "1.5", "--describe", "binaries",
                        "--target", target, "-q"], cwd=workspace, env=env, check=True)
        raw = (directory / f"{binary}.cdx.json").read_text(encoding="utf-8")
        bom = json.loads(raw.replace(source.as_uri(), "file:///amanecer"))
        if bom.get("specVersion") != "1.5" or bom.get("bomFormat") != "CycloneDX":
            raise ValueError(f"unexpected SBOM format for {crate}")
        bom["$schema"] = SCHEMA
        bom.pop("serialNumber", None)
        bom["metadata"]["timestamp"] = stamp
        check_refs(bom)
        path = output / filename
        write_json(path, stable_order(bom))
        files[filename] = (path, 0o644)
    if lock.read_bytes() != original_lock:
        raise ValueError("SBOM generation changed the Cargo lockfile")
    path = output / "amanecer-adapter-pins.cdx.json"
    write_json(path, adapter_pins(source, stamp))
    files[path.name] = (path, 0o644)
    return files


def adapter_pins(source, stamp):
    root = "amanecer-adapter-inventory"
    components = []
    for path in sorted((source / "adapters").glob("*.json")):
        adapter = json.loads(path.read_text(encoding="utf-8"))
        for binary, spec in sorted(adapter["binaries"].items()):
            pin = spec["pinned"]
            hashes = pin.get("sha256", {})
            versions = pin["version"]
            platforms = sorted(hashes.keys() | (versions.keys() if isinstance(versions, dict) else set()))
            for plat in platforms or [None]:
                version = versions.get(plat) if isinstance(versions, dict) else versions
                checksum = hashes.get(plat)
                ref = f"adapter:{adapter['id']}:{binary}:{plat or 'any'}"
                props = {"adapter": adapter["id"], "pin-status": pin["status"], "platform": plat or "any"}
                item = {"type": "application", "bom-ref": ref, "name": binary, "scope": "optional",
                        "properties": [{"name": f"amanecer:{key}", "value": val} for key, val in props.items()]}
                if version:
                    item["version"] = version
                if checksum:
                    if re.fullmatch(r"[0-9a-f]{64}", checksum) is None:
                        raise ValueError(f"invalid SHA-256 pin for {ref}")
                    item["hashes"] = [{"alg": "SHA-256", "content": checksum}]
                components.append(item)
    bom = {"$schema": SCHEMA, "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"timestamp": stamp, "component": {"type": "application", "bom-ref": root,
                         "name": root, "description": "External adapter binaries inventoried from repository pins"}},
           "components": components,
           "dependencies": [{"ref": item["bom-ref"], "dependsOn": []} for item in components]
                           + [{"ref": root, "dependsOn": [item["bom-ref"] for item in components]}]}
    check_refs(bom)
    return stable_order(bom)
