"""Exercise the installed stdio server with the official Python MCP client."""

import asyncio
import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from amanecer.interface import steps  # noqa: E402
from amanecer.interface.mcp import CC, MCP_PROTOCOL, PV  # noqa: E402


def protocol_checks(command, image, case, native):
    meta = {PV: MCP_PROTOCOL, CC: {}}
    messages = [
        b"malformed", b"[1,2]", {"method": "ping", "id": True},
        {"method": "ping", "id": "missing protocol"},
        {"method": "ping", "id": "wrong protocol", "params": {"_meta": {PV: "x", CC: {}}}},
        {"method": "server/discover", "id": "discover", "params": {"_meta": meta}},
        {"method": "notifications/initialized", "params": {}},
        {"method": "tools/list", "id": "cursor", "params": {"_meta": meta, "cursor": "../invalid"}},
        {"method": "tools/call", "id": "hidden", "params": {"_meta": meta, "name": "image.convert"}},
        {"method": "tools/call", "id": "bad arguments", "params": {
            "_meta": meta, "name": "image.info", "arguments": {"image": 0}}},
        b"x" * ((4 << 20) + 5),
        {"method": "tools/call", "id": "inspect", "params": {
            "_meta": meta, "name": "image.info", "arguments": {"image": str(image), "no_hash_inputs": True}}},
    ]
    payload = b"".join(
        (value if isinstance(value, bytes) else json.dumps(dict(jsonrpc="2.0", **value)).encode()) + b"\n"
        for value in messages)
    completed = subprocess.run([*command, "mcp", "--case", str(case)], input=payload, capture_output=True,
                               check=True, cwd=ROOT, timeout=20)
    replies = [json.loads(line) for line in completed.stdout.splitlines()]
    malformed = [reply["error"]["code"] for reply in replies if reply["id"] is None]
    assert malformed == [-32700, -32600, -32600, -32700], malformed
    replies = {reply["id"]: reply for reply in replies if reply["id"] is not None}
    for key, code in (("missing protocol", -32602), ("wrong protocol", -32022),
                      ("cursor", -32602), ("hidden", -32602)):
        assert replies[key]["error"]["code"] == code, replies[key]
    discovery = replies["discover"]["result"]
    assert discovery["supportedVersions"][0] == MCP_PROTOCOL
    assert discovery["resultType"] == "complete"
    assert discovery["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "amanecer"
    assert replies["bad arguments"]["result"]["isError"]
    inspect = replies["inspect"]["result"]
    assert inspect["resultType"] == "complete" and not inspect["isError"]
    assert inspect["structuredContent"]["step"]["status"] == "done"
    assert not steps.verify_chain(steps.read_log(str(case / steps.STEPLOG)))
    if native:
        # The worker has a real deadline, including startup and input hashing.
        # A sparse image keeps disk use low while providing far more to hash than
        # can finish in this deadline.
        large = image.with_name("large-sparse.raw")
        with large.open("xb") as output:
            output.truncate(256 << 20)
        call = {"jsonrpc": "2.0", "method": "tools/call", "id": 1,
                "params": {"_meta": meta, "name": "image.info", "arguments": {"image": str(large)}}}
        result = subprocess.run([*command, "mcp", "--case", str(case), "--timeout", "0.001"],
                                input=json.dumps(call).encode() + b"\n", capture_output=True,
                                check=True, cwd=ROOT, timeout=10)
        result = json.loads(result.stdout)["result"]
        assert result["isError"] and result["structuredContent"]["envelope"]["exit_code"] == 124
        log = steps.read_log(str(case / steps.STEPLOG))
        assert len(log) == 2 and not steps.verify_chain(log)
        assert log[-1]["exit_code"] == 124 and log[-1]["manifest"] is None
    return inspect["structuredContent"]["envelope"]["result"]


def benchmark(rust, parent, image, repeats):
    from contextlib import ExitStack

    samples = {"python": [], "rust": []}
    cases = {mode: parent / f"timed-{mode}" for mode in samples}
    with ExitStack() as stack:
        servers = {}
        for mode, argv in (("python", [sys.executable, "-m", "amanecer"]), ("rust", [str(rust)])):
            server = subprocess.Popen([*argv, "mcp", "--case", str(cases[mode])], cwd=ROOT,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            stack.callback(server.wait, timeout=20)
            stack.callback(server.stdin.close)
            stack.callback(server.stdout.close)
            servers[mode] = server
        params = {"_meta": {PV: MCP_PROTOCOL, CC: {}}, "name": "image.info",
                  "arguments": {"image": str(image), "no_hash_inputs": True}}
        for i in range(repeats + 1):
            request = (json.dumps(dict(jsonrpc="2.0", id=i, method="tools/call", params=params)) + "\n").encode()
            for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
                server = servers[mode]
                start = time.perf_counter()
                server.stdin.write(request)
                server.stdin.flush()
                raw = server.stdout.readline()
                elapsed = (time.perf_counter() - start) * 1000
                reply = json.loads(raw)
                assert reply["id"] == i and not reply["result"]["isError"]
                content = reply["result"]["structuredContent"]
                assert content["envelope"]["result"] == {"kind": "raw", "path": str(image), "size": 7}
                assert content["step"]["seq"] == i
                if i:
                    samples[mode].append(round(elapsed, 4))
        for server in servers.values():
            server.stdin.close()
    for case in cases.values():
        entries = steps.read_log(str(case / steps.STEPLOG))
        assert len(entries) == repeats + 1 and not steps.verify_chain(entries)
        assert all((case / entry["manifest"]).is_file() and
                   (case / entry["manifest"]).with_suffix(".txt").is_file() for entry in entries)
    medians = {mode: statistics.median(times) for mode, times in samples.items()}
    print("MCP image.info with case log and manifest", medians, "ms")
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                median_ms=medians, samples_ms=samples)


async def main(rust, repeats, output):
    python = [sys.executable, "-m", "amanecer"]
    command = [str(rust)] if rust else python
    with tempfile.TemporaryDirectory(prefix="amanecer mcp ") as folder:
        image = Path(folder) / "evidence café.img"
        image.write_bytes(b"fixture")
        case = Path(folder) / "case space"
        server = StdioServerParameters(
            command=command[0],
            args=[*command[1:], "mcp", "--case", str(case), "--max-output-bytes", "8192"],
            cwd=folder,
        )
        async with stdio_client(server) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=20)) as session:
                initialized = await session.initialize()
                assert initialized.serverInfo.name == "amanecer"
                names, page = set(), await session.list_tools()
                while True:
                    names.update(tool.name for tool in page.tools)
                    if not page.nextCursor:
                        break
                    page = await session.list_tools(cursor=page.nextCursor)
                assert {"image.info", "tools.list"} <= names
                assert "image.convert" not in names
                result = await session.call_tool("image.info", arguments={"image": str(image)})
                assert not result.isError, result
                content = result.structuredContent
                assert content["envelope"]["result"] == {"kind": "raw", "path": str(image), "size": 7}
                assert content["step"]["status"] == "done"
                assert (case / "amanecer-steps.jsonl").is_file()
                assert "evidence.register" in names
                registration = await session.call_tool("evidence.register", arguments={"path": str(image)})
                assert not registration.isError
                evidence_id = registration.structuredContent["envelope"]["result"]["id"]
                reused = await session.call_tool("image.info", arguments={"image": evidence_id, "no_hash_inputs": True})
                assert not reused.isError
                assert reused.structuredContent["envelope"]["result"] == content["envelope"]["result"]
                if rust:
                    from scan import client_fixture as scan_fixture
                    from vss_views import fixture as shadow_fixture

                    capacity = await session.call_tool("capacity", arguments={
                        "image": str(image), "no_hash_inputs": True})
                    assert not capacity.isError, capacity
                    assert capacity.structuredContent["envelope"]["result"]["mode"] == "genuine"
                    capabilities = await session.call_tool("capabilities", arguments={"image": str(image)})
                    assert not capabilities.isError, capabilities
                    assert capabilities.structuredContent["envelope"]["result"]["formats"] == ["image/raw"]
                    scan, expected, stdout = scan_fixture(Path(folder))
                    scanned = await session.call_tool("scan", arguments={
                        "image": str(scan), "image_format": "raw", "no_hash_inputs": True})
                    assert not scanned.isError, scanned
                    scan_run = scanned.structuredContent["envelope"]
                    assert scan_run["result"] == expected
                    scan_manifest = Path(scan_run["manifest"]["path"])
                    assert json.loads(scan_manifest.read_bytes())["deterministic"]["stdout"] == stdout
                    assert "shadows.list" in names and "shadows.extract" not in names
                    shadow = Path(folder) / "shadow host.raw"
                    shadow.write_bytes(shadow_fixture()[0])
                    listed = await session.call_tool("shadows.list", arguments={
                        "image": str(shadow), "no_hash_inputs": True})
                    assert not listed.isError, listed
                    listing = listed.structuredContent
                    reference = json.loads(subprocess.check_output(
                        [*python, "shadows", "list", str(shadow), "--json"],
                        cwd=ROOT, env=dict(os.environ, AMANECER_IMPL="python"), timeout=60))
                    assert listing["envelope"]["result"] == reference["result"]
                    assert listing["step"]["status"] == "done"
                    print("MCP listed VSS stores through native read-only case execution")
                inventory = await session.call_tool("adapter.list", arguments={})
                assert not inventory.isError
                entries = inventory.structuredContent["envelope"]["result"]["adapters"]
                assert {entry["id"] for entry in entries} == {path.stem for path in (ROOT / "adapters").glob("*.json")}
                page = await session.call_tool("tools.list", arguments={})
                body = page.structuredContent
                assert body["truncated"] and not page.isError
                chunks = [body["text_chunk"]]
                total = body["total_bytes"]
                cursor = body["next_cursor"]
                while cursor is not None and len(chunks) <= 100:
                    page = await session.call_tool("result.page", arguments={"cursor": cursor})
                    body = page.structuredContent
                    assert not page.isError
                    chunks.append(body["text_chunk"])
                    cursor = body["next_cursor"]
                assert not cursor
                text = "".join(chunks)
                assert len(text.encode()) == total
                assert len(json.loads(text)["envelope"]["result"]["tools"]) >= 873
                unsafe = await session.call_tool("result.page", arguments={"cursor": "../invalid"})
                assert unsafe.isError
                print("MCP initialized, recorded image.info and paged the tool catalogue")
        observed = protocol_checks(command, image, case.with_name("current"), bool(rust))
        if rust:
            reference = protocol_checks(python, image, case.with_name("reference"), False)
            assert observed == reference
            print("Native MCP matched Python on modern discovery and the raw-image result")
        if repeats:
            measured = benchmark(rust, image.parent, image, repeats)
            if output:
                output.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("benchmarking requires --rust and positive --repeats")
    asyncio.run(main(args.rust, args.repeats, args.output))
