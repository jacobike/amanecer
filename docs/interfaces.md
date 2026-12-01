# Interfaces: JSON CLI, MCP, UTCP, steps, approvals, adapters

amanecer can be driven by a person at a terminal or by an automation client. Both use the same
operations, defined once, and the same invariants: inputs are only read, outputs are new files
outside the evidence, every evidence-reading step writes a run manifest with hashes, and nothing is
ever overwritten or deleted.

| Piece | Where |
|---|---|
| Operation schemas (the single definition) | `schemas/ops/<op>.json`, loaded by `amanecer/interface/registry.py` |
| `--json` on every command | `amanecer/cli.py`, `amanecer/interface/envelope.py` |
| probe, capabilities, plan | `amanecer/interface/probe.py`, `toolsdb.py`, `plan.py` |
| run, step log, replay, approvals, jobs, evidence ids | `amanecer/interface/steps.py` |
| MCP server (stdio) | `amanecer/interface/mcp.py`, tools in `generated/mcp-tools.json` |
| UTCP manual | `generated/utcp-manual.json` |
| Generator and drift check | `cargo xtask gen [--check]` (the Python reference: `python -m amanecer.interface.gen [--check]`) |
| Adapters and sandbox | `adapters/<id>.json`, `amanecer/interface/adapters.py` |
| `amanecer tools` | `amanecer/interface/toolsdb.py`, reading `catalogue/` |

Installing the 0.2 preview with pip installs the standalone Rust binary as
`amanecer`. The Python modules listed above implement the reference at
`python -m amanecer`. Both implementations use the operation schemas, JSON
envelope, step-log format and adapter manifests.

## Operation schemas

One file per operation: every CLI command, plus `probe`, `capabilities`, `plan`, `run`,
`job.status`, `replay`, `approve`, `evidence.register`, `call`, `mcp`, `adapter.*` and `tools.*`.
The id is the command path joined by dots (`image.info`, `shadows.extract`, `verify-output`).

```json
{
  "id": "carve",
  "summary": "signature carving (unallocated space when a file system is recognised)",
  "cli": {"path": ["carve"], "positional": ["image"],
          "options": {"output": {"flag": "--output", "kind": "value"}, "...": {}}},
  "effects": {"reads_evidence": true, "writes": "output_dir", "needs_secret": "optional",
              "long_running": true, "network": false, "destructive": false},
  "approval": ["needs-secret", "large-write"],
  "expose": {"mcp": true, "utcp": true},
  "steppable": true, "manifest": true, "evidence_params": ["image"],
  "result_from": "stdout_lines",
  "capabilities": [{"format": "image/raw", "operation": "carve", "damage": "deleted"}],
  "input":  {"type": "object", "properties": {"...": {}}, "required": ["image", "output"]},
  "output": {"type": "object", "properties": {"op": {"const": "carve"}, "...": {}}}
}
```

- `effects.writes`: `none`, `output_file`, `output_dir` or `case_dir` (only the case folder
  described below). `destructive` is always `false`: no operation deletes or modifies anything.
- `expose`: `approve`, `mcp`, `replay`, `call` and `tools.refresh` are for people only.
- `input` mirrors the command's arguments exactly; `tests/test_interfaces.py` fails when a command
  and its schema differ.

When you add or change a command, edit its schema, then run `python -m amanecer.interface.gen`
to regenerate the MCP tool list and the UTCP manual. A test regenerates them and fails on any
difference.

## `--json`

Every command accepts `--json` (before or after the command name). It prints exactly one JSON
object on stdout, valid against the operation's `output` schema, and nothing else:

```json
{"op": "image.info", "amanecer_version": "0.2.0-alpha.1", "ok": true, "exit_code": 0, "error": null,
 "result": {"kind": "ewf1 (.E01, 1 segment(s))", "size": 199680, "...": "..."},
 "manifest": null}
```

- `result`: the command's own JSON (`capacity`, `image info`, `image verify`, `verify-output`),
  the value the command computes (`probe`, `plan`, `run`, ...), or `{"lines": [...]}` with the
  text lines of commands that print text (their real results are files, listed in `manifest`).
- `manifest`: when a run manifest was written, its path, `deterministic_sha256`, output root and
  every output with size and SHA-256.
- `error`: `{"class": "usage" | "check_failed" | "nothing_found" | "failed" | "timeout", "message"}`.
  Argument errors are reported the same way. Exit codes are the same as without `--json` (0, 1, 2, 3).

Without `--json`, every command prints its text output.

## probe, capabilities, plan

`amanecer probe IMAGE` reads the input and reports its layers: image format (raw, split, E01,
AFF4, virtual disk), partition table and partitions (MBR, GPT with type names), encrypted volumes
(BitLocker, LUKS), file systems (NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT; ReFS reported), container
headers anywhere in the image (VHDX, VHD, VMDK, qcow2, VDI; `--quick` skips this scan), damage
hints (truncated sizes, a GPT backup header past the end, zeroed volume starts, stored media hashes
to check, acquisition errors) and the operations that apply next.

`amanecer capabilities [--image IMAGE]` lists amanecer's own capabilities (from the schemas) and
those of the integrated catalogue tools (`catalogue/tools/*.yaml`, tiers `adapter` and `absorbed`;
`--include-reference` adds the rest), with whether each adapter is installed. With `--image`, only
what applies to the layers found in that input.

`amanecer plan GOAL [--from PATH] [--into DIR]` turns a goal into proposed steps and **executes
nothing**. GOAL is free text (keyword rules, first match wins: "recover deleted photos",
"rebuild a damaged outlook pst", "deleted vhdx on a hyper-v host", "is this usb stick fake
capacity?") or a structured goal:

```json
{"want": "carve", "from": "card.img", "into": "out", "filter": {"types": "jpg"},
 "unlock": "bitlocker", "key_file": "key.txt", "key_type": "recovery-password"}
```

`want` is one of `inspect`, `deleted-files`, `carve`, `containers`, `mail`, `mail-export`,
`shadows`, `capacity`, `verify`, `convert`, `salvage`, `verify-output`. Each step carries a
`step_id` (a hash of its operation and parameters), the parameters, the writes it may make, an
estimated write size and the approvals it needs. The rules are deterministic: the same goal and
inputs give the same plan, byte for byte. There is no learning and no network access.

## run, the step log and replay

```sh
amanecer plan "undelete files" --from disk.img --into out --json > plan.json
amanecer run plan.json --step-id s-1234abcd5678ef90 --case case/
```

`run` takes one step (JSON, a file, `-`, or a plan with `--step-id`), checks it against the
operation's input schema, recomputes its `step_id`, refuses placeholders such as `{into}`, and
runs the ordinary command line in a child process (`amanecer ... --json`), so every CLI invariant
applies. The case folder must lie outside the evidence. It holds:

```
case/amanecer-steps.jsonl     one line per step, hash-chained
case/manifests/NNNN-ID-*.json the run manifest of each step
case/pending/, approvals/     steps waiting for approval, and approvals
case/jobs/                    background steps
case/evidence.json            evidence ids
case/results/                 long results served in pages (MCP)
```

Each step-log entry records the step, the exact argv, every input (path, size, SHA-256), every
output (path, size, SHA-256), the manifest path and its `deterministic_sha256`, the SHA-256 of the
result, the exit code, the approval used (if any), `seq`, `prev_sha256` (the previous entry's
hash; zeros for the first) and `entry_sha256` (SHA-256 of the entry's canonical JSON without
itself). Changing any entry breaks the chain.

`amanecer replay case/amanecer-steps.jsonl --into NEWDIR` checks the chain, re-runs every step
with outputs redirected under NEWDIR, and compares exit codes, input hashes, output hashes (and,
for steps without output files, the result). Exit 1 on any difference.

Long steps: `run --background` (or `"background": true` from MCP) returns a job id at once;
`amanecer job status JOB --case case/` reports `queued`, `running`, `done` or `failed` and, when
finished, the step result.

Evidence ids: `amanecer evidence register PATH --case case/` hashes an input once and returns
`ev-<16 hex>`; any step parameter may then be that id. Before use, the size and modification time
are checked against the registration (a changed file is refused); the run manifest still hashes
every input of every step.

## Approvals

Steps that need a secret (`--unlock` with a key file or passphrase file) or a large write (an
estimated write over 10 GiB or over half the free space at the output; `AMANECER_LARGE_WRITE_BYTES`
overrides) are not run without an approval. `run` stores the step under `case/pending/` and
answers "approval required". A person then runs, at a terminal:

```sh
amanecer approve s-1234abcd5678ef90 --case case/
```

`approve` shows the step and asks for the last six characters of its id. It refuses when stdin or
stdout is not a terminal and when it runs as a child of the MCP server or of `call`
(`AMANECER_CLIENT_CHANNEL` is set for those). The approval is bound to the SHA-256 of the exact
operation and parameters; any change needs a new one. The approvals needed are computed by the
runner from the operation and its parameters, never taken from the step. Clients can't pass a key
on stdin or by prompt, only as a key file. There is no MCP tool, UTCP tool or `--json` form of
`approve`, and no request field that carries an approval. (A process with the same user's
shell access could still write files in the case folder; the approval gate stops the client
channel, not a compromised account.)

## MCP server

```sh
amanecer mcp --case case/ [--allow-writes] [--timeout 600] [--max-output-bytes 65536]
```

stdio transport only: JSON-RPC 2.0, one message per line on stdin and stdout, diagnostics on
stderr. No network listener. Implemented directly, with no extra packages.
Interactive clients start the server in ordinary stdio mode. For a finite
transcript, `mcp --json` collects the JSON-RPC reply lines and returns them in
`result.lines` when the input closes.

Protocol revision **2026-07-28** (modelcontextprotocol.io/specification/2026-07-28, read
2026-11-27): every request carries `_meta["io.modelcontextprotocol/protocolVersion"]` and
`_meta["io.modelcontextprotocol/clientCapabilities"]`; `server/discover` returns
`supportedVersions`, `capabilities` and `instructions`; every result has `resultType: "complete"`
and `_meta["io.modelcontextprotocol/serverInfo"]`; an unsupported version gets error `-32022` with
`data.supported`; a request without the version gets `-32602`. Legacy clients that open with
`initialize` (2025-11-25, 2025-06-18) are served under that revision for the life of the process.

- One tool per exposed operation, with `inputSchema` and `outputSchema` from the operation schema
  and `annotations` (`readOnlyHint` when the operation writes nothing, `destructiveHint: false`
  always, `idempotentHint`, `openWorldHint: false`). `tools/list` is paged (`nextCursor`).
- **Read-only by default**: operations that write output files are neither listed nor callable
  (also not through `run`) unless the server was started with `--allow-writes`.
- Every evidence-reading tool runs as a step: child process, run manifest, step log.
- Per-call timeout (`--timeout`). Results larger than `--max-output-bytes` come back with
  `truncated: true`, a first `text_chunk` and a `next_cursor`; the `result.page` tool returns the
  following pages.
- Long-running tools accept `"background": true` and return a job; poll with `job.status`.
- Steps that need approval return "approval required" (see above). Elicitation is not used.

`tests/test_interfaces.py` scripts a complete session against `amanecer mcp` in a child process:
discovery, paged `tools/list`, evidence registration, `probe` by evidence id with paged output,
refusal of writing tools, protocol errors, a background job, the legacy handshake, `--allow-writes`
and an approval-required step.

`oracle/check_mcp.py` also checks the installed stdio server with the official Python MCP
client. It initializes the connection, confirms the default tool list is read-only,
and calls `image.info` through a recorded case step.

## UTCP manual

`generated/utcp-manual.json` follows UTCP **v1.0** (github.com/universal-tool-calling-protocol/utcp-specification,
read 2026-11-27): `manual_version`, `utcp_version` ("1.0.1", as in the specification's examples),
`tools[]` with `name`, `description`, `inputs`, `outputs`, `tags`, `tool_call_template`. Each
template uses the CLI protocol of the `utcp-cli` plugin (python-utcp,
`plugins/communication_protocols/cli`): `call_template_type: "cli"` and `commands[]` with
`command` and `append_to_final_output`, placeholders `UTCP_ARG_<name>_UTCP_END`:

```json
{"name": "amanecer", "call_template_type": "cli",
 "commands": [{"command": "amanecer call image.info UTCP_ARG_params_UTCP_END --case UTCP_ARG_case_UTCP_END --json",
               "append_to_final_output": true}]}
```

Because one placeholder substitutes one value and optional flags can't be expressed in a fixed
command, each tool takes two inputs: `params` (the operation's parameters as one JSON object) and
`case`. `amanecer call OP PARAMS` validates the parameters and runs them as a step under the same
rules as MCP (client channel, approvals, step log). The Python UTCP client 1.2.0 with
`utcp-cli` 1.1.5 and `utcp-text` 1.1.0 imported the generated manual and ran `image.info` through
a case step. The test covers an object argument with a boolean and image and case paths with
spaces. Set `allowed_communication_protocols: ["cli"]` on the text manual's registration to permit
the trusted local manual to use the CLI plugin. See `oracle/check_utcp.py`.

## Adapters

Maintained external tools run as adapters, declared in `adapters/<id>.json`:

```json
{"id": "sleuthkit", "catalogue": "sleuthkit",
 "binaries": {"fls": {"version_cmd": ["fls", "-V"], "version_regex": "The Sleuth Kit ver (\\S+)",
                      "pinned": {"version": null, "sha256": {}}}},
 "operations": {"list": {"argv": ["fls", "-r", "-p", "-m", "/", "{input}"],
                         "input_types": ["fs/ntfs", "fs/ext"], "output_types": ["listing/bodyfile"],
                         "params": {"offset": {"type": "integer", "argv": ["-o", "{offset}"]}},
                         "stdout_to": "bodyfile.txt", "parser": "tsk-bodyfile-v1"}},
 "sandbox": {"network": false, "max_runtime_s": 86400, "container_image": null},
 "manifest_version": 1}
```

- argv is a template of separate words, never a shell string. The only placeholders are
  `{input}`, `{output}` and the declared parameters, each typed (`integer`, `enum`, or `name`:
  `[A-Za-z0-9._-]`, not starting with `-`). There is no free-form argument.
- An available platform pin must match before evidence is opened by the adapter. A platform
  without a pin can run and is reported as `unpinned`. Container runs resolve a local tag to its
  immutable image ID and copy the selected executable from a stopped container for host-side
  hashing. They verify the version and run the checked absolute path with the same image ID
  and platform. The operator supplies the local image and its dependencies. The result and
  run manifest record binary identity, command arguments, sandbox and exit code.
- On an adapter timeout, both runners use the engine's recorded container ID to stop
  that invocation before it inspects or hashes the output.
- Output parsers are amanecer code (`PARSERS` in `adapters.py`), read untrusted text, and turn it
  into records and files with statuses; an adapter never marks a file `intact`: files are
  `complete (unchecked)` (or `lost` when empty).
- `amanecer adapter run ID OP INPUT OUTPUT [--param NAME=VALUE]` is an ordinary evidence-reading
  command: new-or-empty output folder outside the evidence, run manifest, output-safety pass
  (`output-safety.json`, no execute bits, optional ClamAV scan), `verify-output`.

| Adapter | Operations | Catalogue entry |
|---|---|---|
| `photorec` | `carve` | `testdisk` |
| `sleuthkit` | `partitions` (mmls), `list` (fls -m), `extract` (icat) | `sleuthkit` |
| `libewf` | `info` (ewfinfo), `verify` (ewfverify) | `libewf` |
| `libvshadow` | `list` (vshadowinfo) | `libvshadow` |
| `libpff` | `export` (pffexport) | `libpff` |
| `qemu-img` | `info` (JSON), `convert` (to raw) | `qemu-img` |
| `bulk_extractor` | `scan` | `bulk_extractor` |

Conformance tests (`tests/test_adapters.py`) run each adapter on small synthetic inputs and check
the parsed result, the manifest, the output-safety record and `verify-output`. They run when the
tool is installed or when a local container image holds it, for example:

```sh
AMANECER_ADAPTER_IMAGES='{"sleuthkit": "my-tsk-image", "libewf": "my-libyal-image"}' \
  python -m unittest tests.test_adapters
```

The live differential oracle uses an Ubuntu ARM64 fixture image. It checks the binaries against
the repository's platform pins and compares known-answer results, manifests and recovered bytes
through both CLIs. Build the local image and run the oracle with an optimized Rust binary.

```sh
docker build --platform linux/arm64 --pull=false -t amanecer-pinned-adapters:noble - < tests/forensic/Dockerfile.pinned-adapters
python oracle/check_pinned_adapters.py --rust rust/target/release/amanecer --image amanecer-pinned-adapters:noble
```

## Sandbox

In this order:

1. **Container** (podman, then docker) when the manifest's `container_image` (or
   `AMANECER_ADAPTER_IMAGES`) names an image present locally (never pulled): `--rm`,
   `--network none`, `--read-only` root, `--cap-drop ALL`, `no-new-privileges`, the input mounted
   read-only at `/evidence/<name>`, only the output folder writable at `/out`, the caller's uid/gid.
2. **bubblewrap** on Linux when `bwrap` is installed: `--unshare-all` (no network), system folders
   and the input bound read-only, only the output folder writable.
3. Otherwise the adapter is **refused** unless `--unsandboxed` is given; the manifest records
   `"sandbox": "none"`. The tool then runs with a minimal environment, no stdin, in the output folder.

macOS `sandbox-exec` and Windows AppContainer are not implemented.

## `amanecer tools`

| Command | Does |
|---|---|
| `tools list [--tier T] [--format F] [--operation O]` | catalogued tools from `catalogue/tools/` |
| `tools check [ID...]` | for adapter tools: installed binaries, versions, SHA-256, pins, sandbox |
| `tools install ID` | prints the install command (apt, dnf, brew, pip, source); never runs it |
| `tools stale [--days N]` | integrated tools whose upstream looks unmaintained (`catalogue/generated/enrichment.json`) |
| `tools refresh [--run] [--online]` | prints the reference refresh commands and with `--run` regenerates the source checkout's catalogue and enrichment data |

The standalone Rust command regenerates the files directly. Its default run uses local sources
and caches and works without Python. With `--online --run`, it uses `curl` for HTTPS requests on
cache misses. The standalone binary embeds the catalogue at build time, so rebuilding it picks up
the regenerated files.

## Fuzzing

`tests/fuzz/fuzz_interfaces.py` mutates JSON-RPC messages through `mcp.parse_message` and the
dispatcher, and goals through `plan()` (determinism, step ids, approvals). A short run is part of
the unit tests.

## Limits

- Source checkouts read the schemas, adapters and generated files from their top-level directories.
  Installed wheels carry the same data under `amanecer/_data/`.
- The MCP server does not implement the Tasks extension, elicitation, resources, prompts or
  subscriptions; long runs use background jobs and `job.status`.
- Output schemas of commands that print text describe `{"lines": [...]}`; their structured results
  are the files they write (CSV, JSON reports), listed in `manifest`.
- No container image is published for the adapters; the container sandbox is used only with a
  local image.
