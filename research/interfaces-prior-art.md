# Prior art for the interfaces: tool catalogues, adapter hubs and forensic MCP servers

Checked 27 November 2026.

amanecer has a catalogue of related forensic tools (`amanecer tools`), adapters that run some of
them in a sandbox (`amanecer adapter`), an MCP server (`amanecer mcp`) and a UTCP manual.
[docs/interfaces.md](../docs/interfaces.md) describes them. This document records what existed
before them:

1. [Tool catalogues, adapter manifests and registries](#1-tool-catalogues-adapter-manifests-and-registries):
   who already lists forensic tools, in what form, and under which data licence.
2. [MCP servers for forensics](#2-mcp-servers-for-forensics): 21 servers, from a reading of their code: what they
   expose and how they bound it.

Marks:
- Forge dates, licences and stars come from the GitHub REST API (`pushed_at`, `license`) on the
  check date.
- **UNVERIFIED** and "not opened" mark rows and claims that were not opened or could not be
  fetched.
- This document copies no code and no text from any repository. It describes everything in its own words.

## 1. Tool catalogues, adapter manifests and registries

| Source | Covers | Machine-readable? | Data licence | Maintenance | What it lacks as a capability catalogue |
|---|---|---|---|---|---|
| NIST CFTT Tool Catalog (toolcatalog.nist.gov) | Tools searchable by function; developer-submitted, "inclusion does not imply testing" | HTML only. Page comments say the taxonomy is held in an XML file; no export or API found | Not stated (US-gov work, probably public domain: **unverified**) | Page stamp 2026-11-19 | Flat list of 41 functionalities with per-function technical parameters. No damage conditions, no licence, no maintenance, no invocation |
| NIST CFTT test reports | Validation results per tool version per function | PDF/HTML | US gov | Ongoing, slow (**not opened**) | The only real "validation status" source, but it covers few tools and old versions |
| ForensicsWiki (forensics.wiki, GitHub forensicswiki/wiki) | Prose about formats and tools | Markdown (mkdocs) in git | CC BY-SA 2.5 (LICENSE opened) | Pushed 2026-11-21 | Not structured. Share-alike means anything copied from it must keep the same licence. Use links, not text |
| awesome-forensics (cugu) | Curated tool links | Markdown list | CC0-1.0 | Pushed 2026-11-24, 5.3k stars | Names and links only. Good seed list |
| awesome-incident-response (meirwah) | IR tool links | Markdown | Apache-2.0 | Pushed 2026-11-26 | Same as above |
| awesome-memory-forensics (digitalisx) | Memory tool links | Markdown | CC0-1.0 | Pushed 2026-10-20 | Same as above |
| DFIR Training tool list | Large categorised tool list | **UNVERIFIED** (/tools-list returned 404) | unknown | unknown | Not usable without verification |
| SANS posters/cheat sheets | Artifact and command references | PDF | SANS copyright | Site live (308) | Not data. Use for reference only |
| REMnux docs (REMnux/docs) | Tools in the distro, with install and usage notes | Markdown; the distro is defined by salt states | No licence detected by GitHub | Pushed 2026-11-05 | Malware focus. Install recipes are useful |
| SIFT (teamdfir/sift-saltstack) | Salt states that install SIFT tools | YAML/SLS | MIT | Pushed 2026-11-27 | An install manifest only; no capabilities |
| KapeFiles (EricZimmerman) | `.tkape` targets (artifact paths) and `.mkape` modules | YAML. Opened JLECmd.mkape: Description, Category, Version, Id, BinaryUrl, Processors[{Executable, CommandLine with %sourceDirectory%/%destinationDirectory%, ExportFormat}] | MIT | Pushed 2026-11-14 | Closest existing adapter manifest. Windows/live-triage only, no output schema, no damage conditions |
| Velociraptor artifacts and Exchange | VQL artifacts with typed parameters and sources; community Exchange | YAML | Repo licence NOASSERTION (AGPL engine, **check per file**) | Pushed 2026-11-27 | Runs inside Velociraptor's VQL; not a generic external-tool contract |
| ForensicArtifacts/artifacts | Artifact definitions (paths and registry keys by OS) | YAML | Apache-2.0 | Pushed 2026-11-01 | About artifacts, not tools. Reusable for the "where data lives" layer |
| Turbinia (google) | Orchestrates tools as jobs and tasks | Python classes (PlasoJob: `evidence_input`, `evidence_output`) | Apache-2.0 | Pushed 2026-11-24 | Typed evidence-in/evidence-out is a good model. It is code, not a declarative manifest |
| dfVFS / Plaso | Format layers (VFS path specs) and parsers | Code; parser and format lists | Apache-2.0 | Pushed 2026-11-25 | Its path-spec chain is a good model for the format axis |
| dissect (Fox-IT) | Loaders, containers, volumes, filesystems, plugins | Code (plugin registry) | AGPL-3.0 | dissect.target pushed 2026-11-27 | AGPL; reuse the ideas, not the code. Plugin-namespace listing could seed format coverage |
| Autopsy modules | Ingest modules | Code | Licence not detected by GitHub (Apache-2.0 per project, **unverified**) | Pushed 2026-06-20 (slowing) | Inside Autopsy only |
| CyberChef | Operations catalogue (Categories.json) | JSON (**not opened**) | Apache-2.0 | Pushed 2026-11-27 | A transform list, not recovery tools |
| Timesketch | Timeline analysis | Code | Apache-2.0 | Pushed 2026-11-26 | Consumes output; not a catalogue |
| DFIR MCP servers: calebevans/mulder; androsh7/mcp_dfir; jus1-c/disk-forensics-mcp-server; SIFT MCP listings on Glama | Hand-written MCP wrappers around Volatility, TSK, Plaso, YARA, Hayabusa | MCP tool schemas | mulder Apache-2.0 (111 stars, pushed 2026-11-25); the others have no licence (pushed 2026-04 and 2026-09) | Mostly one-person projects | No catalogue. Each one hard-codes a few tools, and none records licence, maintenance or validation status. [Section 2](#2-mcp-servers-for-forensics) reviews the code of 21 such servers. The Plaso and Hayabusa wrappers and the Glama listings were seen in search summaries only and are **unverified** |
| OpenSSF Scorecard / deps.dev | Repository security and health checks; deps.dev `v3/projects/github.com%2Fo%2Fr` returns licence, stars, issues, scorecard | JSON API (tested on plaso) | Apache-2.0 code; free API | Active | Covers only projects deps.dev knows about. Gives no "last commit" |
| ecosyste.ms | Repository and package metadata across hosts (`repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/o%2Fr` gives pushed_at, archived) | JSON API (tested on libvshadow) | CC BY-SA 4.0 data (**unverified**); AGPL code | Active (synced 2026-11-18) | Gives the maintenance facts a catalogue needs. Also covers GitLab and Codeberg |
| libraries.io | Package metadata | API (key required) | (**not opened**) | Superseded in practice by ecosyste.ms | Skip |
| Software Heritage | Archive of source code; per-origin visits | API (**not opened**) | — | Active | Covers dead forges (SourceForge, Savannah) and keeps an archival copy |
| ClearlyDefined | Licence findings per package version, including per-file detail | JSON API (tested: pypi/dfvfs) | CC BY 4.0 data (**unverified**); MIT service | Service repo pushed 2026-09-30 | Only covers packages in registries. Many forensics tools are git-only |
| REUSE / SPDX | Per-file licence convention and SBOM format | Spec and tool | REUSE tool GPL (no licence detected by GitHub) | Pushed 2026-11-23 | Use as the output format for per-file licence results; run scancode/reuse locally |
| OSV | Vulnerabilities by package or commit | JSON API | CC BY 4.0 data | Pushed 2026-11-26 | Add as a field |

### Findings

- No source combines a capability taxonomy (format × operation × damage condition), live licence
  and maintenance data, validation status and an invocation contract. The NIST catalogue is the
  only taxonomy, and it is coarse, flat and has no export. "Damage condition" appears nowhere.
- KAPE's `.mkape` format shows that a small declarative adapter is enough for many CLI tools: a
  binary source, processors with templated command lines, and an export format. It has no input
  or output schema and no sandbox profile.
- Turbinia's evidence types are a model for chaining: each job declares the evidence type it
  takes and the one it produces, so a planner can check that tool outputs fit tool inputs.
- The existing DFIR MCP servers show the demand. Each wraps a few tools by hand, without
  provenance. Generating MCP and UTCP interfaces from one set of operation schemas avoids that.
- Licences: CC0 and Apache lists can be imported freely, with attribution for Apache.
  ForensicsWiki (CC BY-SA) and ecosyste.ms data (if CC BY-SA) need care: store derived facts and
  links, not copied text. AGPL code (dissect, ecosyste.ms) should not be vendored.

### What amanecer's catalogue uses

The catalogue is in `catalogue/`, and the scripts that build it are in `tools/catalogue/`.

| From the survey | Use in amanecer |
|---|---|
| NIST CFTT Tool Catalog | `nist_snapshot.py` snapshots the functionality list and its parameters. [nist-coverage.md](nist-coverage.md) maps each NIST functionality to amanecer and to catalogued tools. |
| awesome-forensics, awesome-incident-response, awesome-memory-forensics | Seed lists. `import_sources.py` keeps names, URLs and section headings, each with the upstream repository, commit and licence. |
| KapeFiles | Imported as adapter-manifest drafts, with the MIT notice kept. amanecer's adapter manifests (`adapters/<id>.json`) have the same shape: binaries, typed parameters and an argv template. They add input and output types, pinned binary hashes and a sandbox profile. |
| Turbinia | Job names and evidence types are imported. Adapter operations declare `input_types` and `output_types`. |
| ForensicsWiki | Page names and links only. No text is copied. |
| ecosyste.ms, deps.dev, ClearlyDefined | `enrich.py` reads last push, archived state, open issues and licence. It caches derived facts only, not raw responses. |
| SPDX identifiers | Every catalogue entry records its licence as an SPDX identifier. |
| MCP tool schema, UTCP manual format | `generated/mcp-tools.json` and `generated/utcp-manual.json` are generated from the operation schemas. |

amanecer adds the parts no source has: the damage-condition axis, the format axis, the
input and output types, the sandbox profiles and the generator.

The catalogue scripts do not use ForensicArtifacts, Velociraptor artifacts, OSV, Software
Heritage, OpenSSF Scorecard or REUSE output. Validation status is limited to the links in the
NIST coverage report and to amanecer's own tests.

## 2. MCP servers for forensics

### Method

- `gh search repos` for: mcp forensics, mcp dfir, mcp volatility, mcp sleuthkit, mcp plaso,
  mcp memory forensics, mcp incident response, mcp velociraptor, mcp yara, mcp timesketch,
  mcp autopsy, forensic mcp server, volatility3 mcp, sleuthkit mcp, mcp evtx, mcp pcap,
  winforensics-mcp. Plaso and Timesketch queries returned no MCP servers with code.
- Official MCP registry (`registry.modelcontextprotocol.io/v0/servers?search=...`) for forensic,
  dfir, volatility, sleuthkit, velociraptor, incident, memory, yara. Hits on "forensic" were
  financial, blockchain, HAR or repo "forensics", not disk/memory DFIR. No DFIR server is
  listed in the registry under those terms.
- For each repo: GitHub API metadata (licence via the `license` field, stars, `pushed_at`),
  the full file tree, README, and up to 25 source files (plus every server module for mulder),
  read and grepped for subprocess use, `shell=True`, timeouts, output caps, path checks,
  hashing and containers. Downloads stayed in a temporary folder. No repos were cloned.
- Tool names come from `@mcp.tool` / `server.tool(...)` / `Tool(name=...)` in code. Where
  only the README was read, the entry says UNVERIFIED.
- No code or text is copied from any repo here. The descriptions are original wording.

### Summary table

Stars and last push are as of the check date. "RO" means evidence is only read. "Sandbox"
means a container or OS-level isolation, not just argv lists.

| Server | Licence | Stars | Last push | Tools | Wraps | Read-only? | Sandbox? | Notes |
|---|---|---|---|---|---|---|---|---|
| calebevans/mulder | Apache-2.0 | 111 | 2026-11-25 | ~175 (`@mcp.tool`) | Volatility 3, TSK (mmls etc.), chainsaw, capa, FLOSS, DIE, ntfs-3g, sigma | Mostly (read_evidence_file, extract_* write to case dir) | Ships container image (smoke script); tools run on host otherwise | Role-based tool allowlists, audit log with source and output hashes, load-aware timeouts, text caps with `truncated` flag |
| Androsh7/mcp_dfir | none | 4 | 2026-04-11 | ~12 (run_sleuthkit_command, run_volatility_command, run_grep, run_find, run_strings, list_files, get_hash, ...) | TSK, Volatility, grep, find, strings | Yes: evidence and analysis mounted `ro` | Docker, `network none` | Free argument lists to grep/find/strings; `-exec` blocked by substring check only |
| jus1-c/disk-forensics-mcp-server | none | 2 | 2026-09-17 | 9 (list_partitions, list_files, read_file_content, extract_file, extract_directory, ...) | pytsk3 (in-process), E01/VMDK/VHD/AD1 | Image read-only; extract_* writes out | No | Heavy output truncation; no subprocess |
| jus1-c/mem-forensics-mcp-server | none | 1 | 2026-08-02 | many `memory_*` (UNVERIFIED count) | Rust "Memoxide" engine + Volatility 3 worker | Probably (UNVERIFIED) | No | 60 s / 400 s timeouts, path checks; hashdump gated behind opt-in |
| jus1-c/network-forensics-mcp-server | none | 2 | 2026-07-16 | 33 (open_capture, query_flows, reconstruct_stream, run_zeek_adapter, run_yara_adapter, cancel_job, ...) | tshark, Zeek, Suricata, YARA | Yes on PCAP; writes case SQLite + artifacts | No | Best "case" design seen: SHA-256 capture manifest, job/cancel, output budgets, symlink skipping |
| jus1-c/windows-forensics-mcp-server | MIT | 0 | 2026-06-24 | 34 (evtx_*, mft_*, prefetch_*, registry_*, srum_*, usn_*, windows_dpapi_*) | Pure-Python parsers | Yes (parsers only) | No | DPAPI decrypt/key-recovery tools in the same server as parsers |
| x746b/winforensics-mcp (PyPI winforensics-mcp) | MIT | 27 | 2026-09-29 | many (UNVERIFIED count): evtx, registry, amcache, PE, hunt_ioc, VirusTotal, WinRM collection | DIE, YARA, VirusTotal API, WinRM | Mostly; remote collection reaches live hosts | No | Network calls (VT) and pass-the-hash WinRM collection in one server |
| x746b/mem_forensics-mcp | MIT | 5 | 2026-09-29 | memory_* tiers, vt_lookup_* (README, UNVERIFIED) | Rust engine + Volatility 3 | UNVERIFIED | No | Sends hashes to VirusTotal |
| mgreen27/mcp-velociraptor | none | 97 | 2026-06-28 | ~78 (run_vql, collect_artifact, hunt_across_fleet, quarantine_host, kill_process, linux_*/macos_*/windows_*) | Velociraptor gRPC API | No: acts on live endpoints | No | `run_vql` sends model-written VQL to the server; per-OS artifact tool sprawl |
| snoe-findley/mcp-velociraptor | MIT (claimed) | 1 | 2026-04-21 | ~78, same set plus unquarantine_host | Velociraptor API | No | No | Derived from mgreen27 (same tool set), which has no licence, so the MIT claim is doubtful |
| rarh1k/mcp-ai-velo-dfir | MIT | 1 | 2026-05-23 | 7 (run_shell, run_powershell, run_vql_raw, collect_arbitrary_file, upload_file, download_file, recursive_collect) | Velociraptor | No | No | Deliberate dual-use demo: shows that raw shell over an endpoint-response client is remote access |
| Kirandawadi/volatility3-mcp | none | 20 | 2025-07-08 | 7 (run_plugin, list_plugins, get_processes, get_network_connections, list_process_open_handles, scan_with_yara, get_plugin_info) | Volatility 3 CLI, YARA rules | Image read; writes rules dir | No | Plugin name and free `--name value` args pass straight to `vol` (flag injection); no timeout; `os.system` git clone of rules |
| RLabs-Inc/ios-forensics-mcp | MIT | 20 | 2025-04-24 | ~9 (list_directory, read_file, search_files, parse_plist, find_databases, analyze_schema, extract_deleted_from_wal, ...) | sqlite3, plistlib, biplist | Yes by design (README + code) | No | Path restriction to the extraction root; stale since 2025 |
| tupils1/protocol-siftpp | MIT | 28 | 2026-06-10 | 13 (evidence_metadata, verify_evidence_integrity, vol_pslist, vol_pstree, vol_psscan, vol_netscan, vol_malfind, vol_cmdline, vol_dlllist, vol_svcscan, vol_info, submit_finding, submit_review) | Volatility 3 | Yes: curated read-only plugin allowlist | No | Acquisition SHA-256 exposed and re-verified; one plugin per tool |
| FlemingJohn/sift-sentinel | none | 2 | 2026-06-23 | "400+" (README) generated by a codegen script, UNVERIFIED count | SIFT binaries | README says read-only, UNVERIFIED | No (WSL) | Generator emits one tool per binary taking a free args list; hashes each invocation into a custody log |
| heejung0/sleuthkit-mcp-server | none | 0 | 2025-12-08 | 8 (disk_info, disk_partition_info, files_in_directory, istat_metadata, search_inode_by_path, extract_files_by_inode, extract_directory_tree_by_inode, sleuthkit_healthcheck) | TSK (mmls, fsstat, fls, istat, icat) | Image read; writes extracted files | No | Caller-chosen out_dir and file names not validated (traversal); no timeouts |
| clover-forensics/mcp-forensics | none | 0 | 2026-04-30 | 25 (tsk_fls, tsk_icat, tsk_mmls, tsk_recover, ewfexport, volatility_run, bulk_extractor_run, cat_file, grep_path, hexdump_file, sha256sum_file, ...) | TSK, ewfexport, Volatility, bulk_extractor, coreutils | Partly (tsk_recover, ewfexport, bulk_extractor write) | No | Shared runner with timeout and 2 MB output cap; tool-per-binary layout |
| Anjali9815/sift-mcp-forensics | MIT | 0 | 2026-06-15 | 11 (get_process_list, get_process_tree, get_network_connections, get_command_lines, get_services, scan_for_malware, verify_evidence, ...) | Volatility 3 | Yes | No | Fixed argv per tool, 120 s timeouts; student-grade |
| Zenidp/verisift | MIT | 0 | 2026-06-23 | 5 (open_evidence, extract_mft_timeline, parse_evtx, analyze_prefetch, get_amcache) | TSK icat/fls + parsers | Yes by design | No | The caller never passes shell strings; typed operations; small |
| ahammadshawki8/DeepSIFT | MIT | 0 | 2026-06-20 | "155" (README), UNVERIFIED | SIFT/EZ tools, Volatility | README claims read-only, partly seen in code | No | argv lists, audit hash chain over outputs; very large tool surface |
| Ghosthunter5599/Forensics-MCP-Server-FastMCP-Ollama | none | 1 | 2026-08-28 | 11 (file, strings, exiftool, binwalk, yara, volatility3, tshark, objdump, gdb, clamscan, tesseract) | those binaries | No: binwalk extract option writes | Mentions Docker (UNVERIFIED) | One tool per binary; 15-30 s timeouts; gdb exposed |
| jus1-c (author) | - | - | - | - | - | - | - | Four separate servers by one author; not one combined server |

Checked and not counted: b3nguang/Forensics-MCP-Server (Apache-2.0, README and licence only, no code);
ItsMeBrille/MCP-DFIR-Automation (thesis lab: C2/exfil test servers, no forensic MCP server found);
habib-analyst/mcp-autopsy (MIT, about traces of model tool sessions, not DFIR).

Servers recorded: 21 with code reviewed (the jus1-c row is a note, not a server).

### Per-server notes

- mulder (Apache-2.0, one main author, very active). The most complete one. About 175 tools, each
  wrapped by an access decorator that builds per-role allowlists (investigator roles see different
  tools). An audit module records tool calls with source and output hashes and a provenance chain.
  Timeouts scale with CPU load. Output windows are paged and text is capped with an explicit
  `truncated` marker so the model knows to page. Subprocesses use argv lists with timeouts. It is
  still a "big flat tool list" design. https://github.com/calebevans/mulder
- mcp_dfir (no licence). Good isolation: a long-running Docker container with no network, evidence
  and analysis mounted read-only, command history kept. Weakness: generic "run grep/find/strings/vol
  with these arguments" tools. The `-exec` ban on find is a substring check, so it is easy to get
  around (for example `-execdir`, `-ok`). Inside a no-network, read-only container the damage is limited.
- jus1-c servers (no licence on three, MIT on windows). One author, four servers. The network one
  is the best design seen: open a capture once, store a SHA-256 manifest, index into SQLite, run
  long jobs asynchronously with status and cancel, and give each query an output budget. Adapters for
  Zeek, Suricata and YARA bound file count and size and skip symlinks. The disk one is in-process
  pytsk3 with no subprocess. The windows one puts DPAPI secret recovery next to read-only parsers.
- x746b/winforensics-mcp (MIT, one author). Broad Windows artifact coverage, but it mixes offline
  parsing with network calls (VirusTotal) and remote WinRM collection (including pass-the-hash) in
  one server. Evidence data can leave the machine.
- mgreen27/mcp-velociraptor (no licence, most stars after mulder). Live-response bridge, not
  offline evidence. Exposes `run_vql` (free VQL) and actions such as quarantine_host and kill_process
  next to read tools. snoe-findley's fork has the same tool set and says MIT, but the upstream has no
  licence.
- rarh1k/mcp-ai-velo-dfir (MIT). Written to show the risk: run_shell, run_powershell and raw VQL over
  Velociraptor turn an incident-response MCP server into a remote access tool. It is the
  clearest example of the pattern to avoid.
- Kirandawadi/volatility3-mcp (no licence, stale). `run_plugin` takes a plugin name and a free dict
  that becomes `--key value` flags for `vol`. No shell, but flag injection: the model can add flags
  such as output directory or plugin search path. No subprocess timeout. Downloads YARA rules with
  `os.system`.
- RLabs-Inc/ios-forensics-mcp (MIT, stale). Read-only file system browsing of an iOS extraction,
  with paths limited to the root. Small and simple.
- tupils1/protocol-siftpp (MIT). Clear read-only design: a fixed allowlist of Volatility plugins, one
  tool each, a guard that records the evidence SHA-256 at start and a tool to re-check it. Findings
  go through submit_finding / submit_review.
- FlemingJohn/sift-sentinel (no licence). Generates tool modules from a template: each wraps one
  binary, resolves it on PATH, takes a free list of args, runs with a timeout and logs a hash entry.
  This is generation done the wrong way round: one tool per binary with free args, instead of one
  tool per operation with typed parameters.
- heejung0/sleuthkit-mcp-server (no licence). Plain TSK wrappers. The extract tools write to a
  caller-chosen directory using caller-chosen names with no checks (path traversal, overwriting),
  and there are no timeouts.
- clover-forensics/mcp-forensics (no licence). Decent shared runner (timeout, 2 MB output cap,
  truncation flag), but it is one tool per binary and subcommand (tsk_*, xxd, less, hexdump) and
  includes write tools (tsk_recover, ewfexport) next to read tools with no marking.
- Anjali9815/sift-mcp-forensics (MIT). Fixed Volatility plugin per tool, 120 s timeout, an evidence
  verify tool. Simple and safe because nothing is free-form.
- Zenidp/verisift (MIT). Small, typed, read-only on purpose. A handful of operation tools (open
  evidence, MFT timeline, EVTX, prefetch, amcache).
- DeepSIFT (MIT). 155 tools by README. Argv lists, and an audit hash chain over cited raw outputs
  that can be re-checked. Too many tools for a model to choose between well.
- Ghosthunter5599 (no licence). One tool per binary, including gdb and binwalk with extract.
  Short timeouts.

### Patterns worth following, and what `amanecer mcp` does

The behaviour of `amanecer mcp` stated here is described in
[docs/interfaces.md](../docs/interfaces.md#mcp-server) and tested by `tests/test_interfaces.py`.

| Pattern in the surveyed servers | `amanecer mcp` |
|---|---|
| Operation-level tools with typed parameters, not one tool per binary. The typed designs (verisift, protocol-siftpp, jus1-c windows) had the smallest attack surface. | One tool per amanecer operation, with input and output schemas generated from the operation schema. No tool takes a free argument list. |
| Open evidence once and hash it: a SHA-256 manifest, and later calls by evidence id (jus1-c network, protocol-siftpp). | Evidence is registered in the case folder, and tools take an evidence id. Run manifests record input hashes. |
| Per-call provenance: tool, parameters, evidence hash and output hash (mulder's audit log, DeepSIFT's hash chain). | Every evidence-reading tool runs as a step in a child process, with a run manifest and a hash-chained step log. `amanecer replay` re-runs the log and compares the results. |
| Bounded execution: argv lists, timeouts, an output budget with an explicit `truncated` flag and paging (mulder, clover), and job status for long runs (jus1-c network). | A per-call timeout (`--timeout`). Results over `--max-output-bytes` return `truncated: true` and a cursor, and `result.page` returns the following pages. Long-running tools accept `"background": true` and return a job, polled with `job.status`. |
| Isolation for external tools: evidence mounted read-only, no network (mcp_dfir with Docker). | The server uses stdin and stdout and opens no network port. Adapters run in a container with no network, a read-only root and the input mounted read-only, or under bubblewrap on Linux. Without either, an adapter is refused unless the operator passes `--unsandboxed`. |
| Tools marked by effect, and writes confined (mulder's role-based tool sets). | Each tool carries `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint` annotations from the operation schema. The server is read-only by default: tools that write output files are neither listed nor callable unless it was started with `--allow-writes`. A large write, or a step that needs a key, stops until a person approves it at a terminal. |
| A small tool list. | 19 tools by default, and 30 with `--allow-writes`. `tools/list` is paged. |

`amanecer mcp` does not vary timeouts with CPU load (mulder), has no role-based tool sets, and
has no job cancel tool. It does not implement resources, prompts, elicitation or the Tasks
extension.

### Patterns to avoid

1. Free argument lists or strings passed to binaries (mcp_dfir grep/find, sift-sentinel generated
   tools, Kirandawadi `run_plugin` flags). No server used `shell=True`, but argv flag injection is
   the real risk, and substring blocklists such as "no -exec" do not stop it. amanecer's adapter
   argv is a template of separate words with typed parameters only.
2. Caller-chosen output paths and file names (heejung0 extract tools). amanecer writes only to a
   new or empty output folder outside the evidence.
3. Missing timeouts and unbounded output (Kirandawadi, heejung0). Large Volatility or fls output
   fills the model context or hangs the client.
4. Mixing offline analysis with live-host actions or network lookups (mgreen27
   quarantine/kill/run_vql, x746b WinRM and VirusTotal, rarh1k run_shell). amanecer's MCP tools
   make no network calls. The one command that can fetch, `tools refresh --online --run`, is
   for people only and is not exposed.
5. Tool-per-binary sprawl (clover, Ghosthunter, sift-sentinel, DeepSIFT). It wastes context, makes
   tool choice worse, and lets write tools (tsk_recover, ewfexport, binwalk extract) sit next to
   read tools with no marking.
6. Secret-recovery tools in the default set (jus1-c windows DPAPI, memory hashdump). amanecer does
   not guess keys, and keys cannot be passed through MCP: they are read from a file.
7. Shell-outs at setup (Kirandawadi `os.system` git clone).
8. Licence problems. About half of the DFIR MCP repositories here have no licence, and one MIT
   fork comes from an unlicensed upstream. Their code cannot be reused. Only mulder (Apache-2.0)
   and the MIT repositories can be referenced. Apache-2.0 and MIT are compatible inbound for
   GPL-3.0-or-later amanecer.

### Licence breakdown (21 servers)

- MIT: 10 (jus1-c windows, x746b winforensics (also the PyPI package), x746b mem, snoe-findley
  (doubtful), rarh1k, RLabs, tupils1, Anjali9815, verisift, DeepSIFT)
- Apache-2.0: 1 (mulder)
- None: 10 (mcp_dfir, jus1-c disk/mem/network, mgreen27, Kirandawadi, sift-sentinel, heejung0,
  clover, Ghosthunter)

### Could not fetch

- Glama API (`glama.ai/api/mcp/v1/servers`): HTTP 401.
- PulseMCP API (`api.pulsemcp.com/v0beta/servers`): HTTP 410 (retired endpoint).
- mcp.so search: HTTP 403.
- Smithery registry search: HTTP 500.
- So the SIFT listings on Glama and MCP Market could not be checked directly. The GitHub SIFT servers
  found (protocol-siftpp, sift-sentinel, sift-mcp-forensics, DeepSIFT, verisift) may or may not be
  the ones those listings point to.
- Only the first 25 source files per repo were read (all server modules for mulder), so tool counts
  for jus1-c mem, x746b winforensics, x746b mem, sift-sentinel and DeepSIFT are from the README and
  marked UNVERIFIED.

## Sources

Opened on 27 November 2026 for section 1:

- https://toolcatalog.nist.gov/ , /taxonomy/index.php , /developers/index.php
- https://forensics.wiki/ ; https://github.com/forensicswiki/wiki (LICENSE)
- GitHub API repos: cugu/awesome-forensics, meirwah/awesome-incident-response,
  digitalisx/awesome-memory-forensics, EricZimmerman/KapeFiles (Modules/EZTools/JLECmd.mkape),
  Velocidex/velociraptor, Velocidex/velociraptor-docs, ForensicArtifacts/artifacts, google/turbinia
  (turbinia/jobs/plaso.py), log2timeline/dfvfs, log2timeline/plaso, fox-it/dissect.target,
  sleuthkit/autopsy, gchq/CyberChef, google/timesketch, REMnux/docs, teamdfir/sift-saltstack,
  ossf/scorecard, ecosyste-ms/packages, google/osv.dev, clearlydefined/service, fsfe/reuse-tool,
  calebevans/mulder, androsh7/mcp_dfir, jus1-c/disk-forensics-mcp-server
- https://docs.velociraptor.app/exchange/
- https://api.deps.dev/v3/projects/github.com%2Flog2timeline%2Fplaso
- https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/libyal%2Flibvshadow
- https://api.clearlydefined.io/definitions/pypi/pypi/-/dfvfs/20240505
- Search results only (not opened): Glama/MCP Market SIFT MCP listings, winforensics-mcp (PyPI).
- Failed: https://www.dfir.training/tools-list (404).

For section 2: the GitHub repositories named in the summary table, at `github.com/<owner>/<name>`
(mulder: https://github.com/calebevans/mulder), and the official MCP registry at
`registry.modelcontextprotocol.io`.
