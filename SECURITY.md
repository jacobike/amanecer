# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use the repository's
"Report a vulnerability" button (GitHub private vulnerability reporting). Include the amanecer
version, the command line, and, if you can, a **synthetic** input that reproduces the problem
(never a real disk image, mailbox or other real data, even redacted). You should get an answer
within 14 days; fixes are released as soon as they are ready and credited if you wish.

Typical problems worth reporting: a crafted image that makes amanecer hang, exhaust memory,
crash the optional native extension, or write outside the output directory.

## What amanecer does with its inputs

- Input images, containers and mail files are opened **read-only** and never modified.
  Repairs, rebuilt files and replayed logs are written as new files (`pst rebuild` copies the
  input to the output path first and rebuilds the copy).
- Outputs are written only under the output path you give.
- By default it makes no network connections. The one command that does is
  `tools refresh --run --online`, which queries public package and repository APIs to refresh
  the tool catalogue (the Rust CLI through `curl`); it reads no evidence.
- The recovery commands (`scan`, `recover`, `undelete`, `repair`, `salvage`, `capacity`, the
  `image`, `shadows` and `pst` commands, `match-attachments`) run no external programs. Other
  programs run only on request: `adapter run` and `adapter check` run the named tool (inside a
  sandbox, or refused without one unless `--unsandboxed`), `carve --engine photorec` runs
  PhotoRec, `--scan` runs ClamAV on the outputs, and `tools refresh --run` runs the catalogue
  scripts. `run` and background jobs start amanecer itself as a child process. In a source
  checkout the Python reference asks `git` for the commit it records in the run manifest.

amanecer parses hostile input. Run it as an unprivileged user, on a copy or read-only image of
the evidence, and treat recovered files as untrusted.
