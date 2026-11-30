"""Exit codes and the errors the command line reports in one line (tracebacks only with --debug).

  0  success
  1  ran, but a check failed (e.g. `image verify` hash mismatch)
  2  usage or input error: bad arguments, missing or unreadable input, output overlapping an input
     or already existing
  3  ran, but the input is empty or nothing was found (no container, no shadow copy, no message, ...)
"""
from __future__ import annotations

EXIT_OK, EXIT_CHECK_FAILED, EXIT_USAGE, EXIT_NOTHING = 0, 1, 2, 3


class NothingFound(Exception):
    """The input was read, but it is empty or holds nothing this command can recover."""


def require_data(img) -> None:
    if not getattr(img, "size", 0):
        raise NothingFound(f"{getattr(img, 'path', 'input')}: the image is empty (0 bytes)")
