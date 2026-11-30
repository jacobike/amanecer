"""Outlook PST/OST: rebuild a destroyed header/index (rebuild.py) and read
messages straight from the node table (reader.py)."""
import os


def _rust_selected():
    return os.environ.get("AMANECER_IMPL") == "rust" and os.environ.get("AMANECER_NATIVE") != "0"
