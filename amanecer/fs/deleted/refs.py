"""Deleted files on ReFS 3.x.

Evidence: ReFS never updates a metadata page in place. Changing a directory table (creating,
growing, renaming or deleting a file) writes a new version of the page elsewhere and frees the old
one, which stays readable until its blocks are reused. Older versions of a directory's pages
therefore still hold the records of files deleted since (name, size, runlist), and of earlier
states of live files. `RefsVolume.older_files()` finds them (fs/refs.py); a page counts only when
its header names the address it was found at.

Reported as deleted: a file in an older page whose name no longer exists in that directory now. Of
several versions of one file (a file that grew before it was deleted), the one from the newest page
is reported, the others are mentioned in its notes. Allocation now: the ReFS allocators. Bytes of a
deleted file's runlist that the allocators mark in use again were reallocated and count as
overwritten (the verdict machinery in fs/deleted/__init__.py).
"""
from __future__ import annotations

from . import Allocation, DeletedFile


def allocation(vol) -> Allocation | None:
    try:
        bm, nb = vol._alloc_cache()
    except ValueError:
        return None
    if not vol.bitmap_consistent():
        return None
    return Allocation(vol.base, vol.cluster, bm, nb)


def deleted(vol, alloc=None) -> list[DeletedFile]:
    live = {(f.parent, f.name) for f in vol.files()}
    path = vol.path_of
    best: dict = {}
    for f in vol.older_files():
        if (f.parent, f.name) in live:
            continue
        k = (f.parent, f.name)
        best.setdefault(k, []).append(f)
    out = []
    for (parent, name), vers in sorted(best.items(), key=lambda t: (t[0][0], t[0][1])):
        vers.sort(key=lambda f: f.clock, reverse=True)
        f = vers[0]
        notes = list(f.notes)
        if len(vers) > 1:
            notes.append(f"{len(vers) - 1} older version(s) in other pages (sizes "
                         + ", ".join(str(x.size) for x in vers[1:6]) + ")")
        out.append(DeletedFile(path(parent, name), f.size, list(f.extents), None, "refs-older-page",
                               f"refs:dir{parent:#x}:page{f.page:#x}", notes))
    return out
