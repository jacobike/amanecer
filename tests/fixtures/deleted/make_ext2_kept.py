# SPDX-License-Identifier: GPL-3.0-or-later
"""Build ext2kept-deleted.img.gz from ext2-deleted.img.gz: the same ext2 image as it looks after a
delete that keeps the block maps (older ext2 drivers, debugfs kill_file). The two deleted inodes get
back their size and block pointers, and the root directory block gets the two deleted entries in the
rec_len slack after lost+found, as an unlink by merging into the previous entry leaves them.
Run from the repository root: python3 tests/fixtures/deleted/make_ext2_kept.py"""
import gzip
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
BS, ISZ, ROOT = 1024, 256, 276


def main():
    with gzip.open(os.path.join(HERE, "ext2-deleted.img.gz"), "rb") as f:
        img = bytearray(f.read())
    sb = 1024
    assert struct.unpack_from("<H", img, sb + 56)[0] == 0xEF53
    table = struct.unpack_from("<I", img, 2048 + 8)[0]            # group 0 inode table (1 KiB blocks)

    def inode(n, size, direct, ind=0):
        o = table * BS + (n - 1) * ISZ
        assert struct.unpack_from("<H", img, o)[0] == 0x81A4 and struct.unpack_from("<I", img, o + 20)[0]
        struct.pack_into("<I", img, o + 4, size)
        struct.pack_into(f"<{len(direct)}I", img, o + 40, *direct)
        struct.pack_into("<I", img, o + 88, ind)
    inode(12, 40960, range(3073, 3085), 290)                      # payload.bin (blocks 12.. via 290)
    inode(13, 4200, range(513, 518))                              # note.txt
    r = ROOT * BS
    assert img[r + 32:r + 42] == b"lost+found" and not any(img[r + 44:r + 80])
    struct.pack_into("<IHBB", img, r + 44, 12, 20, 11, 1)
    img[r + 52:r + 63] = b"payload.bin"
    struct.pack_into("<IHBB", img, r + 64, 13, 16, 8, 1)
    img[r + 72:r + 80] = b"note.txt"
    with open(os.path.join(HERE, "ext2kept-deleted.img.gz"), "wb") as raw, \
            gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0, filename="") as f:
        f.write(img)


if __name__ == "__main__":
    main()
