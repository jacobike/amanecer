"""Runs inside amanecer-forensic: reads every store of a VSS volume with libvshadow (pyvshadow)
and writes /w/<name>.libvshadow.<i> plus a JSON summary on stdout.  Usage: libvshadow_dump.py VOL [OFFSET]"""
import json
import sys

import pyvshadow

path = sys.argv[1]
off = int(sys.argv[2]) if len(sys.argv) > 2 else 0
f = open(path, "rb")
f.seek(0)


class Sub:
    """File-like view at a byte offset (the volume inside a whole-disk image)."""

    def __init__(self, f, base):
        self.f, self.base, self.pos = f, base, 0
        f.seek(0, 2)
        self.size = f.tell() - base

    def read(self, n=-1):
        self.f.seek(self.base + self.pos)
        n = self.size - self.pos if n < 0 else min(n, self.size - self.pos)
        b = self.f.read(n)
        self.pos += len(b)
        return b

    def seek(self, o, whence=0):
        self.pos = o if whence == 0 else self.pos + o if whence == 1 else self.size + o

    def tell(self):
        return self.pos

    def get_size(self):
        return self.size


v = pyvshadow.volume()
v.open_file_object(Sub(f, off))
out = []
for i in range(v.get_number_of_stores()):
    s = v.get_store(i)
    size = s.get_volume_size()
    dst = f"{path}.libvshadow.{i}"
    with open(dst, "wb") as o:
        pos = 0
        while pos < size:
            n = min(1 << 20, size - pos)
            o.write(s.read_buffer_at_offset(n, pos))
            pos += n
    out.append(dict(index=i, identifier=str(s.get_identifier()), creation=str(s.get_creation_time()),
                    volume_size=size, copy_identifier=str(s.get_copy_identifier()), file=dst))
print(json.dumps(out))
