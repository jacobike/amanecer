"""Fuzz targets for deleted-file recovery and carving, added to fuzz_parsers.targets():

  undelete:<fs>     fs.deleted.scan + verdicts on a mutated file-system seed (corpus/<fs>.raw.seed)
  carve:<sample>    the family's validator on a mutated synthetic sample, then carver.carve over it
                    (bifragment search included) as if it were a whole image
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "gen"))


def _undelete_run(inp):
    import sparse
    from amanecer.fs.deleted import scan, verdicts
    img = sparse.SparseImage(*inp)
    try:
        _vol, files, alloc = scan(img.read, 0)
    except ValueError:
        return
    verdicts(img.read, files[:200], alloc)
    if alloc is not None:
        alloc.free_ranges()


def _carve_run(inp):
    from amanecer.carve import carver
    from amanecer.carve import validators as V
    for fn in set(V.BY_EXT.values()):
        fn(V.BytesReader(inp))
    data = bytes(4096) + inp + bytes(4096)
    carver.carve(lambda o, n: data[o:o + n], len(data), cluster=512, max_gap=8)


def targets(load_seed, mutate_sparse, mutate_bytes):
    T = {}
    for k in ("ntfs", "ext4", "ext4-nocsum", "ext2", "xfs", "fat32", "exfat"):
        T[f"undelete:{k}"] = (lambda k=k: load_seed(f"{k}.raw"), _undelete_run, mutate_sparse, (ValueError,))
    import carve_samples
    S = carve_samples.samples(3)
    for name in sorted(S):
        T[f"carve:{name}"] = (lambda name=name: S[name], _carve_run, mutate_bytes, (ValueError,))
    return T
