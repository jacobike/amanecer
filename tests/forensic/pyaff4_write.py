"""Runs inside the amanecer-aff4 container: writes AFF4 volumes with pyaff4 (the reference
implementation) from /w/src.raw, one per compression method, plus one aff4:Map. Synthetic data."""
from pyaff4 import aff4_image, aff4_map, container, data_store, lexicon, rdfvalue, zip

src = open("/w/src.raw", "rb").read()
METHODS = dict(zlib=lexicon.AFF4_IMAGE_COMPRESSION_ZLIB, snappy=lexicon.AFF4_IMAGE_COMPRESSION_SNAPPY,
               lz4=lexicon.AFF4_IMAGE_COMPRESSION_LZ4, stored=lexicon.AFF4_IMAGE_COMPRESSION_STORED)


def volume(name, body):
    fn = rdfvalue.URN.FromFileName("/w/" + name)
    with data_store.MemoryDataStore() as resolver:
        resolver.Set(lexicon.transient_graph, fn, lexicon.AFF4_STREAM_WRITE_MODE, rdfvalue.XSDString("truncate"))
        with zip.ZipFile.NewZipFile(resolver, container.Version(1, 1, "pyaff4"), fn) as zf:
            body(resolver, zf.urn)


for m, uri in METHODS.items():
    def body(resolver, vol, uri=uri):
        with aff4_image.AFF4Image.NewAFF4Image(resolver, vol.Append("image"), vol) as img:
            img.setCompressionMethod(uri)
            img.chunks_per_segment = 64          # several bevies
            img.Write(src)
    volume(f"py_{m}.aff4", body)


def mbody(resolver, vol):
    half = len(src) // 2
    with aff4_image.AFF4Image.NewAFF4Image(resolver, vol.Append("data"), vol) as data:
        data.setCompressionMethod(lexicon.AFF4_IMAGE_COMPRESSION_ZLIB)
        data.Write(src[:half])
        data_urn = data.urn
    with aff4_map.AFF4Map.NewAFF4Map(resolver, vol.Append("map"), vol) as mp:
        # the map shows the data stream twice: [0, half) and again at [half, 2*half)
        mp.AddRange(0, 0, half, data_urn)
        mp.AddRange(half, 0, half, data_urn)


volume("py_map.aff4", mbody)
print("ok")
