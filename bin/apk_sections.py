"""An apk's gzip streams and the datahash its control stream records."""
import io
import tarfile
import zlib


def streams(raw):
    """the gzip streams of an apk, each exactly as stored: an optional signature, then control, then data"""
    found = []
    while raw:
        inflater = zlib.decompressobj(31)
        inflater.decompress(raw)
        if not inflater.eof:
            raise ValueError("a gzip stream is truncated")
        found.append(raw[:len(raw) - len(inflater.unused_data)])
        raw = inflater.unused_data
    return found


def read_member(stream, name):
    """the bytes of one regular file of a stream, or None"""
    with tarfile.open(fileobj=io.BytesIO(stream), mode="r:gz") as tar:
        entry = next((m for m in tar if m.name == name and m.isfile()), None)
        return tar.extractfile(entry).read() if entry else None


def datahash(control):
    """the sha256 of the data stream, as the one 'datahash' line of the control stream's .PKGINFO records it"""
    lines = (read_member(control, ".PKGINFO") or b"").decode().split("\n")
    [found] = [line.removeprefix("datahash = ") for line in lines if line.startswith("datahash = ")]
    return found
