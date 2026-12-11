"""Reads and writes model files (layout in data/MODEL.md). Standard library only."""
import struct

MAGIC = b"TWM1"
FNV_OFFSET = 0x811C9DC5
FNV_PRIME = 0x01000193


def checksum(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFF
    return h


def write(path, bits, heads, weights):
    """heads: list of dicts name, scale, bias, raise, high, demote.
    weights: list (one per head) of bytes-like int8 rows of length 2**bits."""
    out = bytearray()
    out += MAGIC
    out += struct.pack("<BBB", 1, bits, len(heads))
    out += struct.pack("<I", FNV_OFFSET)
    for h in heads:
        name = h["name"].encode()
        out += struct.pack("<B", len(name)) + name
        out += struct.pack("<fiiii", h["scale"], h["bias"], h["raise"], h["high"], h["demote"])
    for row in weights:
        row = bytes(row)
        assert len(row) == 1 << bits
        out += row
    out += struct.pack("<I", checksum(bytes(out)))
    with open(path, "wb") as f:
        f.write(out)
    return len(out)


if __name__ == "__main__":
    # An empty model: every weight 0, thresholds out of reach.
    import sys
    names = ["scam", "investment", "job", "romance", "giveaway", "marketplace",
             "impersonation", "phishing", "adult", "account_sale", "extortion"]
    big = 2**31 - 1
    heads = [dict(name=n, scale=1.0, bias=0, **{"raise": big, "high": big, "demote": -2**31}) for n in names]
    bits = 16
    print(write(sys.argv[1], bits, heads, [bytes(1 << bits)] * len(names)))
