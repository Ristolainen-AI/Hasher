"""BLAKE2sp-256 composed from CPython's hashlib.blake2s tree parameters.

Project-written: the tree layout (8 leaves, blocks dealt round-robin, root over
the leaf digests) is written here from the BLAKE2 paper section 2.10 and
blake2sp-ref.c; hashlib supplies the BLAKE2s compression and parameter block.
"""
import hashlib

BLOCK = 64
LEAVES = 8

def blake2sp(data: bytes) -> str:
    parts = [bytearray() for _ in range(LEAVES)]
    for j in range(0, len(data), BLOCK):
        parts[(j // BLOCK) % LEAVES] += data[j:j + BLOCK]
    digests = b"".join(
        hashlib.blake2s(bytes(part), digest_size=32, fanout=LEAVES, depth=2, leaf_size=0,
                        node_offset=i, node_depth=0, inner_size=32,
                        last_node=(i == LEAVES - 1)).digest()
        for i, part in enumerate(parts))
    return hashlib.blake2s(digests, digest_size=32, fanout=LEAVES, depth=2, leaf_size=0,
                           node_offset=0, node_depth=1, inner_size=32, last_node=True).hexdigest()

if __name__ == "__main__":
    import json, sys
    kat = json.load(open(sys.argv[1]))
    recs = [r for r in kat if r["hash"] == "blake2sp" and r["key"] == ""]
    assert len(recs) == 256
    for r in recs:
        assert blake2sp(bytes.fromhex(r["in"])) == r["out"], len(r["in"]) // 2
    print("kat ok", len(recs))
