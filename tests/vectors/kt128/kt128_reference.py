"""Project-written KT128 (RFC 9861) in plain Python, used to cross-check the
reference sets of this directory. It follows the RFC's pseudocode (Appendix
A.1, A.2 and A.4) with Keccak-p[1600, 12] from FIPS 202, and is not
independent of the Rust implementation's author. Not part of any build.

    python3 -I kt128_reference.py rfc FILE      # check rfc9861-kt128.tsv and
                                                # rfc9861-turboshake128.tsv rows
    python3 -I kt128_reference.py lengths       # reference-lengths.tsv lines
    python3 -I kt128_reference.py lengths A B   # only lengths A..=B
"""

import sys

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
MASK = (1 << 64) - 1


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_p12(a):
    """Keccak-p[1600, 12] on 25 lanes, lane A[x, y] at index x + 5y."""
    for rc in RC[12:]:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1)
            for y in range(5):
                a[x + 5 * y] ^= d
        a = [rol(a[i], RHO[i]) for i in range(25)]
        b = a[:]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[(x + 3 * y) % 5 + 5 * x]
        for y in range(5):
            row = a[5 * y:5 * y + 5]
            for x in range(5):
                a[x + 5 * y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5] & MASK)
        a[0] ^= rc
    return a


def turboshake128(message, d, length):
    """TurboSHAKE128(M, D, L) as in RFC 9861 section 2.2."""
    rate = 168
    padded = bytearray(message) + bytes([d])
    padded += bytes(-len(padded) % rate)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        state = keccak_p12(state)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) >= length:
            return bytes(out[:length])
        state = keccak_p12(state)


def length_encode(x):
    s = b""
    while x > 0:
        s = bytes([x % 256]) + s
        x //= 256
    return s + bytes([len(s)])


def kt128(message, custom, length):
    s = bytes(message) + bytes(custom) + length_encode(len(custom))
    if len(s) <= 8192:
        return turboshake128(s, 0x07, length)
    chunks = [s[i:i + 8192] for i in range(0, len(s), 8192)]
    node = chunks[0] + b"\x03" + bytes(7)
    for chunk in chunks[1:]:
        node += turboshake128(chunk, 0x0B, 32)
    node += length_encode(len(chunks) - 1) + b"\xff\xff"
    return turboshake128(node, 0x06, length)


def pattern(n):
    return bytes(i % 251 for i in range(n))


def recipe(text):
    if text == "empty":
        return b""
    if text.startswith("ptn("):
        return pattern(int(text[4:-1]))
    if text.startswith("ff*"):
        return b"\xff" * int(text[3:])
    raise ValueError(text)


def main(args):
    mode = args[0] if args else "lengths"
    if mode == "rfc":
        for line in open(args[1], encoding="utf-8"):
            if line.startswith("#") or not line.strip():
                continue
            fields = line.rstrip("\n").split("\t")
            message, second, length, part, expected = fields[:5]
            length = int(length)
            if "turboshake" in args[1]:
                out = turboshake128(recipe(message), int(second, 16), length).hex()
            else:
                out = kt128(recipe(message), recipe(second), length).hex()
            if part == "last":
                out = out[-len(expected):]
            print(message, second, length, "OK" if out == expected else "MISMATCH " + out, sep="\t")
    elif mode == "lengths":
        first, last = (int(args[1]), int(args[2])) if len(args) > 2 else (0, 4160)
        data = pattern(last)
        for n in range(first, last + 1):
            print(f"{n}\t{kt128(data[:n], b'', 32).hex()}")
    else:
        raise SystemExit(f"unknown mode {mode}")


if __name__ == "__main__":
    main(sys.argv[1:])
