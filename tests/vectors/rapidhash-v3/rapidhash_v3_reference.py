#!/usr/bin/env python3
"""Project-written transcription of rapidhash V3 `rapidhash_withSeed`.

A line-by-line transcription of `rapidhash_internal` from Nicolas De Carli's
`rapidhash.h` (MIT; Nicoshev/rapidhash, tag `rapidhash_v3`, commit
bc4b4baa48a15ff52ff4725e1ccdcda62815221c, whose `rapidhash_internal` computes
the same function as the master branch at
1ae7842f59f25929a338e5a76e3fa350673e48e1), with the default secret
`rapid_secret`, `RAPIDHASH_FAST` (the plain 128-bit `rapid_mum`, not
`RAPIDHASH_PROTECTED`), `RAPIDHASH_COMPACT` (the default; `RAPIDHASH_UNROLLED`
gives the same result) and little-endian reads. Not part of any build, and
not independent of the Rust implementation's author: the independent check
is hash4j (RapidhashV3Reference.java).

    python3 -I rapidhash_v3_reference.py lengths   # 0..=4160, seeds 0 and 0x0123456789abcdef
    python3 -I rapidhash_v3_reference.py smhasher  # SMHasher's verification value
    python3 -I rapidhash_v3_reference.py named     # the named values of cases.tsv
"""

import sys

M64 = (1 << 64) - 1

SECRET = [
    0x2D358DCCAA6C78A5,
    0x8BB84B93962EACC9,
    0x4B33A62ED433D4A3,
    0x4D5A2DA51DE1AA47,
    0xA0761D6478BD642F,
    0xE7037ED1A0B428DB,
    0x90ED1765281C388C,
    0xAAAAAAAAAAAAAAAA,
]


def mum(a, b):
    r = a * b
    return r & M64, (r >> 64) & M64


def mix(a, b):
    lo, hi = mum(a, b)
    return lo ^ hi


def r64(s, p):
    return int.from_bytes(s[p:p + 8], "little")


def r32(s, p):
    return int.from_bytes(s[p:p + 4], "little")


def rapidhash(key, seed, secret=SECRET):
    n = len(key)
    p = 0
    seed ^= mix(seed ^ secret[2], secret[1])
    a = b = 0
    i = n
    if n <= 16:
        if n >= 4:
            seed ^= n
            if n >= 8:
                a = r64(key, 0)
                b = r64(key, n - 8)
            else:
                a = r32(key, 0)
                b = r32(key, n - 4)
        elif n > 0:
            a = ((key[0] << 45) | key[n - 1]) & M64
            b = key[n >> 1]
        else:
            a = b = 0
    else:
        if n > 112:
            see1 = see2 = see3 = see4 = see5 = see6 = seed
            while True:
                seed = mix(r64(key, p) ^ secret[0], r64(key, p + 8) ^ seed)
                see1 = mix(r64(key, p + 16) ^ secret[1], r64(key, p + 24) ^ see1)
                see2 = mix(r64(key, p + 32) ^ secret[2], r64(key, p + 40) ^ see2)
                see3 = mix(r64(key, p + 48) ^ secret[3], r64(key, p + 56) ^ see3)
                see4 = mix(r64(key, p + 64) ^ secret[4], r64(key, p + 72) ^ see4)
                see5 = mix(r64(key, p + 80) ^ secret[5], r64(key, p + 88) ^ see5)
                see6 = mix(r64(key, p + 96) ^ secret[6], r64(key, p + 104) ^ see6)
                p += 112
                i -= 112
                if not i > 112:
                    break
            seed ^= see1
            see2 ^= see3
            see4 ^= see5
            seed ^= see6
            see2 ^= see4
            seed ^= see2
        if i > 16:
            seed = mix(r64(key, p) ^ secret[2], r64(key, p + 8) ^ seed)
            if i > 32:
                seed = mix(r64(key, p + 16) ^ secret[2], r64(key, p + 24) ^ seed)
                if i > 48:
                    seed = mix(r64(key, p + 32) ^ secret[1], r64(key, p + 40) ^ seed)
                    if i > 64:
                        seed = mix(r64(key, p + 48) ^ secret[1], r64(key, p + 56) ^ seed)
                        if i > 80:
                            seed = mix(r64(key, p + 64) ^ secret[2], r64(key, p + 72) ^ seed)
                            if i > 96:
                                seed = mix(r64(key, p + 80) ^ secret[1], r64(key, p + 88) ^ seed)
        a = r64(key, p + i - 16) ^ i
        b = r64(key, p + i - 8)
    a ^= secret[1]
    b ^= seed
    a, b = mum(a, b)
    return mix(a ^ secret[7], b ^ secret[1] ^ i)


def smhasher():
    """SMHasher's VerificationTest: keys {0..len-1} for len 0..255 with seed
    256 - len, the results as little-endian u64s, hashed with seed 0; the low
    32 bits of that result."""
    key = bytes(range(256))
    hashes = bytearray()
    for n in range(256):
        hashes += rapidhash(key[:n], 256 - n).to_bytes(8, "little")
    final = rapidhash(bytes(hashes), 0).to_bytes(8, "little")
    return int.from_bytes(final[:4], "little")


def pattern(n):
    return bytes(i % 251 for i in range(n))


def main():
    mode = sys.argv[1]
    if mode == "lengths":
        data = pattern(4160)
        for seed in (0, 0x0123456789ABCDEF):
            for n in range(4161):
                print(f"{seed:016x}\t{n}\t{rapidhash(data[:n], seed):016x}")
    elif mode == "smhasher":
        print(f"{smhasher():08X}")
    elif mode == "named":
        for m in (b"", b"a", b"abc", b"hello", b"123456789",
                  b"The quick brown fox jumps over the lazy dog"):
            print(f"text\t0\t{m.decode()}\t{rapidhash(m, 0):016x}")
        for seed in (42, (1 << 64) - 1):
            print(f"text\t{seed}\tabc\t{rapidhash(b'abc', seed):016x}")
        for n in (5, 6, 7, 16, 17, 112, 113, 224, 225, 65600, 3000001, 4194319):
            print(f"pattern\t0\t{n}\t{rapidhash(pattern(n), 0):016x}")
        print(f"million-a\t0\t1000000\t{rapidhash(b'a' * 1000000, 0):016x}")
        print(f"pattern\t{0x0123456789abcdef}\t1000\t{rapidhash(pattern(1000), 0x0123456789ABCDEF):016x}")
        print(f"pattern\t{(1 << 64) - 1}\t100\t{rapidhash(pattern(100), (1 << 64) - 1):016x}")


main()
