#!/usr/bin/env python3
"""Project-written transcription of wyhash() from wyhash.h, final version
4.2/4.3 (wangyi-fudan/wyhash at e4764a0b637d34d3421a7760affada9288b625a8,
The Unlicense), with the default secret _wyp, WYHASH_CONDOM 1 and the full
128-bit multiply, little-endian reads. Written for this project from the
header text; not an independent implementation of Hasher's Rust code, only a
second transcription by the same project. Uses only the standard library.

  python3 wyhash_reference.py lengths     # every prefix length 0..=4160, seeds 0 and 0x0123456789abcdef
  python3 wyhash_reference.py smhasher    # SMHasher's verification value
  python3 wyhash_reference.py named       # the named values of cases.tsv
"""
import sys

M = (1 << 64) - 1
SECRET = (0x2d358dccaa6c78a5, 0x8bb84b93962eacc9, 0x4b33a62ed433d4a3, 0x4d5a2da51de1aa47)


def mum(a, b):
    r = a * b
    return r & M, r >> 64


def mix(a, b):
    lo, hi = mum(a, b)
    return lo ^ hi


def r8(p, i):
    return int.from_bytes(p[i:i + 8], "little")


def r4(p, i):
    return int.from_bytes(p[i:i + 4], "little")


def wyhash(key, seed, secret=SECRET):
    n = len(key)
    seed ^= mix(seed ^ secret[0], secret[1])
    if n <= 16:
        if n >= 4:
            q = (n >> 3) << 2
            a = (r4(key, 0) << 32) | r4(key, q)
            b = (r4(key, n - 4) << 32) | r4(key, n - 4 - q)
        elif n > 0:
            a = (key[0] << 16) | (key[n >> 1] << 8) | key[n - 1]
            b = 0
        else:
            a = b = 0
    else:
        i, p = n, 0
        if i >= 48:
            see1 = see2 = seed
            while True:
                seed = mix(r8(key, p) ^ secret[1], r8(key, p + 8) ^ seed)
                see1 = mix(r8(key, p + 16) ^ secret[2], r8(key, p + 24) ^ see1)
                see2 = mix(r8(key, p + 32) ^ secret[3], r8(key, p + 40) ^ see2)
                p += 48
                i -= 48
                if i < 48:
                    break
            seed ^= see1 ^ see2
        while i > 16:
            seed = mix(r8(key, p) ^ secret[1], r8(key, p + 8) ^ seed)
            i -= 16
            p += 16
        a = r8(key, p + i - 16)
        b = r8(key, p + i - 8)
    a, b = mum(a ^ secret[1], b ^ seed)
    return mix(a ^ secret[0] ^ n, b ^ secret[1])


def smhasher():
    key = bytearray(256)
    hashes = bytearray()
    for i in range(256):
        key[i] = i
        hashes += wyhash(bytes(key[:i]), 256 - i).to_bytes(8, "little")
    final = wyhash(bytes(hashes), 0).to_bytes(8, "little")
    return int.from_bytes(final[:4], "little")


def pattern(n):
    return bytes(i % 251 for i in range(n))


def main():
    mode = sys.argv[1]
    if mode == "lengths":
        data = pattern(4160)
        for seed in (0, 0x0123456789ABCDEF):
            for n in range(4161):
                print(f"{seed:016x}\t{n}\t{wyhash(data[:n], seed):016x}")
    elif mode == "smhasher":
        print(f"{smhasher():08X}")
    elif mode == "named":
        msgs = [b"", b"a", b"abc", b"message digest", b"abcdefghijklmnopqrstuvwxyz",
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                b"1234567890" * 8]
        for i, m in enumerate(msgs):
            print(f"test_vector\t{i}\t{m.decode()}\t{wyhash(m, i):016x}")
        for m in (b"hello", b"123456789", b"The quick brown fox jumps over the lazy dog"):
            print(f"seed0\t0\t{m.decode()}\t{wyhash(m, 0):016x}")
        for n in (16, 17, 32, 47, 48, 49, 64, 95, 96, 97, 144, 65600, 3000001, 4194319):
            print(f"pattern\t0\t{n}\t{wyhash(pattern(n), 0):016x}")
        print(f"million-a\t0\t1000000\t{wyhash(b'a' * 1000000, 0):016x}")
        print(f"pattern\t{0x0123456789abcdef}\t1000\t{wyhash(pattern(1000), 0x0123456789ABCDEF):016x}")
        print(f"pattern\t{(1 << 64) - 1}\t100\t{wyhash(pattern(100), (1 << 64) - 1):016x}")


main()
