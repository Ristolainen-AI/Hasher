#!/usr/bin/env python3
"""Project-written QuickXorHash reference, two formulations.

`csharp` transcribes the C# `QuickXorHash : HashAlgorithm` of Microsoft's
"QuickXorHash Algorithm" code snippet
(https://learn.microsoft.com/en-us/onedrive/developer/code-snippets/quickxorhash,
read 2026-11-27) step by step: three 64-bit cells (the last holding 32 bits),
`HashCore` with its per-call `_shiftSoFar`, the inner loop over bytes 160
apart and the split of a byte across two cells, and `HashFinal`, which copies
the cells little-endian (8, 8 and 4 bytes) and XORs the 64-bit little-endian
length into the last 8 of the 20 bytes. `HashCore` may be called with any
chunking; `chunks` selects it.

`integer` is the definition as a 160-bit integer: byte k is XORed in rotated
left by 11 k mod 160 bits, the integer is written as 20 little-endian bytes,
and the length is XORed into the last 8 of them.

Both are written for this project, from the documentation, so they are not
independent of the Rust implementation's author. Not part of any build.

    python3 -I quickxorhash_reference.py rclone FILE   # check the rclone table
    python3 -I quickxorhash_reference.py lengths       # 0..=4160 of the pattern input
    python3 -I quickxorhash_reference.py named         # the named values of cases.tsv
"""

import sys

M64 = (1 << 64) - 1
WIDTH = 160
SHIFT = 11
BITS_IN_LAST_CELL = 32


class CSharp:
    def __init__(self):
        self.data = [0, 0, 0]
        self.shift_so_far = 0
        self.length = 0

    def hash_core(self, array, ib_start, cb_size):
        current_shift = self.shift_so_far
        vector_array_index = current_shift // 64
        vector_offset = current_shift % 64
        iterations = min(cb_size, WIDTH)
        for i in range(iterations):
            is_last_cell = vector_array_index == len(self.data) - 1
            bits_in_vector_cell = BITS_IN_LAST_CELL if is_last_cell else 64
            if vector_offset <= bits_in_vector_cell - 8:
                for j in range(ib_start + i, cb_size + ib_start, WIDTH):
                    self.data[vector_array_index] ^= (array[j] << vector_offset) & M64
            else:
                index1 = vector_array_index
                index2 = 0 if is_last_cell else vector_array_index + 1
                low = (bits_in_vector_cell - vector_offset) & 0xFF
                xored = 0
                for j in range(ib_start + i, cb_size + ib_start, WIDTH):
                    xored ^= array[j]
                self.data[index1] ^= (xored << vector_offset) & M64
                self.data[index2] ^= xored >> low
            vector_offset += SHIFT
            while vector_offset >= bits_in_vector_cell:
                vector_array_index = 0 if is_last_cell else vector_array_index + 1
                vector_offset -= bits_in_vector_cell
        self.shift_so_far = (self.shift_so_far + SHIFT * (cb_size % WIDTH)) % WIDTH
        self.length += cb_size

    def hash_final(self):
        rgb = bytearray((WIDTH - 1) // 8 + 1)
        rgb[0:8] = self.data[0].to_bytes(8, "little")
        rgb[8:16] = self.data[1].to_bytes(8, "little")
        rgb[16:20] = self.data[2].to_bytes(8, "little")[:4]
        for i, byte in enumerate(self.length.to_bytes(8, "little")):
            rgb[WIDTH // 8 - 8 + i] ^= byte
        return bytes(rgb)


def csharp(data, chunks=None):
    h = CSharp()
    if chunks is None:
        h.hash_core(data, 0, len(data))
    else:
        for start in range(0, len(data), chunks):
            h.hash_core(data, start, min(chunks, len(data) - start))
    return h.hash_final()


def integer(data):
    mask = (1 << WIDTH) - 1
    reg = 0
    for k, byte in enumerate(data):
        r = (SHIFT * k) % WIDTH
        v = byte << r
        reg ^= (v | (v >> WIDTH)) & mask
    out = bytearray(reg.to_bytes(20, "little"))
    for i, byte in enumerate(len(data).to_bytes(8, "little")):
        out[12 + i] ^= byte
    return bytes(out)


def both(data):
    a = csharp(data)
    b = integer(data)
    assert a == b, (len(data), a.hex(), b.hex())
    for chunks in (1, 7, 160, 161):
        assert csharp(data, chunks) == a, (len(data), chunks)
    return a


def pattern(n):
    return bytes(i % 251 for i in range(n))


def main():
    mode = sys.argv[1]
    if mode == "rclone":
        count = 0
        for line in open(sys.argv[2]):
            if line.startswith("#"):
                continue
            size, hexin, _b64, hexout = line.rstrip("\n").split("\t")
            data = bytes.fromhex(hexin)
            assert len(data) == int(size)
            assert both(data).hex() == hexout, size
            count += 1
        print(f"{count} rclone rows match")
    elif mode == "lengths":
        data = pattern(4160)
        for n in range(4161):
            print(f"{n}\t{both(data[:n]).hex()}")
    elif mode == "named":
        for m in (b"", b"a", b"abc", b"hello", b"123456789",
                  b"The quick brown fox jumps over the lazy dog"):
            print(f"text\t{m.decode()}\t{both(m).hex()}")
        for n in (159, 160, 161, 320, 321, 65600):
            print(f"pattern\t{n}\t{both(pattern(n)).hex()}")
        for n in (3000001, 4194319):
            # The C# form is too slow in Python for these; the integer form only.
            print(f"pattern-integer\t{n}\t{integer(pattern(n)).hex()}")
        print(f"million-a-integer\t1000000\t{integer(b'a' * 1000000).hex()}")


main()
