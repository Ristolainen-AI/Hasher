# SipHash reference test vectors

`vectors.h` is the test-vector header of the SipHash reference implementation by Jean-Philippe Aumasson and Daniel J. Bernstein.

- Source: <https://github.com/veorq/SipHash>, file `vectors.h`, downloaded from <https://raw.githubusercontent.com/veorq/SipHash/master/vectors.h>.
- Revision: the `master` branch as retrieved on 2026-11-25. The commit hash was not recorded, because the retrieval was limited to this one file; the SHA-256 below identifies the content.
- Unmodified: a byte-for-byte copy, 35,777 bytes, 2,826 lines, ASCII with LF line endings. SHA-256 `212c44114a63c6d84710b8627f3bc5ce155698accf2ea7bbff1c4b69c9f48d31`.

## Contents

The file defines four C arrays of 64 vectors each, for the key bytes `00 01 02 ... 0f` and the messages `00`, `00 01`, ..., of lengths 0 to 63 (vector `i` is the message of the first `i` bytes of `00 01 02 ...`):

| Array | Function | Used here |
| --- | --- | --- |
| `vectors_sip64[64][8]` | SipHash-2-4, 64-bit output | yes, all 64 |
| `vectors_sip128[64][16]` | SipHash-2-4, 128-bit output | no: Hasher implements only the 64-bit output |
| `vectors_hsip32[64][4]` | HalfSipHash-2-4, 32-bit output | no |
| `vectors_hsip64[64][8]` | HalfSipHash-2-4, 64-bit output | no |

Each vector lists the output bytes in the order the reference `siphash()` writes them, which for the 64-bit output is the result in little-endian order. Vector 15 is the paper's Appendix A example: `e5 45 be 49 61 ca 29 a1`, the 64-bit value `0xa129ca6149be45e5`.

`crates/hasher/tests/public_siphash-2-4.rs` parses `vectors_sip64` from this file with `include_str!`, asserts that it holds exactly 64 vectors of 8 bytes, and checks each through the public `Hasher` API with one update, a split, and 1-, 3- and 8-byte chunks. The other three arrays are asserted to be present and are not run.

## Cross-check

All 64 `vectors_sip64` entries were compared with OpenSSL 4.1.0 (`openssl mac -macopt hexkey:000102030405060708090a0b0c0d0e0f -macopt size:8 -in <message> SIPHASH`) on 2026-11-25: 64 of 64 equal. The generated `../reference-lengths.tsv` starts with the same 64 values, because the pattern input `i % 251` equals `00 01 02 ...` below length 251.

## Licence

The reference repository dedicates its contents to the public domain under the Creative Commons CC0 1.0 Universal waiver (<https://creativecommons.org/publicdomain/zero/1.0/>). `vectors.h` itself carries no licence header. The licence file was not downloaded with it; the dedication is recorded here as stated by the repository.
