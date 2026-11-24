# CRC-32 (IEEE) implementation

This module implements CRC-32/ISO-HDLC, used by gzip. Its parameters are width 32, reflected polynomial `0xedb88320` (the reflected form of `0x04c11db7`), initial register `0xffffffff`, reflected input and output, and final XOR `0xffffffff`. See ITU-T V.42 Annex A and RFC 1952 section 2.3.1. [ITU-T V.42](https://www.itu.int/rec/T-REC-V.42) · [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952#section-2.3.1)

## Implementation

`Crc32::new` initializes the register to all ones. `update` XORs each input byte into its low bits, then performs eight reflected polynomial steps. Each step shifts right and conditionally XORs the reflected polynomial using a mask. `finalize` complements the register. The library serializes the numeric result in big-endian order, producing the conventional eight-digit hexadecimal representation. Incremental updates preserve the register, so chunk boundaries do not affect the checksum. Select `--algorithm crc32` or `crc-32` in the CLI.

CRC-32 detects accidental corruption and does not resist deliberate modification or collisions. This portable bitwise implementation is small and table-free. Further optimizations should be benchmarked against it and preserve the same vectors.

## Verification

Run `cargo test --workspace --locked`. Tests cover empty input, `123456789` → `cbf43926`, standard example strings, all split points of short messages, and incremental data across block and reader-buffer boundaries. Fixtures are in [`tests/vectors/crc32/cases.tsv`](../tests/vectors/crc32/cases.tsv).
