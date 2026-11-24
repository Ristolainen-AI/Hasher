# SHA-1 implementation

This implementation follows NIST, *Secure Hash Standard*, FIPS 180-4 (August 2015), sections 4.1.1, 4.2.1, 5.1.1, 5.2.1, 5.3.1 and 6.1. [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4)

## Implementation

`Sha1::new` initializes five 32-bit chaining words. `update` checks and records the message length in bits, buffers partial 64-byte blocks, and compresses full blocks in order. `compress` decodes sixteen big-endian words, expands them to eighty with the one-bit rotate recurrence, and applies the four SHA-1 round functions and constants. State additions wrap modulo 2^32.

`finalize` appends `0x80`, zero padding, and the original bit count as a 64-bit big-endian integer. A tail of 56 bytes or more requires a second padding block. It serializes five final words in big-endian order to a 20-byte digest. Choose `--algorithm sha1` or `sha-1` in the CLI.

The implementation is portable, sequential, safe Rust without hash dependencies. SHA-1 is retained for legacy compatibility and must not be used for security-sensitive integrity or signatures because collision attacks are practical.

## Verification

Run `cargo test --workspace --locked`. Tests check published empty, `abc`, and long-message vectors, all update split points for the short cases, the million-`a` vector, and lengths around the 56-byte padding and 64-byte block boundaries. CLI tests cover file and stdin selection. Fixture references are recorded in [`tests/vectors/sha1/cases.tsv`](../tests/vectors/sha1/cases.tsv).
