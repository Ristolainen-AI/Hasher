# SipHash-1-3 implementation

**Specification:** [Jean-Philippe Aumasson and Daniel J. Bernstein, *SipHash: a fast short-input PRF*](https://www.aumasson.jp/siphash/siphash.pdf) (INDOCRYPT 2012; also [Cryptology ePrint Archive 2012/351](https://eprint.iacr.org/2012/351)), section 2, which defines the SipHash-c-d family with c compression rounds per message word and d finalization rounds

SipHash-1-3 is the member of that family with c = 1 and d = 3. It is not a separately standardised function: the paper recommends SipHash-2-4, and 1-3 is a parameter choice made for speed, used by Rust's standard library for `DefaultHasher` and the default `HashMap` hasher, and by CPython for `str` and `bytes` hashing since Python 3.11 (`sys.hash_info.algorithm` is `siphash13`). Hasher implements the 64-bit output only.

**A key is required for SipHash to mean anything.** With the default all-zero key, which Hasher uses when no key is given, anyone can compute the digest of any input, so it is a fast checksum, not a message authentication code. With a secret key it is a MAC with fewer rounds than the recommended SipHash-2-4; prefer `siphash-2-4` where its security margin matters. On the command line, `--key` is visible to other users of the machine through the process list (`ps`).

**Byte order.** As for SipHash-2-4, the digest is the 8 bytes of the 64-bit result in **little-endian** order, the order the reference implementation writes and `openssl mac SIPHASH` prints. Rust's `Hasher::finish()` returns the same value as a `u64`: `DefaultHasher` over the empty input with its zero key finishes with `0xd1fba762150c532c`, printed by Hasher as `2c530c1562a7fbd1`.

## Implementation

`crates/hasher/src/siphash.rs` holds the generic `SipHash<const C: usize, const D: usize>` and the aliases `SipHash24 = SipHash<2, 4>` (feature `siphash-2-4`) and `SipHash13 = SipHash<1, 3>` (feature `siphash-1-3`). The module is compiled under `any(feature = "siphash-2-4", feature = "siphash-1-3")`; the generic code is ungated, so either feature alone builds without warnings. Initialization, the SipRound, the word loop, the length byte and the padding are those described in [docs/siphash-2-4.md](siphash-2-4.md); only the round counts differ, so `compress` runs one SipRound per word and `finalize` three after `v2 ^= 0xff`.

`update` returns `()`: only the length modulo 256 enters the last word, so there is no length limit, and `Hasher::update` always returns `Ok(())`. The state is the same 48 bytes as for SipHash-2-4. There is no accelerated back end and no parallel path: `Algorithm::SipHash13.accelerated()` and `supports_parallel()` are false.

**Key parameter.** `Algorithm::SipHash13.parameters()` is `[Parameter::Key]`; the key must be exactly 16 bytes (k0 = bytes 0 to 7, k1 = bytes 8 to 15, each little-endian), and any other length is `ParamError::InvalidKeyLength`, displayed as `siphash-1-3 takes a key of exactly 16 bytes, not 15`. No key is the all-zero key, so `Hasher::new`, `hash_bytes` and `hash_reader` give the zero-key digest. A seed or an output length is `ParamError::Unsupported`.

**Command line.** The names are `siphash-1-3` and the alias `siphash13`; there is no bare `siphash` alias. `hasher list` shows it as 64 bits, class `keyed`, parameter `key`. `--key HEX` takes 32 hex digits, optionally after `0x`, for example `hasher hash -a siphash-1-3 --key 000102030405060708090a0b0c0d0e0f file.bin`. The key is not written into digest lines, so `hasher check` must be given the same `--key` and `-a siphash-1-3`; a sumfile made with SipHash-2-4 fails with SipHash-1-3.

## Verification

Run `cargo test --workspace --locked`, or for this algorithm only `cargo test --locked -p hasher-lib --test conformance siphash_1_3_`, `cargo test --locked -p hasher-lib --test public_siphash-1-3`, `cargo test --locked -p hasher-lib siphash::` and `cargo test --locked -p hasher-cli --test cli siphash_1_3_`.

Public test material:

- **No published SipHash-1-3 vectors were found.** The paper's Appendix A works through SipHash-2-4 only, and the reference implementation ([veorq/SipHash](https://github.com/veorq/SipHash), CC0 1.0) ships `vectors.h` for SipHash-2-4 and HalfSipHash-2-4 only. Its `siphash.c` takes the round counts as the macros `cROUNDS` and `dROUNDS`, so compiling it with `-DcROUNDS=1 -DdROUNDS=3` would generate SipHash-1-3 values; that was planned, but fetching the reference was not possible in the environment where this work was done (network access was denied), so it was not used. No NIST or other validation suite exists for SipHash.
- Rust's and CPython's test suites contain SipHash-1-3 checks, but neither publishes a vector file to vendor; they were used as implementations instead, below.

Generated reference sets, read by `crates/hasher/tests/public_siphash-1-3.rs` through `include_str!`, and described in [`tests/vectors/siphash-1-3/README.md`](../tests/vectors/siphash-1-3/README.md):

- [`tests/vectors/siphash-1-3/reference-lengths.tsv`](../tests/vectors/siphash-1-3/reference-lengths.tsv): key 00..0f, every prefix length 0 to 4,160 of the project-owned pattern input (byte `i` = `i % 251`), 4,161 lines. Below length 251 the pattern is `00 01 02 ...`, so lengths 0 to 63 have the layout of the reference `vectors.h`.
- [`tests/vectors/siphash-1-3/reference-lengths-zero-key.tsv`](../tests/vectors/siphash-1-3/reference-lengths-zero-key.tsv): the same lengths with the all-zero key, checked both with an explicit zero key and with no key.

Both were generated on 2026-12-01 with OpenSSL 4.1.0 (Apache-2.0), an implementation independent of this code, by `openssl mac -macopt hexkey:<key> -macopt size:8 -macopt c-rounds:1 -macopt d-rounds:3 -in <prefix> SIPHASH`, upper-case output folded to lower case. Each length is checked through `Hasher::with_params` with one update, a split, 1-, 7-, 8- and 9-byte chunks and `digest_reader`.

Cross-checks at generation time (not repeated by the committed tests):

- **Rust 1.99.0** `std::collections::hash_map::DefaultHasher::new()`, `write(prefix)`, `finish()`, written little-endian: equal to all 4,161 lines of the zero-key set, and to the zero-key values for 1,048,576 pattern bytes and one million `a`. The standard library documents `DefaultHasher`'s algorithm as unspecified and subject to change, so no committed test asserts against it.
- **CPython 3.14.8** `hash(prefix)` for `bytes`, with `PYTHONHASHSEED=0` (which makes the key all zero), read as an unsigned 64-bit value: equal to the zero-key line for every length 1 to 4,160 (CPython returns 0 for the empty input).

So the zero-key set rests on three independent implementations; the key 00..0f set rests on OpenSSL alone, exercising the same round function and padding that the zero-key cross-checks confirm.

`crates/hasher/tests/conformance.rs` holds inline values from OpenSSL: key 00..0f with the messages `00 01 ... (n - 1)` for n = 0 to 64; `abc` and the empty input with no key, the zero key, the key 00..0f and the reversed key ff ee .. 00; the pattern input at 65,600, 1,000,003 and 1,048,576 bytes and one million `a` bytes with several keys. The short messages run every two-way split and byte-at-a-time updates; the long ones splits around 8, 256 and the 32 KiB reader buffer, several chunk sizes, a slice reader and a short reader. Further tests check that no key equals the zero key, that flipping any bit of any key byte changes the digest, that keys of 0, 1, 8, 15, 17, 32 and 64 bytes are rejected with `InvalidKeyLength`, that a seed and an output length are rejected, that `update` never fails, both edges of the two-stage reader buffer, and, when both SipHash features are on, that SipHash-1-3 and SipHash-2-4 differ for the same key and message. The unit test `siphash_1_3_appendix_a_message` in `siphash.rs` checks that the initial state equals the paper's for key 00..0f and the digest of the 15-byte message 00..0e. [`tests/vectors/siphash-1-3/cases.tsv`](../tests/vectors/siphash-1-3/cases.tsv) is a reference copy of the inline values; no test reads it. The CLI tests in `crates/hasher-cli/tests/cli.rs` (prefix `siphash_1_3_`) cover both names, `--key` in either case with and without `0x`, the zero-key default, `check` with the right, a wrong and no key, a SipHash-2-4 sumfile failing, `--expect`, usage errors for wrong lengths, malformed keys, a seed and an output length, identical output for every `--jobs` count, and the `algorithms siphash-1-3` details.
