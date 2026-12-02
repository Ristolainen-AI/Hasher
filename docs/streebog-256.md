# Streebog-256 implementation

**Specification:** [RFC 6986, *GOST R 34.11-2012: Hash Function*, August 2013](https://www.rfc-editor.org/rfc/rfc6986), the English text of the Russian national standard GOST R 34.11-2012, sections 4 to 9 (notation, parameters, transformations, round function and calculation procedure) and section 10 (examples)

Streebog is the hash function of GOST R 34.11-2012, with a 512-bit and a 256-bit hash code. Both process the message in 512-bit blocks with the compression function g_N(h, m) = E(LPS(h xor N), m) xor h xor m, where LPS is a byte substitution S (the S-box Pi), a byte transposition P (Tau) and a linear map L on each 64-bit word (the 64-by-64 binary matrix A), and E is twelve rounds of X[K_i] then LPS with round keys derived through the twelve iteration constants C_1 to C_12. A 512-bit counter N of the bits processed and the 512-bit sum EPSILON of all blocks, both modulo 2^512, are compressed in at the end with g_0. The 256-bit function, offered here, starts from the initializing value (00000001)^64 (every byte `01`) instead of 0^512 and keeps the upper 256 bits, MSB_256, of the final state.

## Byte order

This is where Streebog implementations disagree with the standard's printed examples, so it is stated first. RFC 6986 writes every vector as a binary string a_(n-1)..a_0 and prints it in hexadecimal with the most significant digit first (section 10: "The vector A belonging to V_(4n) (specified in the form a_(n-1)...a_0)"). Its example message M1 is printed as `32313039...3130`, which is the 63-byte ASCII string `012345678901234567890123456789012345678901234567890123456789012` with its first byte, `0`, as the lowest byte a_0, printed last. The implementations in use (the OpenSSL GOST engine, rhash `--gost12-256`, the Linux kernel's `streebog256`, `gost12sum`, Bouncy Castle) all read the bytes of a file in that sense, the first byte being a_0, and write the hash code the same way, lowest byte first. **Hasher prints what those tools print: the RFC's printed value with its 32 bytes reversed.**

- Empty input: `3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb`.
- M1, the 63-byte ASCII message above: `9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500`; RFC 6986 section 10.1.2 prints H(M1) = `00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d`, the same 32 bytes in reverse.
- M2, the 72-byte message of section 10.2 (Cyrillic text in Windows-1251, printed by the RFC as `fbe2e5f0...e220e5d1`, so its first byte is `d1`): `9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50`; the RFC prints H(M2) = `508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d`.

To compare with a value quoted in the RFC's notation, reverse its bytes (for example `echo HEX | fold -w2 | tail -r | tr -d '\n'` on macOS, `tac` instead of `tail -r` on Linux).

## Implementation

`crates/hasher/src/streebog.rs` holds the procedure of RFC 6986 section 9 in a private `Streebog` state, parameterised by its initializing value, and `Streebog256`, which starts it from IV (00000001)^64 and keeps MSB_256. The module is gated on `streebog-256` alone and shares no code with another module; it is written so that Streebog-512 could join the gate with the IV 0^512 and no truncation (its unit tests already run the RFC's 512-bit examples through the same procedure), but only the 256-bit function is offered.

- State. h, N and EPSILON are 512-bit vectors held as eight `u64` words, least significant first, so word i is bytes 8i to 8i + 7 of the byte order above, little-endian. N and EPSILON are added with carry modulo 2^512.
- Constants. Pi' (section 6.2), Tau (6.3, the transposition Tau(8i + j) = 8j + i), the 64 rows of A (6.4) and the twelve iteration constants C_1 to C_12 (6.5) are typed in from RFC 6986. The RFC gives the iteration constants as values, with no formula, so they are not derived; the unit test `streebog_256_round_constants_are_the_rfc_values` compares each typed word array with the RFC's 128-hex-digit strings, copied separately. Another unit test checks that Pi' is a permutation and spot-checks A.
- LPS. S, P and L are combined into eight tables of 256 `u64` built at compile time by a `const fn` from Pi' and A: `LPS_TABLES[b][x]` = l(Pi'(x) << 8b), and output word w of LPS is the XOR over b of `LPS_TABLES[b][byte 8b + w]`. The unit test `streebog_256_lps_tables_equal_s_p_l` checks the tables against S, then P with the RFC's Tau, then l as the RFC's bitwise matrix product.
- Blocks. `update` compresses each 64-byte block as soon as it is complete (step 2 runs whenever at least 512 bits remain), with h := g_N(h, m), N := N + 512 and EPSILON := EPSILON + m, and keeps at most 63 bytes. `finalize` pads the rest as 0^(511 - |M|) || 1 || M (step 3.1: the byte after the last message byte is `01`, the rest zero), compresses it, adds the remaining bit count to N, then computes g_0(h, N) and g_0(h, EPSILON), and returns bytes 32 to 63 of the result, words 4 to 7 written little-endian.
- Length. The standard defines N and EPSILON modulo 2^512 and allows messages of fewer than 2^512 bits; a stream that a `u64` byte count can describe has fewer than 2^67 bits, so no counter can overflow in a way the standard leaves undefined. `update` returns `()` and `Hasher::update` always returns `Ok(())`.

Size. The state is three 64-byte vectors, a 64-byte block and its fill count, about 260 bytes, and stays inline in `State`; `size_of::<Hasher>()` stays 368 bytes on 64-bit targets with every feature. No parameter, no parallel path and no accelerated back end: `Algorithm::Streebog256.parameters()` is empty and `supports_parallel()` and `accelerated()` are false.

**Command line.** The name is `streebog-256` with the aliases `streebog256` and `gost12-256` (after rhash's `--gost12-256` option; the OpenSSL GOST engine calls it `md_gost12_256`). `hasher list` shows it as 256 bits, class `cryptographic`. No tool on the development machine computes it: OpenSSL 4.1.0 has no GOST provider or engine installed, Python's `hashlib` has no `streebog256`, and rhash and `gost12sum` are not installed.

## Verification

Run `cargo test --workspace --locked`, or for this algorithm only:

```sh
cargo test --locked -p hasher-lib streebog::
cargo test --locked -p hasher-lib --test conformance streebog_256_
cargo test --locked -p hasher-lib --test public_streebog-256
cargo test --locked -p hasher-cli --test cli streebog_256_
cargo test --locked -p hasher-lib --no-default-features --features streebog-256
```

Public test material. RFC 6986 section 10 gives two examples, M1 (63 bytes) and M2 (72 bytes), each for both hash-code lengths, with intermediate values; the GOST R 34.11-2012 standard's appendix has the same examples. There is no NIST-style validation suite. The Linux kernel's `crypto/testmgr.h` has `streebog256` templates, but the kernel is GPL-2.0, so they are not vendored and were not used. The OpenSSL GOST engine's tests were not looked up.

- Used: both RFC examples for both lengths, in the unit test `streebog_256_rfc6986_examples_for_both_lengths`, which writes the RFC's hexadecimal for messages and hash codes and reverses their bytes, and asserts that M1 is the ASCII string above; the 512-bit results check the shared procedure with the other IV and no truncation. The 256-bit values also run through the public API in `crates/hasher/tests/conformance.rs`.

Generated reference set, read by `crates/hasher/tests/public_streebog-256.rs` through `include_str!`:

- [`tests/vectors/streebog-256/reference-lengths.tsv`](../tests/vectors/streebog-256/reference-lengths.tsv): the hash code of every prefix length 0 to 4,160 of the pattern input where byte `i` is `i % 251`, 4,161 lines after a `#` header, from Bouncy Castle 1.80.2 `GOST3411_2012_256Digest` (an implementation independent of this project, which reproduces both fixed points above) through the project-written driver `Streebog256Reference.java`, under Java 25.0.4.1, on 2026-11-27. Every line was also printed identically by `streebog_reference.py`, a project-written plain-Python transcription of RFC 6986 sections 6 to 9 that computes S, P and L literally rather than through tables, and reproduces the RFC's examples for both lengths. `streebog_256_reference_lengths_match_an_independent_implementation` checks each through `hash_bytes`, one update, a split at half the length, and 1-, 63- and 64-byte updates. SHA-256: `3473dca3fd076730f0d538e4ff071de22b937df54e9330d6d224a78e475ea6e2`.

Outside cross-check, done once by hand on 2026-11-27: RHash v1.4.5 (`rhash --gost12-256`, the Debian `rhash` package, run in a Linux container) printed the same value as every one of the 4,161 lines of `reference-lengths.tsv`, which also confirms the byte order described above against a third implementation. No test re-runs that comparison.

Conformance tests. The `streebog_256_` tests in `crates/hasher/tests/conformance.rs` check the empty input, M1, M2, `abc`, one million `a` bytes, the pattern input at 63, 64, 65, 127, 128, 129 and 1,000,000 bytes and 64 bytes `FF` through `hash_bytes`, one update, a split at half the length and 1-, 63-, 64- and 65-byte updates (larger ones for the long inputs), and every two-way split of the inputs up to 129 bytes; that no parameter is accepted and `Execution::simd` changes nothing; that `update` never fails; and both edges of the two-stage reader buffer. Their values are Bouncy Castle's, each equal to the script's, and M1 and M2 are RFC values. [`tests/vectors/streebog-256/cases.tsv`](../tests/vectors/streebog-256/cases.tsv) is a reference copy; no test reads it. The CLI tests in `crates/hasher-cli/tests/cli.rs` (prefix `streebog_256_`) cover the three names, a 3,000,001-byte file whose digest equals Bouncy Castle's, `check`, `--expect`, usage errors for parameters, the `hasher list` row, `algorithms streebog-256`, identical output for every `--jobs` count, and the `hasher benchmark -a streebog-256` row.
