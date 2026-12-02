# BLAKE2sp-256 implementation

**Specification:** [Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn and Christian Winnerlein, *BLAKE2: simpler, smaller, fast as MD5*, 2013, section 2.10](https://www.blake2.net/blake2.pdf), with the reference implementation [`blake2sp-ref.c`](https://github.com/BLAKE2/BLAKE2/blob/master/ref/blake2sp-ref.c) for the details the paper leaves open

BLAKE2sp is the 8-way parallel mode of BLAKE2s, built on the tree hashing of section 2.10 of the BLAKE2 paper: eight BLAKE2s leaves, each of which hashes every eighth 64-byte block of the input, and one BLAKE2s root, which hashes the eight leaf digests. It is the BLAKE2sp that 7-Zip calculates. Its digest is not a BLAKE2s digest of the message, and RFC 7693 does not define it. Hasher implements the unkeyed function with a 32-byte digest.

## Implementation

`Blake2sp256` in `crates/hasher/src/blake2sp.rs` follows `blake2sp-ref.c` (read for this, not compiled or copied):

- Every node is a BLAKE2s instance whose parameter block (paper section 2.5, Table 2) has digest length 32, key length 0, fanout 8, depth 2, leaf length 0, node offset `i` for leaf `i` and 0 for the root, node depth 0 for the leaves and 1 for the root, inner hash length 32, and no salt or personalization (`blake2sp_init_leaf` and `blake2sp_init_root`). As little-endian words that is `p[0] = 0x02080020`, `p[2]` the node offset and `p[3] = 0x20000000` for a leaf or `0x20010000` for the root; each node starts from the IV XORed with its parameter block.
- The input is dealt in 64-byte blocks round-robin: block `j` goes to leaf `j mod 8`, and a final partial block goes to the next leaf in turn (`blake2sp_update` and `blake2sp_final`). A leaf may receive no input at all; an input shorter than eight blocks leaves the later leaves empty.
- Each leaf is an ordinary BLAKE2s stream over its blocks: a full block is held until the leaf receives more input, because a leaf's last block is compressed with the final flag. Every leaf finalizes, even one that received nothing, which compresses one all-zero block with counter 0, as BLAKE2s does for the empty message. Leaf 7 also sets the last-node flag (`f1`) when it finalizes.
- The root hashes the eight 32-byte leaf digests in leaf order, 256 bytes or four blocks, and its last block carries both the final flag and the last-node flag. Its eight words, little-endian, are the digest.

`update` keeps the leaf that receives the next byte, the block each leaf holds and that leaf's counter; when more than eight blocks of input remain, the current leaf's block is compressed straight from the input, because that leaf is certain to receive another block. `update` returns `UpdateError::InputTooLong` if the total length would pass 2^64 - 1 bytes, without changing the state, as BLAKE2s-256 does; every leaf counter is at most the total.

Shared code. BLAKE2sp needs the BLAKE2s compression function and its parameter-block handling, and those are not duplicated: `crates/hasher/src/blake2s.rs` is compiled under `any(feature = "blake2s-256", feature = "blake2sp-256")`, and its block size `BLOCK`, `initial_state(parameter)` (the IV XORed with an eight-word parameter block) and `compress(state, block, counter, last, last_node)` are shared, while `Blake2s256` and its tests are gated on `blake2s-256`. The last-node flag is the one addition BLAKE2sp needed in `compress`; BLAKE2s-256 passes `false`. The IV (`iv32.rs`) and `SIGMA` (`blake2.rs`) gates gained `blake2sp-256`. `blake2sp.rs` itself is gated on `blake2sp-256` alone, so a `blake2sp-256`-only build has the BLAKE2s core without `Blake2s256`.

The state holds nine BLAKE2s chaining values, eight held blocks and the counters, about 900 bytes, so `State` holds it in a `Box`, as it does BLAKE3, and `size_of::<Hasher>()` stays at most 368 bytes.

The library selects this implementation with `Algorithm::Blake2sp256`, behind the `blake2sp-256` Cargo feature. It takes no parameter. The command-line name is `blake2sp-256`, following `blake2b-512` and `blake2s-256`, with the alias `blake2sp256`; there is no bare `blake2sp`, for the reason given for `blake2s` in [blake2s-256.md](blake2s-256.md). It has no accelerated back end and no parallel path: `Algorithm::supports_parallel()` is false and `digest_reader_parallel` is `digest_reader`. The eight leaves are independent, so they could later run on threads or in SIMD lanes; `PLAN.md` records that.

## Verification

```sh
cargo test --locked -p hasher-lib --test conformance blake2sp256_
cargo test --locked -p hasher-lib --test public_blake2sp-256
cargo test --locked -p hasher-lib blake2sp::
cargo test --locked -p hasher-cli --test cli blake2sp256_
cargo test --locked -p hasher-lib --no-default-features --features blake2sp-256
```

The test-name prefix is `blake2sp256_`, which the `blake2s256_` and `blake2b512_` filters do not select, and which selects none of their tests.

Public test material. The BLAKE2 paper has no BLAKE2sp test vectors, and RFC 7693 does not cover it. The BLAKE2 reference repository publishes known-answer tests for it in `blake2-kat.json` (and the same values in `testvectors/blake2sp-kat.txt`).

- Used: `blake2-kat.json` from commit `ed1974ea83433eba7b2d95c5dcd9ac33cb847913`, unmodified, already vendored in [`tests/vectors/blake2b-512/`](../tests/vectors/blake2b-512/README.md) with its source, licence (CC0 1.0) and checksum; it is not copied again, and nothing was downloaded for BLAKE2sp. `blake2sp256_official_unkeyed_known_answer_tests` in [`crates/hasher/tests/public_blake2sp-256.rs`](../crates/hasher/tests/public_blake2sp-256.rs) runs its 256 unkeyed `blake2sp` records, the prefixes of length 0 to 255 of `00 01 02 ...`, each in one update, split at half its length, and in 1-, 63- and 64-byte chunks.
- Not used: the 256 keyed `blake2sp` records, because Hasher does not implement the keyed mode.
- Limitation: the known-answer inputs are at most 255 bytes, fewer than four blocks, so they exercise the parameter blocks, the round-robin deal over leaves 0 to 3, partial final blocks, the empty leaves 4 to 7, both last-node flags and the root, but never a leaf with two blocks.

Generated reference set. [`tests/vectors/blake2sp-256/reference-lengths.tsv`](../tests/vectors/blake2sp-256/reference-lengths.tsv) holds the digest of every prefix length 0 to 4,160 of the input where byte `i` is `i % 251`, so every leaf receives up to nine blocks and the round-robin deal wraps around eight times. **Its digests are those 7-Zip 25.01 printed for these inputs**: on 2026-11-27, 7-Zip 25.01 (arm64, the Debian `7zip` package, run by hand in a Linux container) was run as `7z h -scrcBLAKE2sp <dir>` over a directory of 4,161 files, each holding one prefix length 0 to 4,160 of the pattern, and every digest it printed equals the line for that length. 7-Zip is an implementation independent of this project, so the set checks the tree layout, the round-robin wrap-around and the last-node flags beyond the 255 bytes of the known-answer tests. No test re-runs 7-Zip, and 7-Zip is not installed on this machine. `blake2sp256_reference_lengths_match_7zip` checks each length with one update, a split and 37-, 64- and 512-byte chunks.

Cross-check. [`blake2sp-reference.py`](../tests/vectors/blake2sp-256/blake2sp-reference.py), a short **project-written** script that deals the blocks to eight leaves and composes leaves and root with Python 3.14.8 `hashlib.blake2s` (CPython's built-in `_blake2`), which takes the tree parameters `fanout`, `depth`, `leaf_size`, `node_offset`, `node_depth`, `inner_size` and `last_node`, reproduces every one of the 4,161 lines (it first generated the set, before 7-Zip was run; re-run on 2026-11-27 with zero differences). It checks the BLAKE2s compression and the parameter blocks against CPython, but its tree layout is the project's own reading of `blake2sp-ref.c`, the same reading as `blake2sp.rs`, so on that point it is not independent; 7-Zip is. The script also reproduces all 256 unkeyed known-answer records.

No BLAKE2sp implementation is installed on this machine: `b2sum` and `7z` are absent, OpenSSL 4.1.0 offers BLAKE2s-256 and BLAKE2b-512 but no tree mode, and there is no Perl or Python BLAKE2sp module. The CLI test's 3,000,000-byte pattern file is therefore pinned to the composition script; in the same container run 7-Zip also gave the same digests as `hasher hash -a blake2sp-256` for an empty file and 513-byte, 1,000-byte and 3,000,000-byte random files, but not for that pattern file.

Conformance tests. The `blake2sp256_` tests in `crates/hasher/tests/conformance.rs` check the empty message (also known-answer case 0), `abc`, one million `a` and the pattern input of 63, 64, 65, 255, 256, 257, 511, 512, 513, 1,023, 1,024 and 1,025 bytes, around one block, the fifth leaf, one block per leaf and two blocks per leaf, with the values written inline (the same values are in [`tests/vectors/blake2sp-256/cases.tsv`](../tests/vectors/blake2sp-256/cases.tsv), which no test reads). They try every two-way split and byte-at-a-time updates, feed whole-block inputs block by block with empty updates so that no leaf finalizes early, split a 65,600-byte input around the blocks, the eight-block round and the 32 KiB reader buffer, read it through short readers and `digest_reader_parallel`, and check that the digest differs from BLAKE2s-256. `blake2sp256_reader_crosses_the_stack_and_heap_buffer_edges` reads the pattern input through `digest_reader` on both sides of each edge of the reader buffer.

Unit tests in `blake2sp.rs` check the parameter-block words against the layout of `blake2sp-ref.c`, that blocks are dealt round-robin and each leaf's last full block is held until it receives more input, and that an overflowing length is rejected without changing the state.

The CLI tests `blake2sp256_` in `crates/hasher-cli/tests/cli.rs` hash `abc` and the empty input under both names, check that the bare `blake2sp` is rejected, that the digest differs from BLAKE2s-256, that `check` and `--expect` verify `hash` output, that a parameter is a usage error, that output does not depend on `--jobs` or `--simd`, the 3,000,000-byte file, the benchmark row and `algorithms blake2sp-256`.
