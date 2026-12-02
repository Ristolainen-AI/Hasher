# System V `sum` implementation

**Specification:** POSIX no longer specifies `sum`, so this module follows the GNU coreutils manual, [*`sum`: Print checksum and block counts*](https://www.gnu.org/software/coreutils/manual/html_node/sum-invocation.html), and its source, [`src/sum.c`](https://github.com/coreutils/coreutils/blob/02983e49359bf23421e451bc3b18e58dcd4adf9c/src/sum.c) (`sysv_sum_stream`, revision `02983e49`, 2026-02-28), which implement the historical System V Release 4 `sum` (its default algorithm, without `-r`). The FreeBSD and macOS `cksum(1)` manual gives the same definition as "historic algorithm 2".

This is the 16-bit checksum that GNU `sum -s` and `cksum -a sysv` print, and that FreeBSD and macOS print with `cksum -o 2`. Feature and CLI name `sum-sysv`, aliases `sysv` (the GNU `cksum -a` name) and `sumsysv`, class `checksum`, 16 bits. It is not cryptographic, and it is weak even as a checksum: it is a plain sum, so reordering the bytes of the input never changes it.

**Output format.** The tools print the checksum as a decimal number, followed by the size in 512-byte blocks rounded up. `hasher` prints the same 16-bit number in hexadecimal, as 4 lowercase digits of the big-endian value including leading zeroes: the two bytes GNU `cksum -a sysv --raw` writes. It does not print the block count. For `abc`, `cksum -o 2` prints `294 1` and `hasher hash -a sum-sysv` prints `0126`. To convert, run `printf '%04x\n' 294`.

## Algorithm

With `s` the sum of all input bytes, `r = (s mod 2^16) + ((s mod 2^32) div 2^16)` and the checksum is `(r mod 2^16) + (r div 2^16)`. The first fold is at most `0xffff + 0xffff = 0x1fffe`, so the second is at most `0xfffe + 1` and always fits in 16 bits. A nonzero sum below 2^32 gives a value from 1 to 65,535 congruent to `s` modulo 65,535; the empty input gives `0000`.

**Inputs whose byte sum passes 2^32.** The definition reduces `s` modulo 2^32 before the high half is taken, and both reference implementations keep `s` in a 32-bit variable that wraps: GNU coreutils in an `unsigned int` ("The sum of all the input bytes, modulo (UINT_MAX + 1)"), FreeBSD in a `uint32_t`. This module does the same. So the bits of the sum above 2^32 are discarded, not folded in. GNU and BSD do not differ here: for 20,000,000 bytes of `0xff`, whose sum is 5,100,000,000, the macOS `cksum -o 2` prints 764, which is the fold of the sum modulo 2^32 (805,032,704); folding the full sum would give 765. GNU coreutils was not run here (it is not installed), so the GNU side of that comparison is from its source, which states the modulus in the comment above the variable. The first overflow needs 16,843,010 bytes of `0xff` (16,843,009 bytes sum to exactly 2^32 − 1).

## Implementation

[`crates/hasher/src/sum_sysv.rs`](../crates/hasher/src/sum_sysv.rs) holds `SumSysv` with one field, `sum: u32`. `update` adds every byte with `wrapping_add`, which is the reference's arithmetic modulo 2^32. The state is the sum alone, with no byte counter (the block count belongs to the tools' output, not to the checksum), and the wrap is part of the definition, so there is no length limit: `update` returns `()` and `Hasher::update` always returns `Ok(())`. `finalize` folds twice and returns a `u16`, and `Hasher::finalize` writes it with `to_be_bytes()`. `sum_sysv.rs` is gated on `sum-sysv` alone and shares no code with the BSD `sum` (`sum_bsd.rs`) or another module.

There are no parameters, no accelerated back end (`Algorithm::SumSysv.accelerated()` is false, and `--simd` is accepted and changes nothing) and no parallel path (`supports_parallel()` is false, so `digest_reader_parallel` is `digest_reader`). The sums of segments add modulo 2^32, so a combining path would be simple; `PLAN.md` lists it as a candidate.

## Verification

Run `cargo test --locked -p hasher-lib --no-default-features --features sum-sysv`, or `cargo test --locked -p hasher-lib --test conformance sum_sysv_`, `cargo test --locked -p hasher-lib --test public_sum-sysv`, `cargo test --locked -p hasher-lib sum_sysv::` and `cargo test --locked -p hasher-cli --test cli sum_sysv_`. All tests use the prefix `sum_sysv_`, which no other algorithm's filter in `scripts/test-results.py` selects (the BSD tests use `sum_bsd_`).

**Public test material.** None was found. POSIX dropped `sum`, the GNU manual and the FreeBSD man page give no example values, and no catalogue or validation suite lists this checksum. GNU coreutils' test suite has `sum` cases, but it is GPL-licensed and was not vendored or used. Every reference value was therefore generated with the tools on this machine, from project-owned inputs. GNU coreutils is not installed here (`gsum` and `gcksum` are absent); its source was read, not compiled or run.

- [`tests/vectors/sum-sysv/reference-lengths.tsv`](../tests/vectors/sum-sysv/reference-lengths.tsv) holds every prefix length from 0 to 4,160 of the input where byte `i` is `i % 251`: 4,161 lines of length and 4 hex digits.
- [`tests/vectors/sum-sysv/reference-large.tsv`](../tests/vectors/sum-sysv/reference-large.tsv) holds six multi-megabyte inputs by recipe, with their exact byte sums: 16,843,009 bytes of `0xff` (sum 2^32 − 1), 16,843,010 and 20,000,000 bytes of `0xff` (sums above 2^32), and 3,000,000, 34,230,000 (just below 2^32) and 40,000,000 (above) bytes of the pattern.
- [`tests/vectors/sum-sysv/cases.tsv`](../tests/vectors/sum-sysv/cases.tsv) holds ten named inputs with the tool output they came from.

How the values were generated:
- **Primary source:** the macOS 27.2.1 (build 26B131) `/usr/bin/cksum -o 2`, the FreeBSD `cksum`, run from a Python 3.14 script with each input on stdin (the large ones streamed in 1,028,096-byte blocks). The script converted the decimal first field with `format(value, "04x")` and checked that the second field equals the length in 512-byte blocks, rounded up.
- **Second source:** a Python transcription of the `sysv_sum_stream` formula of GNU coreutils `src/sum.c` (read, not compiled), with the sum reduced modulo 2^32, over the same inputs; every value matched.
- **Third source:** Perl 5.34 `unpack("%32W*", $data) % 65535`, the System V `sum` idiom of `perlfunc`, over every reference length and every large input (the large ones in blocks, with the partial sums added modulo 2^32). Perl's `%32` is the byte sum modulo 2^32; `% 65535` equals the double fold except that it gives 0 where the fold gives 65,535 for a nonzero sum, which the comparison mapped. All 4,167 values matched. Perl's checksum code is independent of this project and of the BSD program.
- **CLI cross-check:** `hasher hash -a sum-sysv` of a 20,000,000-byte file of `0xff` (sum above 2^32) and of a 3 MB random file printed the values `cksum -o 2` printed, converted with `printf '%04x'`.

Which tests load which file:
- `crates/hasher/tests/public_sum-sysv.rs` loads all three files with `include_str!`: the named cases and every reference length through one-shot, half-split and chunked updates with every execution, and the large inputs through one update, a split, 1 MiB + 1 chunks and a short, interrupted reader. `sum_sysv_byte_sum_wraps_modulo_two_to_the_32` checks the 20,000,000-byte case against the wrapped and the full fold.

Other tests:
- **Unit tests** in `sum_sysv.rs`: the fold against the GNU expression in 64-bit arithmetic at the edges and over a spread of 32-bit sums; the wrap of the sum past `u32::MAX`; chunked updates against one update and the wide sum.
- **Conformance tests:** `sum_sysv_empty_input_gives_zero_in_two_bytes`, `sum_sysv_strings_cover_all_two_way_splits_and_byte_updates`, `sum_sysv_ignores_byte_order_and_folds`, `sum_sysv_large_input_splits_chunks_and_readers`, `sum_sysv_takes_no_parameter_and_has_no_back_end` (also `digest_reader_parallel` with 0 to 9 threads) and `sum_sysv_reader_crosses_the_stack_and_heap_buffer_edges`.
- **CLI tests:** files and stdin under all three names, a 3,000,000-byte file against the value `cksum -o 2` printed, `check`, `--expect`, parameters as usage errors, every job count, `--simd`, the `benchmark` row, `algorithms sum-sysv` and the `hasher list` row.
