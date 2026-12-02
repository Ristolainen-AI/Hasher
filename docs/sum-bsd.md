# BSD `sum` implementation

**Specification:** POSIX no longer specifies `sum`, so this module follows the GNU coreutils manual, [*`sum`: Print checksum and block counts*](https://www.gnu.org/software/coreutils/manual/html_node/sum-invocation.html), and its source, [`src/sum.c`](https://github.com/coreutils/coreutils/blob/02983e49359bf23421e451bc3b18e58dcd4adf9c/src/sum.c) (`bsd_sum_stream`, revision `02983e49`, 2026-02-28), which implement the historical 4.3BSD `sum` (the algorithm System V Release 4 `sum -r` also prints). The FreeBSD and macOS `cksum(1)` manual describes the same algorithm as "historic algorithm 1".

This is the 16-bit checksum that GNU `sum` (and `sum -r`) and `cksum -a bsd` print, and that FreeBSD and macOS print with `sum` and `cksum -o 1`. Feature and CLI name `sum-bsd`, aliases `bsd` (the GNU `cksum -a` name) and `sumbsd`, class `checksum`, 16 bits. It is not cryptographic, and it is weak even as a checksum: GNU recommends `cksum` for new uses.

**Output format.** The tools print the checksum as a decimal number, followed by the size in 1,024-byte blocks rounded up (GNU pads the checksum to five digits, `%05d`). `hasher` prints the same 16-bit number in hexadecimal, as 4 lowercase digits of the big-endian value including leading zeroes: the two bytes GNU `cksum -a bsd --raw` writes. It does not print the block count. For `abc`, `sum` prints `16556 1` and `hasher hash -a sum-bsd` prints `40ac`. To convert, run `printf '%04x\n' 16556`.

## Algorithm

The checksum starts at zero. For each input byte, it is rotated right by one bit within 16 bits, `(c >> 1) + ((c & 1) << 15)`, then the byte is added and only the low 16 bits are kept. The empty input gives `0000`. Because of the rotation the checksum depends on the byte order (`ab` gives 32914 and `ba` 146), but leading zero bytes do not change a zero checksum.

## Implementation

[`crates/hasher/src/sum_bsd.rs`](../crates/hasher/src/sum_bsd.rs) holds `SumBsd` with one field, `checksum: u16`. `update` computes `checksum.rotate_right(1).wrapping_add(byte)` for each byte, which is the GNU expression in 16-bit arithmetic. The state is the checksum alone, with no byte counter (the block count belongs to the tools' output, not to the checksum), so nothing can overflow: `update` returns `()` and `Hasher::update` always returns `Ok(())`. `finalize` returns the `u16`, and `Hasher::finalize` writes it with `to_be_bytes()`. `sum_bsd.rs` is gated on `sum-bsd` alone and shares no code with the System V `sum` or another module.

There are no parameters, no accelerated back end (`Algorithm::SumBsd.accelerated()` is false, and `--simd` is accepted and changes nothing) and no parallel path (`supports_parallel()` is false, so `digest_reader_parallel` is `digest_reader`).

## Verification

Run `cargo test --locked -p hasher-lib --no-default-features --features sum-bsd`, or `cargo test --locked -p hasher-lib --test conformance sum_bsd_`, `cargo test --locked -p hasher-lib --test public_sum-bsd`, `cargo test --locked -p hasher-lib sum_bsd::` and `cargo test --locked -p hasher-cli --test cli sum_bsd_`. All tests use the prefix `sum_bsd_`, which no other algorithm's filter in `scripts/test-results.py` selects.

**Public test material.** None was found. POSIX dropped `sum`, the GNU manual and the FreeBSD man page give no example values, and no catalogue or validation suite lists this checksum. GNU coreutils' test suite has `sum` cases, but it is GPL-licensed and was not vendored or used. Every reference value was therefore generated with the tools on this machine, from project-owned inputs. GNU coreutils is not installed here (`gsum` and `gcksum` are absent), so no value was produced by GNU's program; its source was read, not compiled or run.

- [`tests/vectors/sum-bsd/reference-lengths.tsv`](../tests/vectors/sum-bsd/reference-lengths.tsv) holds every prefix length from 0 to 4,160 of the input where byte `i` is `i % 251`: 4,161 lines of length and 4 hex digits.
- [`tests/vectors/sum-bsd/reference-large.tsv`](../tests/vectors/sum-bsd/reference-large.tsv) holds six multi-megabyte inputs by recipe: 16,843,009, 16,843,010 and 20,000,000 bytes of `0xff` and 3,000,000, 34,230,000 and 40,000,000 bytes of the pattern, with their exact byte sums, which reach and pass 2^32 (they matter for the System V sum; this checksum only rotates and adds).
- [`tests/vectors/sum-bsd/cases.tsv`](../tests/vectors/sum-bsd/cases.tsv) holds ten named inputs with the tool output they came from.

How the values were generated:
- **Primary source:** the macOS 27.2.1 (build 26B131) `/usr/bin/cksum -o 1`, the FreeBSD `cksum`, run from a Python 3.14 script with each input on stdin (the large ones streamed in 1,028,096-byte blocks); `/usr/bin/sum`, the same program in its `sum` mode, gave the same output for every input. The script converted the decimal first field with `format(value, "04x")` and checked that the second field equals the length in 1,024-byte blocks, rounded up.
- **Second source:** a Python transcription of the `bsd_sum_stream` loop of GNU coreutils `src/sum.c` (read, not compiled), run over the same inputs; every value matched. This checks that the BSD program and the GNU source agree; both the transcription and the generator were written for this project, so it is not a third-party implementation.
- **CLI cross-check:** `hasher hash -a sum-bsd` of a 20,000,000-byte file of `0xff` and of a 3 MB random file printed the values `cksum -o 1` printed, converted with `printf '%04x'`.

Which tests load which file:
- `crates/hasher/tests/public_sum-bsd.rs` loads all three files with `include_str!`: the named cases and every reference length through one-shot, half-split and chunked updates with every execution, and the large inputs through one update, a split, 1 MiB + 1 chunks and a short, interrupted reader.

Other tests:
- **Unit tests** in `sum_bsd.rs`: one step from every 16-bit state with six bytes against the GNU expression in `int` arithmetic; chunked updates of a 10,000-byte input against one update and the reference loop; the empty input and the wrap from `0xffff`.
- **Conformance tests:** `sum_bsd_empty_input_gives_zero_in_two_bytes`, `sum_bsd_strings_cover_all_two_way_splits_and_byte_updates`, `sum_bsd_depends_on_byte_order_and_wraps`, `sum_bsd_large_input_splits_chunks_and_readers`, `sum_bsd_takes_no_parameter_and_has_no_back_end` (also `digest_reader_parallel` with 0 to 9 threads) and `sum_bsd_reader_crosses_the_stack_and_heap_buffer_edges`.
- **CLI tests:** files and stdin under all three names, a 3,000,000-byte file against the value `cksum -o 1` printed, `check`, `--expect`, parameters as usage errors, every job count, `--simd`, the `benchmark` row, `algorithms sum-bsd` and the `hasher list` row.

A 16-bit digest is shorter than any digest before it, so `check` now treats a well-formed line of 4 or more (even) hex digits that has the wrong length for the selected algorithm as a wrong-length line rather than a malformed one (`check.rs:min_plausible_digits`, the shortest digest in the table).
