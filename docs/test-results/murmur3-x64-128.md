# MurmurHash3 x64_128 test results

**Summary:** 50 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features murmur3-x64-128
cargo test --locked -p hasher-cli --test cli murmur3_x64_128_
```

`cargo test --locked -p hasher-lib --no-default-features --features murmur3-x64-128` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 13 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur3::tests::murmur3_x64_128_length_overflow_is_an_error` | ok |
| `murmur3::tests::pending_feeds_whole_blocks_in_order` | ok |
| `tests::all_lists_exactly_the_enabled_algorithms_in_order` | ok |
| `tests::constant_time_eq_matches_slice_equality` | ok |
| `tests::default_execution_selects_the_portable_code` | ok |
| `tests::digest_reader_switches_to_the_heap_buffer_after_the_stack_buffer` | ok |
| `tests::names_are_unique_and_round_trip_through_all` | ok |
| `tests::only_the_back_ends_of_this_architecture_can_be_accelerated` | ok |
| `tests::params_debug_redacts_the_key` | ok |
| `tests::params_equality_compares_every_parameter` | ok |
| `tests::supports_parallel_lists_exactly_the_splittable_algorithms` | ok |
| `tests::update_error_messages` | ok |
| `tests::with_execution_checks_params_like_with_params` | ok |

## Documentation tests

Target `doc-tests hasher`: 4 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crates/hasher/src/lib.rs - (line 10)` | ok |
| `crates/hasher/src/lib.rs - (line 115)` | ok |
| `crates/hasher/src/lib.rs - (line 134)` | ok |
| `crates/hasher/src/lib.rs - (line 150)` | ok |

## Conformance tests

Target `tests/conformance.rs`: 16 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur3_x64_128_is_unrelated_to_x86_32` | ok |
| `murmur3_x64_128_large_input_splits_chunks_and_readers` | ok |
| `murmur3_x64_128_multi_megabyte_input` | ok |
| `murmur3_x64_128_published_values_in_both_forms` | ok |
| `murmur3_x64_128_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `murmur3_x64_128_seed_above_32_bits_is_rejected_not_truncated` | ok |
| `murmur3_x64_128_seeds_1_and_max_cross_every_tail_length` | ok |
| `murmur3_x64_128_takes_only_the_seed_and_has_no_back_end` | ok |
| `murmur3_x64_128_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## tests/public_murmur3_x64_128.rs

Target `tests/public_murmur3_x64_128.rs`: 5 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur3_x64_128_digest_reader_matches_update_and_finalize` | ok |
| `murmur3_x64_128_reference_lengths_match_commons_codec` | ok |
| `murmur3_x64_128_seed_0_equals_the_default` | ok |
| `murmur3_x64_128_seed_9747b28c_reference_lengths_match_commons_codec` | ok |
| `murmur3_x64_128_smhasher_verification_value` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 11 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur3_x64_128_algorithms_describes_the_32_bit_seed` | ok |
| `murmur3_x64_128_benchmark_row` | ok |
| `murmur3_x64_128_check_uses_the_seed` | ok |
| `murmur3_x64_128_hash_and_check_are_identical_for_every_job_count` | ok |
| `murmur3_x64_128_hashes_files_and_stdin` | ok |
| `murmur3_x64_128_is_not_selected_by_an_ambiguous_name` | ok |
| `murmur3_x64_128_one_large_file_is_identical_for_every_job_count` | ok |
| `murmur3_x64_128_seed_0_is_the_default` | ok |
| `murmur3_x64_128_seed_above_32_bits_is_a_usage_error_before_reading_input` | ok |
| `murmur3_x64_128_seed_in_decimal_and_hex` | ok |
| `murmur3_x64_128_with_a_key_or_output_length_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/murmur3-x64-128/Murmur3X64_128Reference.java`](../../tests/vectors/murmur3-x64-128/Murmur3X64_128Reference.java)
- [`tests/vectors/murmur3-x64-128/README.md`](../../tests/vectors/murmur3-x64-128/README.md)
- [`tests/vectors/murmur3-x64-128/cases.tsv`](../../tests/vectors/murmur3-x64-128/cases.tsv): 11 data lines
- [`tests/vectors/murmur3-x64-128/reference-lengths-seed-9747b28c.tsv`](../../tests/vectors/murmur3-x64-128/reference-lengths-seed-9747b28c.tsv): 4161 data lines
- [`tests/vectors/murmur3-x64-128/reference-lengths.tsv`](../../tests/vectors/murmur3-x64-128/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/murmur3-x64-128.md](../murmur3-x64-128.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
