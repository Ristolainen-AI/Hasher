# MurmurHash2 test results

**Summary:** 66 passed, 0 failed, 1 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features murmur2
cargo test --locked -p hasher-cli --test cli murmur2_
```

`cargo test --locked -p hasher-lib --no-default-features --features murmur2` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 27 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `buffered::tests::buffered_accepts_exactly_the_limit_and_rejects_one_more_byte` | ok |
| `buffered::tests::buffered_capacity_never_exceeds_the_limit` | ok |
| `buffered::tests::buffered_capacity_never_exceeds_the_limit_from_a_large_update` | ok |
| `buffered::tests::buffered_effective_limit_is_at_most_isize_max` | ok |
| `buffered::tests::buffered_failed_allocation_is_out_of_memory_and_changes_nothing` | ok |
| `buffered::tests::buffered_failed_doubling_falls_back_to_the_exact_size` | ok |
| `buffered::tests::buffered_keeps_every_update_in_order` | ok |
| `buffered::tests::buffered_limit_above_isize_max_accepts_updates` | ok |
| `buffered::tests::buffered_limit_below_the_length_is_an_error` | ok |
| `buffered::tests::buffered_rejects_one_update_past_the_limit_without_appending` | ok |
| `buffered::tests::buffered_reservation_targets_double_then_fall_back_to_exact` | ok |
| `murmur2::tests::murmur2_empty_input_is_the_final_mix_of_the_seed` | ok |
| `murmur2::tests::murmur2_input_max_is_the_largest_int` | ok |
| `murmur2::tests::murmur2_one_block_is_read_little_endian` | ok |
| `murmur2::tests::murmur2_one_tail_byte_follows_the_reference_switch` | ok |
| `murmur2::tests::murmur2_state_hashes_the_concatenated_updates` | ok |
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

Target `tests/conformance.rs`: 14 passed, 0 failed, 1 ignored.

| Test | Result |
| --- | --- |
| `murmur2_large_input_splits_chunks_and_readers` | ok |
| `murmur2_multi_megabyte_input` | ok |
| `murmur2_named_values_in_both_byte_orders` | ok |
| `murmur2_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `murmur2_rejects_input_over_the_int_range` | ignored |
| `murmur2_seed_above_32_bits_is_rejected_not_truncated` | ok |
| `murmur2_takes_only_the_seed_and_has_no_back_end` | ok |
| `murmur2_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_murmur2.rs`: 7 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur2_digest_reader_matches_update_and_finalize` | ok |
| `murmur2_kafka_checksum_over_lengths_0_to_1000` | ok |
| `murmur2_kafka_seed_reference_lengths_match_commons_codec` | ok |
| `murmur2_kafka_utilstest_values` | ok |
| `murmur2_reference_lengths_match_commons_codec` | ok |
| `murmur2_seed_0_equals_the_default` | ok |
| `murmur2_smhasher_verification_value` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 13 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `murmur2_algorithms_describes_the_32_bit_seed` | ok |
| `murmur2_benchmark_row` | ok |
| `murmur2_check_uses_the_seed` | ok |
| `murmur2_hash_and_check_are_identical_for_every_job_count` | ok |
| `murmur2_hashes_files_and_stdin` | ok |
| `murmur2_large_file_matches_commons_codec` | ok |
| `murmur2_one_large_file_is_identical_for_every_job_count` | ok |
| `murmur2_other_murmur_names_are_not_aliases` | ok |
| `murmur2_prints_the_result_little_endian` | ok |
| `murmur2_seed_0_is_the_default` | ok |
| `murmur2_seed_above_32_bits_is_a_usage_error_before_reading_input` | ok |
| `murmur2_seed_in_decimal_and_hex` | ok |
| `murmur2_with_a_key_or_output_length_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/murmur2/LICENSE-kafka`](../../tests/vectors/murmur2/LICENSE-kafka)
- [`tests/vectors/murmur2/Murmur2Reference.java`](../../tests/vectors/murmur2/Murmur2Reference.java)
- [`tests/vectors/murmur2/NOTICE-kafka`](../../tests/vectors/murmur2/NOTICE-kafka)
- [`tests/vectors/murmur2/README.md`](../../tests/vectors/murmur2/README.md)
- [`tests/vectors/murmur2/cases.tsv`](../../tests/vectors/murmur2/cases.tsv): 16 data lines
- [`tests/vectors/murmur2/kafka-utilstest.tsv`](../../tests/vectors/murmur2/kafka-utilstest.tsv): 6 data lines
- [`tests/vectors/murmur2/reference-lengths-seed-9747b28c.tsv`](../../tests/vectors/murmur2/reference-lengths-seed-9747b28c.tsv): 4161 data lines
- [`tests/vectors/murmur2/reference-lengths.tsv`](../../tests/vectors/murmur2/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/murmur2.md](../murmur2.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
