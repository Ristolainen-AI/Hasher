# CityHash64 test results

**Summary:** 72 passed, 0 failed, 1 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `417cb17`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features cityhash64
cargo test --locked -p hasher-cli --test cli cityhash64_
```

`cargo test --locked -p hasher-lib --no-default-features --features cityhash64` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 30 passed, 0 failed, 0 ignored.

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
| `city::tests::city_helpers_empty_input_is_k2` | ok |
| `city::tests::city_helpers_weak_hash_rotates_right` | ok |
| `city::tests::cityhash64_hash_len16_is_hash128to64` | ok |
| `cityhash64::tests::cityhash64_empty_input_is_k2` | ok |
| `cityhash64::tests::cityhash64_input_max_is_four_gibibytes` | ok |
| `cityhash64::tests::cityhash64_seed0_is_applied_in_finalize` | ok |
| `cityhash64::tests::cityhash64_seed_is_applied_in_finalize` | ok |
| `cityhash64::tests::cityhash64_state_hashes_the_concatenated_updates` | ok |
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

Target `tests/conformance.rs`: 19 passed, 0 failed, 1 ignored.

| Test | Result |
| --- | --- |
| `cityhash64_large_input_splits_chunks_and_readers` | ok |
| `cityhash64_multi_megabyte_input` | ok |
| `cityhash64_named_values` | ok |
| `cityhash64_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `cityhash64_rejects_input_over_four_gibibytes` | ignored |
| `cityhash64_seed0_k2_is_the_one_seed_digest` | ok |
| `cityhash64_seed0_needs_the_seed` | ok |
| `cityhash64_seeded_named_values` | ok |
| `cityhash64_seeded_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `cityhash64_takes_a_seed_and_has_no_back_end` | ok |
| `cityhash64_two_seed_named_values` | ok |
| `cityhash64_two_seed_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `cityhash64_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_cityhash64.rs`: 3 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `cityhash64_city_test_table` | ok |
| `cityhash64_digest_reader_matches_update_and_finalize` | ok |
| `cityhash64_reference_lengths_match_the_kotlin_port` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 15 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `cityhash64_algorithms_describes_the_seed` | ok |
| `cityhash64_benchmark_row` | ok |
| `cityhash64_check_verifies_hash_output` | ok |
| `cityhash64_hash_and_check_are_identical_for_every_job_count` | ok |
| `cityhash64_hashes_files_and_stdin` | ok |
| `cityhash64_key_or_output_length_is_a_usage_error` | ok |
| `cityhash64_large_file_matches_the_kotlin_port` | ok |
| `cityhash64_one_large_file_is_identical_for_every_job_count` | ok |
| `cityhash64_other_city_names_are_not_aliases` | ok |
| `cityhash64_seed0_check_and_expect` | ok |
| `cityhash64_seed0_selects_cityhash64_with_seeds` | ok |
| `cityhash64_seed0_with_another_algorithm_is_a_usage_error` | ok |
| `cityhash64_seed0_without_seed_is_a_usage_error` | ok |
| `cityhash64_seed_selects_cityhash64_with_seed` | ok |
| `cityhash64_seeded_check_and_expect` | ok |

## Test material

- [`tests/vectors/cityhash64/CityHash64Reference.java`](../../tests/vectors/cityhash64/CityHash64Reference.java)
- [`tests/vectors/cityhash64/LICENSE-cityhash`](../../tests/vectors/cityhash64/LICENSE-cityhash)
- [`tests/vectors/cityhash64/README.md`](../../tests/vectors/cityhash64/README.md)
- [`tests/vectors/cityhash64/cases.tsv`](../../tests/vectors/cityhash64/cases.tsv): 14 data lines
- [`tests/vectors/cityhash64/city-test.tsv`](../../tests/vectors/cityhash64/city-test.tsv): 300 data lines
- [`tests/vectors/cityhash64/reference-lengths.tsv`](../../tests/vectors/cityhash64/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/cityhash64.md](../cityhash64.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
