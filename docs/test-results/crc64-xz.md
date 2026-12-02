# CRC-64/XZ test results

**Summary:** 70 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features crc64-xz
cargo test --locked -p hasher-cli --test cli crc64_xz_
```

`cargo test --locked -p hasher-lib --no-default-features --features crc64-xz` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 39 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc64_xz::tests::catalogue_check_value_through_both_implementations` | ok |
| `crc64_xz::tests::combine_equals_sequential_update` | ok |
| `crc64_xz::tests::every_table_entry_equals_the_bitwise_computation` | ok |
| `crc64_xz::tests::reference_lengths_through_both_implementations` | ok |
| `crc64_xz::tests::reflected_polynomial_is_the_bit_reversed_normal_form` | ok |
| `crc64_xz::tests::table_update_equals_the_bitwise_loop` | ok |
| `segment::tests::a_sink_error_stops_the_engine` | ok |
| `segment::tests::a_sink_panic_with_segments_in_flight_propagates_without_a_hang - should panic` | ok |
| `segment::tests::a_worker_panic_propagates_without_a_hang - should panic` | ok |
| `segment::tests::an_overflowing_segment_offset_is_invalid_data` | ok |
| `segment::tests::in_flight_segments_and_buffers_stay_bounded` | ok |
| `segment::tests::no_thread_is_spawned_until_a_segment_is_dispatched` | ok |
| `segment::tests::out_of_order_completion_is_merged_in_input_order` | ok |
| `segment::tests::pieces_arrive_in_order_and_the_last_segment_is_never_dispatched` | ok |
| `segment::tests::the_first_eof_ends_the_stream_on_every_path` | ok |
| `segment::tests::without_workers_everything_is_bytes` | ok |
| `tests::all_lists_exactly_the_enabled_algorithms_in_order` | ok |
| `tests::constant_time_eq_matches_slice_equality` | ok |
| `tests::default_execution_selects_the_portable_code` | ok |
| `tests::digest_reader_switches_to_the_heap_buffer_after_the_stack_buffer` | ok |
| `tests::names_are_unique_and_round_trip_through_all` | ok |
| `tests::only_the_back_ends_of_this_architecture_can_be_accelerated` | ok |
| `tests::parallel::algorithms_without_parallel_support_read_sequentially` | ok |
| `tests::parallel::combining_digests_match_for_awkward_reads_and_prior_updates` | ok |
| `tests::parallel::combining_digests_match_for_every_segment_threshold_and_thread_count` | ok |
| `tests::parallel::combining_digests_match_on_a_random_200_kib_input` | ok |
| `tests::parallel::combining_reads_errors_and_spawns_like_blake3` | ok |
| `tests::parallel::combining_reference_lengths_through_small_segments` | ok |
| `tests::parallel::crc64_xz_simd_partials_match_the_portable_digest` | ok |
| `tests::parallel::digests_match_with_the_threshold_past_the_stack_buffer` | ok |
| `tests::parallel::only_accelerated_crcs_hash_the_prefix_as_it_arrives` | ok |
| `tests::parallel::prefixed_reads_the_chunks_then_the_rest` | ok |
| `tests::parallel::read_errors_in_the_buffered_phase_are_returned` | ok |
| `tests::parallel::the_first_eof_ends_the_stream_in_the_buffered_phase` | ok |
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

Target `tests/conformance.rs`: 14 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc64_xz_digest_reader_parallel_matches_hash_bytes` | ok |
| `crc64_xz_empty_input_is_zero_and_check_value_matches_the_catalogue` | ok |
| `crc64_xz_is_not_the_nvme_polynomial` | ok |
| `crc64_xz_large_input_splits_chunks_and_readers` | ok |
| `crc64_xz_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `crc64_xz_strings_cover_all_two_way_splits_and_byte_updates` | ok |
| `crc64_xz_takes_no_parameter_and_has_a_back_end_only_with_simd` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_crc64-xz.rs`: 3 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc64_xz_catalogue_and_xz_values` | ok |
| `crc64_xz_go_golden_table` | ok |
| `crc64_xz_reference_lengths_match_an_independent_implementation` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 9 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc64_xz_algorithms_describes_a_parallel_checksum` | ok |
| `crc64_xz_benchmark_row` | ok |
| `crc64_xz_check_verifies_hash_output` | ok |
| `crc64_xz_differs_from_crc64_nvme` | ok |
| `crc64_xz_hash_and_check_are_identical_for_every_job_count` | ok |
| `crc64_xz_hashes_files_and_stdin` | ok |
| `crc64_xz_one_large_file_is_identical_for_every_job_count` | ok |
| `crc64_xz_simd_output_equals_plain_output` | ok |
| `crc64_xz_with_a_seed_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/crc64-xz/LICENSE-go`](../../tests/vectors/crc64-xz/LICENSE-go)
- [`tests/vectors/crc64-xz/README.md`](../../tests/vectors/crc64-xz/README.md)
- [`tests/vectors/crc64-xz/cases.tsv`](../../tests/vectors/crc64-xz/cases.tsv): 4 data lines
- [`tests/vectors/crc64-xz/go-golden.tsv`](../../tests/vectors/crc64-xz/go-golden.tsv): 32 data lines
- [`tests/vectors/crc64-xz/reference-lengths.tsv`](../../tests/vectors/crc64-xz/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/crc64-xz.md](../crc64-xz.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
