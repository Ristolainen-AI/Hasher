# BLAKE3 test results

**Summary:** 85 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `417cb17`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features blake3
cargo test --locked -p hasher-cli --test cli blake3_
```

`cargo test --locked -p hasher-lib --no-default-features --features blake3` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 55 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `blake3::tests::a_full_chunk_waits_for_more_input` | ok |
| `blake3::tests::completed_subtrees_merge_by_trailing_zero_bits` | ok |
| `blake3::tests::push_subtree_flushes_a_waiting_full_chunk` | ok |
| `blake3::tests::push_subtree_rejects_an_overflowing_length_without_updating_state` | ok |
| `blake3::tests::pushed_subtrees_reproduce_the_sequential_digest` | ok |
| `blake3::tests::rejects_an_overflowing_length_without_updating_state` | ok |
| `blake3::tests::subtree_cv_of_one_chunk_is_the_chunk_chaining_value` | ok |
| `blake3::tests::the_largest_input_fits_the_chunk_counter_and_the_stack` | ok |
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
| `tests::parallel::a_length_overflow_in_the_engine_is_invalid_data` | ok |
| `tests::parallel::a_length_overflow_on_the_buffered_paths_is_invalid_data` | ok |
| `tests::parallel::a_stream_ending_on_the_first_segment_boundary_spawns_no_thread` | ok |
| `tests::parallel::algorithms_without_parallel_support_read_sequentially` | ok |
| `tests::parallel::blake3_simd_subtrees_match_the_portable_digest` | ok |
| `tests::parallel::combining_digests_match_for_awkward_reads_and_prior_updates` | ok |
| `tests::parallel::combining_digests_match_for_every_segment_threshold_and_thread_count` | ok |
| `tests::parallel::combining_digests_match_on_a_random_200_kib_input` | ok |
| `tests::parallel::combining_reads_errors_and_spawns_like_blake3` | ok |
| `tests::parallel::combining_reference_lengths_through_small_segments` | ok |
| `tests::parallel::digest_matches_for_awkward_reads_and_prior_updates` | ok |
| `tests::parallel::digest_matches_for_every_segment_threshold_and_thread_count` | ok |
| `tests::parallel::digest_matches_on_a_200_kib_input` | ok |
| `tests::parallel::digests_match_with_the_threshold_past_the_stack_buffer` | ok |
| `tests::parallel::huge_thread_counts_are_capped` | ok |
| `tests::parallel::interrupted_reads_are_retried` | ok |
| `tests::parallel::no_thread_is_spawned_below_the_threshold` | ok |
| `tests::parallel::official_vectors_through_small_segments` | ok |
| `tests::parallel::only_accelerated_crcs_hash_the_prefix_as_it_arrives` | ok |
| `tests::parallel::prefixed_reads_the_chunks_then_the_rest` | ok |
| `tests::parallel::read_errors_are_returned_before_and_during_the_engine` | ok |
| `tests::parallel::read_errors_in_the_buffered_phase_are_returned` | ok |
| `tests::parallel::reference_lengths_through_small_segments` | ok |
| `tests::parallel::the_first_eof_ends_the_stream_as_in_digest_reader` | ok |
| `tests::parallel::the_first_eof_ends_the_stream_in_the_buffered_phase` | ok |
| `tests::parallel::zero_or_one_thread_is_digest_reader` | ok |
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
| `blake3_digest_reader_parallel_after_a_prior_update` | ok |
| `blake3_digest_reader_parallel_matches_hash_bytes` | ok |
| `blake3_large_input_splits_chunks_and_readers` | ok |
| `blake3_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `blake3_reference_vectors_one_shot` | ok |
| `blake3_reference_vectors_through_every_execution` | ok |
| `blake3_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_blake3.rs`: 2 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `blake3_official_test_vectors_hash_mode` | ok |
| `blake3_reference_lengths_match_an_independent_implementation` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 9 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `blake3_algorithms_shows_parallel_input_and_simd` | ok |
| `blake3_check_of_a_large_file_passes_for_every_job_count` | ok |
| `blake3_check_verifies_hash_output` | ok |
| `blake3_expect_with_a_large_file_is_identical_for_every_job_count` | ok |
| `blake3_hashes_files_and_stdin` | ok |
| `blake3_large_stdin_is_identical_for_every_job_count` | ok |
| `blake3_one_large_file_is_identical_for_every_job_count` | ok |
| `blake3_simd_output_equals_plain_output` | ok |
| `blake3_two_large_files_and_a_small_one_are_identical_for_every_job_count` | ok |

## Test material

- [`tests/vectors/blake3/README.md`](../../tests/vectors/blake3/README.md)
- [`tests/vectors/blake3/cases.tsv`](../../tests/vectors/blake3/cases.tsv): 23 data lines
- [`tests/vectors/blake3/reference-lengths.tsv`](../../tests/vectors/blake3/reference-lengths.tsv): 4161 data lines
- [`tests/vectors/blake3/test_vectors.json`](../../tests/vectors/blake3/test_vectors.json)

Where this material comes from, and which tests load it, is recorded in [docs/blake3.md](../blake3.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
