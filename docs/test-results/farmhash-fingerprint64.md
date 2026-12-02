# FarmHash Fingerprint64 test results

**Summary:** 47 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `417cb17`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features farmhash-fingerprint64
cargo test --locked -p hasher-cli --test cli farmhash_fingerprint64_
```

`cargo test --locked -p hasher-lib --no-default-features --features farmhash-fingerprint64` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 15 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `city::tests::city_helpers_empty_input_is_k2` | ok |
| `city::tests::city_helpers_weak_hash_rotates_right` | ok |
| `farmhash::tests::farmhash_fingerprint64_empty_input_is_k2` | ok |
| `farmhash::tests::farmhash_fingerprint64_streaming_matches_the_whole_input_form` | ok |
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

Target `tests/conformance.rs`: 14 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `farmhash_fingerprint64_chunk_multiples_and_three_way_splits` | ok |
| `farmhash_fingerprint64_large_input_splits_chunks_and_readers` | ok |
| `farmhash_fingerprint64_multi_megabyte_input` | ok |
| `farmhash_fingerprint64_named_values` | ok |
| `farmhash_fingerprint64_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `farmhash_fingerprint64_takes_no_parameter_and_has_no_back_end` | ok |
| `farmhash_fingerprint64_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_farmhash-fingerprint64.rs`: 4 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `farmhash_fingerprint64_bigquery_farm_fingerprint_examples` | ok |
| `farmhash_fingerprint64_digest_reader_matches_update_and_finalize` | ok |
| `farmhash_fingerprint64_farmhashna_self_test_table` | ok |
| `farmhash_fingerprint64_reference_lengths_match_guava_and_hash4j` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 9 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `farmhash_fingerprint64_algorithms_describes_a_plain_algorithm` | ok |
| `farmhash_fingerprint64_benchmark_row` | ok |
| `farmhash_fingerprint64_check_verifies_hash_output` | ok |
| `farmhash_fingerprint64_hash_and_check_are_identical_for_every_job_count` | ok |
| `farmhash_fingerprint64_hashes_files_and_stdin` | ok |
| `farmhash_fingerprint64_large_file_matches_guava_and_hash4j` | ok |
| `farmhash_fingerprint64_one_large_file_is_identical_for_every_job_count` | ok |
| `farmhash_fingerprint64_other_farmhash_names_are_not_aliases` | ok |
| `farmhash_fingerprint64_with_a_parameter_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/farmhash-fingerprint64/FarmHashFingerprint64Reference.java`](../../tests/vectors/farmhash-fingerprint64/FarmHashFingerprint64Reference.java)
- [`tests/vectors/farmhash-fingerprint64/LICENSE-farmhash`](../../tests/vectors/farmhash-fingerprint64/LICENSE-farmhash)
- [`tests/vectors/farmhash-fingerprint64/README.md`](../../tests/vectors/farmhash-fingerprint64/README.md)
- [`tests/vectors/farmhash-fingerprint64/cases.tsv`](../../tests/vectors/farmhash-fingerprint64/cases.tsv): 19 data lines
- [`tests/vectors/farmhash-fingerprint64/farmhash-test.tsv`](../../tests/vectors/farmhash-fingerprint64/farmhash-test.tsv): 362 data lines
- [`tests/vectors/farmhash-fingerprint64/reference-lengths.tsv`](../../tests/vectors/farmhash-fingerprint64/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/farmhash-fingerprint64.md](../farmhash-fingerprint64.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
