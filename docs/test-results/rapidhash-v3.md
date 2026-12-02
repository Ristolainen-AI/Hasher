# rapidhash V3 test results

**Summary:** 51 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features rapidhash-v3
cargo test --locked -p hasher-cli --test cli rapidhash_v3_
```

`cargo test --locked -p hasher-lib --no-default-features --features rapidhash-v3` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 14 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `rapidhash::tests::rapidhash_v3_holds_back_a_block_that_ends_the_input` | ok |
| `rapidhash::tests::rapidhash_v3_mum_is_the_full_product` | ok |
| `rapidhash::tests::rapidhash_v3_streaming_matches_the_whole_input_form` | ok |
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

Target `tests/conformance.rs`: 15 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `rapidhash_v3_block_edges_and_three_way_splits` | ok |
| `rapidhash_v3_large_input_splits_chunks_and_readers` | ok |
| `rapidhash_v3_lengths_five_to_seven_are_the_re_released_v3` | ok |
| `rapidhash_v3_multi_megabyte_input` | ok |
| `rapidhash_v3_named_values` | ok |
| `rapidhash_v3_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `rapidhash_v3_takes_a_seed_only_and_has_no_back_end` | ok |
| `rapidhash_v3_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_rapidhash-v3.rs`: 6 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `rapidhash_v3_digest_reader_matches_update_and_finalize` | ok |
| `rapidhash_v3_reference_lengths_in_block_sized_updates` | ok |
| `rapidhash_v3_reference_lengths_seed_zero` | ok |
| `rapidhash_v3_reference_lengths_seeded` | ok |
| `rapidhash_v3_seed_zero_is_the_default` | ok |
| `rapidhash_v3_smhasher_verification_value` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 11 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `rapidhash_v3_algorithms_describes_the_64_bit_seed` | ok |
| `rapidhash_v3_benchmark_row` | ok |
| `rapidhash_v3_check_uses_the_seed` | ok |
| `rapidhash_v3_hash_and_check_are_identical_for_every_job_count` | ok |
| `rapidhash_v3_hashes_files_and_stdin` | ok |
| `rapidhash_v3_large_file_matches_hash4j` | ok |
| `rapidhash_v3_one_large_file_is_identical_for_every_job_count` | ok |
| `rapidhash_v3_seed_0_is_the_default` | ok |
| `rapidhash_v3_seed_in_decimal_and_hex` | ok |
| `rapidhash_v3_unversioned_and_other_variant_names_are_not_aliases` | ok |
| `rapidhash_v3_with_a_key_or_output_length_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/rapidhash-v3/README.md`](../../tests/vectors/rapidhash-v3/README.md)
- [`tests/vectors/rapidhash-v3/RapidhashV3Reference.java`](../../tests/vectors/rapidhash-v3/RapidhashV3Reference.java)
- [`tests/vectors/rapidhash-v3/cases.tsv`](../../tests/vectors/rapidhash-v3/cases.tsv): 24 data lines
- [`tests/vectors/rapidhash-v3/rapidhash_v3_reference.py`](../../tests/vectors/rapidhash-v3/rapidhash_v3_reference.py)
- [`tests/vectors/rapidhash-v3/reference-lengths-seeded.tsv`](../../tests/vectors/rapidhash-v3/reference-lengths-seeded.tsv): 4161 data lines
- [`tests/vectors/rapidhash-v3/reference-lengths.tsv`](../../tests/vectors/rapidhash-v3/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/rapidhash-v3.md](../rapidhash-v3.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
