# SipHash-2-4 test results

**Summary:** 50 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features siphash-2-4
cargo test --locked -p hasher-cli --test cli siphash_2_4_
```

`cargo test --locked -p hasher-lib --no-default-features --features siphash-2-4` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 13 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `siphash::tests::appendix_a_intermediate_states` | ok |
| `siphash::tests::initialization_constants_spell_somepseudorandomlygeneratedbytes` | ok |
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

Target `tests/conformance.rs`: 17 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `siphash_2_4_accepts_exactly_the_key` | ok |
| `siphash_2_4_every_key_byte_changes_the_digest` | ok |
| `siphash_2_4_large_input_splits_chunks_and_readers` | ok |
| `siphash_2_4_no_key_is_the_zero_key` | ok |
| `siphash_2_4_paper_example_is_little_endian` | ok |
| `siphash_2_4_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `siphash_2_4_reference_vectors_one_shot` | ok |
| `siphash_2_4_rejects_keys_of_any_other_length` | ok |
| `siphash_2_4_update_never_fails` | ok |
| `siphash_2_4_vectors_cover_all_two_way_splits_and_byte_updates` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_siphash-2-4.rs`: 4 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `siphash_2_4_reference_lengths_match_openssl` | ok |
| `siphash_2_4_reference_lengths_start_with_the_reference_vectors` | ok |
| `siphash_2_4_reference_vectors_sip64` | ok |
| `siphash_2_4_zero_key_reference_lengths_match_openssl` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 11 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `siphash_2_4_algorithms_describes_the_key` | ok |
| `siphash_2_4_check_uses_the_key` | ok |
| `siphash_2_4_expect_with_key` | ok |
| `siphash_2_4_hash_and_check_are_identical_for_every_job_count` | ok |
| `siphash_2_4_hashes_files_and_stdin` | ok |
| `siphash_2_4_key_in_either_case_with_or_without_0x` | ok |
| `siphash_2_4_one_large_file_is_identical_for_every_job_count` | ok |
| `siphash_2_4_rejects_malformed_keys` | ok |
| `siphash_2_4_with_a_seed_is_a_usage_error` | ok |
| `siphash_2_4_wrong_key_length_is_a_usage_error_before_reading_input` | ok |
| `siphash_2_4_zero_key_is_the_default` | ok |

## Test material

- [`tests/vectors/siphash-2-4/cases.tsv`](../../tests/vectors/siphash-2-4/cases.tsv): 16 data lines
- [`tests/vectors/siphash-2-4/reference/README.md`](../../tests/vectors/siphash-2-4/reference/README.md)
- [`tests/vectors/siphash-2-4/reference/vectors.h`](../../tests/vectors/siphash-2-4/reference/vectors.h)
- [`tests/vectors/siphash-2-4/reference-lengths-zero-key.tsv`](../../tests/vectors/siphash-2-4/reference-lengths-zero-key.tsv): 4161 data lines
- [`tests/vectors/siphash-2-4/reference-lengths.tsv`](../../tests/vectors/siphash-2-4/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/siphash-2-4.md](../siphash-2-4.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
