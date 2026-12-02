# SHAKE256 test results

**Summary:** 55 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `fe28fd2`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features shake256
cargo test --locked -p hasher-cli --test cli shake256_
```

`cargo test --locked -p hasher-lib --no-default-features --features shake256` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 15 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `keccak::tests::one_free_byte_pads_to_suffix_or_0x80` | ok |
| `keccak::tests::rho_offsets_follow_algorithm_2` | ok |
| `keccak::tests::round_constants_follow_algorithm_6` | ok |
| `keccak::tests::squeeze_permutes_between_blocks` | ok |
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
| `shake256_accepts_exactly_the_output_length` | ok |
| `shake256_default_length_is_64_bytes` | ok |
| `shake256_empty_input_at_many_output_lengths` | ok |
| `shake256_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `shake256_reference_vectors_with_splits_and_byte_updates` | ok |
| `shake256_rejects_output_lengths_out_of_range` | ok |
| `shake256_shorter_output_is_a_prefix_of_a_longer_one` | ok |
| `shake256_update_never_fails` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_shake256.rs`: 6 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `shake256_long_outputs_match_an_independent_implementation` | ok |
| `shake256_nist_long_messages` | ok |
| `shake256_nist_monte_carlo` | ok |
| `shake256_nist_short_messages` | ok |
| `shake256_nist_variable_output` | ok |
| `shake256_reference_lengths_match_an_independent_implementation` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 14 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `shake256_algorithms_describes_the_variable_length` | ok |
| `shake256_check_expect_needs_the_selected_output_length` | ok |
| `shake256_check_one_byte_line_is_a_wrong_length` | ok |
| `shake256_check_uses_the_length_on_its_own_command_line` | ok |
| `shake256_check_wrong_length_mentions_output_length` | ok |
| `shake256_expect_uses_the_length` | ok |
| `shake256_hash_and_check_are_identical_for_every_job_count` | ok |
| `shake256_hashes_files_and_stdin_at_the_default_length` | ok |
| `shake256_old_length_flag_is_an_unknown_argument` | ok |
| `shake256_one_large_file_is_identical_for_every_job_count` | ok |
| `shake256_output_length_out_of_range_is_a_usage_error_before_reading_input` | ok |
| `shake256_output_length_selects_the_output_length` | ok |
| `shake256_rejects_malformed_lengths` | ok |
| `shake256_with_a_seed_or_key_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/shake256/cases.tsv`](../../tests/vectors/shake256/cases.tsv): 16 data lines
- [`tests/vectors/shake256/nist-cavp/README.md`](../../tests/vectors/shake256/nist-cavp/README.md)
- [`tests/vectors/shake256/nist-cavp/SHAKE256LongMsg.rsp`](../../tests/vectors/shake256/nist-cavp/SHAKE256LongMsg.rsp): 100 `Len =` records
- [`tests/vectors/shake256/nist-cavp/SHAKE256Monte.rsp`](../../tests/vectors/shake256/nist-cavp/SHAKE256Monte.rsp): 100 `COUNT =` records
- [`tests/vectors/shake256/nist-cavp/SHAKE256ShortMsg.rsp`](../../tests/vectors/shake256/nist-cavp/SHAKE256ShortMsg.rsp): 273 `Len =` records
- [`tests/vectors/shake256/nist-cavp/SHAKE256VariableOut.rsp`](../../tests/vectors/shake256/nist-cavp/SHAKE256VariableOut.rsp): 1246 `COUNT =` records
- [`tests/vectors/shake256/reference-lengths.tsv`](../../tests/vectors/shake256/reference-lengths.tsv): 4161 data lines
- [`tests/vectors/shake256/reference-long-outputs.tsv`](../../tests/vectors/shake256/reference-long-outputs.tsv): 3 data lines

Where this material comes from, and which tests load it, is recorded in [docs/shake256.md](../shake256.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
