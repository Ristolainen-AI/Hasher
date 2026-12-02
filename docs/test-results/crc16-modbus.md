# CRC-16/MODBUS test results

**Summary:** 47 passed, 0 failed, 0 ignored.

## Environment

- Date (UTC): 2026-12-02
- Git revision: `417cb17`
- Uncommitted changes: yes (uncommitted or untracked changes outside docs/test-results/)
- Compiler: `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- OS and architecture: Darwin 27.2.0, arm64

## Commands

```sh
cargo test --locked -p hasher-lib --no-default-features --features crc16-modbus
cargo test --locked -p hasher-cli --test cli crc16_modbus_
```

`cargo test --locked -p hasher-lib --no-default-features --features crc16-modbus` also ran 50 test targets with no tests (the public suites of other algorithms, which are empty with this feature alone).

## Library unit tests

Target `unittests src/lib.rs`: 17 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc16_modbus::tests::catalogue_check_value_through_both_implementations` | ok |
| `crc16_modbus::tests::every_table_entry_equals_the_bitwise_computation` | ok |
| `crc16_modbus::tests::frame_with_its_crc_low_byte_first_leaves_the_catalogue_residue` | ok |
| `crc16_modbus::tests::reference_lengths_through_both_implementations` | ok |
| `crc16_modbus::tests::reflected_polynomial_is_the_bit_reversed_normal_form` | ok |
| `crc16_modbus::tests::table_update_equals_the_bitwise_loop` | ok |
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

Target `tests/conformance.rs`: 13 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc16_modbus_counts_leading_zeros_and_leaves_a_zero_residue` | ok |
| `crc16_modbus_empty_input_is_the_initial_value_and_check_value_matches_the_catalogue` | ok |
| `crc16_modbus_large_input_splits_chunks_and_readers` | ok |
| `crc16_modbus_reader_crosses_the_stack_and_heap_buffer_edges` | ok |
| `crc16_modbus_strings_cover_all_two_way_splits_and_byte_updates` | ok |
| `crc16_modbus_takes_no_parameter_and_has_no_back_end` | ok |
| `parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake` | ok |
| `params_empty_set_is_accepted_by_every_algorithm` | ok |
| `params_key_is_rejected_by_every_algorithm_without_one` | ok |
| `params_output_length_is_rejected_by_every_algorithm_without_one` | ok |
| `params_seed_is_rejected_by_every_algorithm_without_one` | ok |
| `params_start_empty_and_record_the_seed` | ok |
| `supports_parallel_lists_exactly_the_splittable_algorithms` | ok |

## Public suite

Target `tests/public_crc16-modbus.rs`: 3 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc16_modbus_catalogue_and_reference_values` | ok |
| `crc16_modbus_frame_with_its_crc_low_byte_first_leaves_the_residue` | ok |
| `crc16_modbus_reference_lengths_match_an_independent_implementation` | ok |

## tests/simd.rs

Target `tests/simd.rs`: 1 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `simd_accelerated_is_exactly_the_back_ends_the_cpu_supports` | ok |

## CLI tests

Target `tests/cli.rs`: 9 passed, 0 failed, 0 ignored.

| Test | Result |
| --- | --- |
| `crc16_modbus_algorithms_describes_a_plain_algorithm` | ok |
| `crc16_modbus_benchmark_row` | ok |
| `crc16_modbus_check_verifies_hash_output` | ok |
| `crc16_modbus_hash_and_check_are_identical_for_every_job_count` | ok |
| `crc16_modbus_hashes_files_and_stdin` | ok |
| `crc16_modbus_large_file_matches_an_independent_implementation` | ok |
| `crc16_modbus_one_large_file_is_identical_for_every_job_count` | ok |
| `crc16_modbus_simd_output_equals_plain_output` | ok |
| `crc16_modbus_with_a_parameter_is_a_usage_error` | ok |

## Test material

- [`tests/vectors/crc16-modbus/README.md`](../../tests/vectors/crc16-modbus/README.md)
- [`tests/vectors/crc16-modbus/bitwise-reference.py`](../../tests/vectors/crc16-modbus/bitwise-reference.py)
- [`tests/vectors/crc16-modbus/cases.tsv`](../../tests/vectors/crc16-modbus/cases.tsv): 7 data lines
- [`tests/vectors/crc16-modbus/reference-lengths.tsv`](../../tests/vectors/crc16-modbus/reference-lengths.tsv): 4161 data lines

Where this material comes from, and which tests load it, is recorded in [docs/crc16-modbus.md](../crc16-modbus.md).

---

This page is generated by [`scripts/test-results.py`](../../scripts/test-results.py); do not edit it by hand. It reflects one run on one machine, not CI.
