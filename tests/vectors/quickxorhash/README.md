# QuickXorHash test material

## Upstream

Microsoft's "QuickXorHash Algorithm" code snippet (https://learn.microsoft.com/en-us/onedrive/developer/code-snippets/quickxorhash, read 2026-11-27) gives the C# reference but no test values, and no Microsoft SDK test data was found.

- `rclone-test-vectors.tsv`: all 70 rows of `testVectors` in rclone's `backend/onedrive/quickxorhash/quickxorhash_test.go` ([rclone cd9c861693c874ba446f0b6f6708f0a20ae636fa](https://github.com/rclone/rclone/blob/cd9c861693c874ba446f0b6f6708f0a20ae636fa/backend/onedrive/quickxorhash/quickxorhash_test.go), last changed in `04d49bf0ea201ba56cf861cbf8b25c7442225543`, SHA-256 of the file read `0e5e9620fd28fb51f3c571c99c947702774b3982dbd3f5c74da944cfde80f858`), in order: the size, the input decoded from the table's base64 into hex, the expected value as the table's base64 and as hex. The conversion only decodes base64; every value is rclone's. Every length 0 to 64, then 111, 128, 222, 256 and 333 bytes; there is no larger row. SHA-256 of the TSV: `472c4948d96ec27dd2c416fcc0c749f57342db788d024869f04e8e571632c32d`.
- `LICENSE-rclone`: rclone's `COPYING` at the same commit (MIT, Copyright (C) 2012 Nick Craig-Wood), which covers the table.

## Project-owned files

- `quickxorhash_reference.py`: a project-written Python reference with two formulations, a step-by-step transcription of the C# `HashCore` (three cells, the 32-bit last cell, the per-call shift, a byte split across two cells) and `HashFinal`, and the definition as a 160-bit integer rotation. It is not independent of the Rust implementation's author. `python3 -I quickxorhash_reference.py rclone rclone-test-vectors.tsv` checks both formulations, the C# one also with chunks of 1, 7, 160 and 161 bytes, against all 70 rclone rows; `lengths` prints every prefix length 0 to 4,160 of the pattern input (byte `i` = `i % 251`), asserting at each that the formulations and chunkings agree; `named` prints the named values of `cases.tsv`. Run under Python 3.14.8.
- `reference-lengths.tsv`: the script's `lengths` output, 4,161 `length<TAB>digest` lines after a `#` header, generated on 2026-11-27. Script-only: no independent implementation was available on this machine, so the lines above 333 bytes, where the rclone table stops, still need an outside cross-check. The input and the file are original to this project. SHA-256: `3c1a6cdab50fa0984319dd618daa5f55a00a685d40f54405b6532210d18b295f`.
- `cases.tsv`: the named vectors that the conformance and CLI tests write inline, with their sources and their base64 form. No test reads it.

Both TSV sets are read with `include_str!` by [`crates/hasher/tests/public_quickxorhash.rs`](../../../crates/hasher/tests/public_quickxorhash.rs). Run them with `cargo test --locked -p hasher-lib --test public_quickxorhash`.
