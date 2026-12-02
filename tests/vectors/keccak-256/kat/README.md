# Keccak team known-answer tests for Keccak-256

`ShortMsgKAT_256.txt` and `LongMsgKAT_256.txt` are the known-answer tests for the 256-bit output of Keccak (Keccak[r = 1088, c = 512]) from the Keccak team's SHA-3 submission package.

- Source: <https://keccak.team/obsolete/KeccakKAT-3.zip>, linked from the [Keccak team archives page](https://keccak.team/archives.html) under "Known-answer and Monte Carlo test results", "As of round 3 of the SHA-3 competition".
- Package: `KeccakKAT-3.zip`, the round 3 known-answer test results (version 3; the files inside are dated 14 January 2011). Archive SHA-256 `af92d22d23527a0d168a6bbe70b28c840a43bba5bcea828a6d9a5e7ad79378ce`, 16,946,525 bytes.
- Retrieved: 2026-11-25.
- Unmodified: both files are byte-for-byte copies of `KeccakKAT/ShortMsgKAT_256.txt` and `KeccakKAT/LongMsgKAT_256.txt` in the archive. They use LF line endings and contain UTF-8 text (the submitter names in the header). `.gitattributes` marks them `-text` so that git does not convert their line endings.

| File | Bytes | SHA-256 | Records | `Len` a multiple of 8 (run) | Other `Len` (skipped) |
| --- | ---: | --- | ---: | ---: | ---: |
| `ShortMsgKAT_256.txt` | 707,143 | `741862f92342010311504202d7b304955fa28aa03a752633a5e83f971f014851` | 2,048 | 256 | 1,792 |
| `LongMsgKAT_256.txt` | 2,377,205 | `9283c15fcf69f3d46d05309d098277d29bf0aeb072ee0466d81d9f6e432abe72` | 513 | 65 | 448 |

Each record is `Len = <bits>`, `Msg = <hex>` and `MD = <hex>`. `Len = 0` is written with `Msg = 00` and stands for the empty message. `ShortMsgKAT_256.txt` covers every length from 0 to 2,047 bits, and `LongMsgKAT_256.txt` lengths from 2,048 to 34,304 bits. The `Hasher` API takes whole bytes, so `crates/hasher/tests/public_keccak-256.rs` runs only the records whose `Len` is a multiple of 8 and asserts the counts above.

## Licence

No licence statement accompanies the archive or these files, and the archives page states none. The Keccak team's reference source code carries a CC0 waiver; for example, the C source files in `KeccakReferenceAndOptimized-3.2.zip` (from the same archives page) say:

> To the extent possible under law, the implementer has waived all copyright and related or neighboring rights to the source code in this file. http://creativecommons.org/publicdomain/zero/1.0/

That waiver names source code only and does not cover these files. They are reproduced here as known-answer data, on the repository owner's decision that hash outputs are facts and free to copy.
