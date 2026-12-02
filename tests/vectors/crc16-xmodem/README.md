# CRC-16/XMODEM test vectors

- `cases.tsv`: the CRC RevEng catalogue check value for `123456789`, the two codewords the catalogue entry quotes from Numerical Recipes in C (2nd ed., p.898), the empty input and four strings; every value reproduced with Python's `binascii.crc_hqx` and Perl's `Digest::CRC`.
- `reference-lengths.tsv`: every prefix length 0 to 4,160 of the project-owned input `i % 251`, generated with Python 3.14.8 `binascii.crc_hqx(prefix, 0)` and cross-checked line by line with Perl `Digest::CRC` 0.22; see its header.

Nothing here is copied from a third-party test suite: the catalogue publishes parameters, a check value and codewords, not a vector file.
