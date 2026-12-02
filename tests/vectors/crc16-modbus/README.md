# CRC-16/MODBUS test vectors

- `cases.tsv`: the CRC RevEng catalogue check value for `123456789`, the empty input, four strings and one Modbus RTU request; every value reproduced with Perl's `Digest::CRC` and with `bitwise-reference.py`.
- `reference-lengths.tsv`: every prefix length 0 to 4,160 of the project-owned input `i % 251`, generated with Perl `Digest::CRC` 0.22 (macOS system Perl 5.34) and cross-checked line by line with `bitwise-reference.py`; see its header.
- `bitwise-reference.py`: the project-written cross-check, a bitwise CRC-16/MODBUS written from the catalogue parameters; `python3 -I bitwise-reference.py` prints the reference-length lines. It is not third-party code and is not run by any test.

Nothing here is copied from a third-party test suite: the catalogue publishes parameters and a check value, not a vector file, and the Modbus over Serial Line specification could not be downloaded (see `docs/crc16-modbus.md`).
