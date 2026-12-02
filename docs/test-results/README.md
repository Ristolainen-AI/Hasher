# Test results

One page per supported algorithm, generated from a local test run by [`scripts/test-results.py`](../../scripts/test-results.py). Each page records its environment and the commands that were run. The pages reflect one run on one machine, not CI.

| Algorithm | Passed | Failed | Ignored | Status | Results |
| --- | ---: | ---: | ---: | --- | --- |
| Adler-32 | 62 | 0 | 0 | passed | [adler32.md](adler32.md) |
| BLAKE2b-512 | 33 | 0 | 0 | passed | [blake2b-512.md](blake2b-512.md) |
| BLAKE2s-256 | 42 | 0 | 0 | passed | [blake2s-256.md](blake2s-256.md) |
| BLAKE2sp | 43 | 0 | 0 | passed | [blake2sp-256.md](blake2sp-256.md) |
| BLAKE3 | 84 | 0 | 0 | passed | [blake3.md](blake3.md) |
| BSD `sum` | 43 | 0 | 0 | passed | [sum-bsd.md](sum-bsd.md) |
| CityHash64 | 62 | 0 | 1 | passed | [cityhash64.md](cityhash64.md) |
| CRC-16/MODBUS | 46 | 0 | 0 | passed | [crc16-modbus.md](crc16-modbus.md) |
| CRC-16/XMODEM | 45 | 0 | 0 | passed | [crc16-xmodem.md](crc16-xmodem.md) |
| CRC-32 (IEEE) | 57 | 0 | 0 | passed | [crc32.md](crc32.md) |
| CRC-32C | 58 | 0 | 0 | passed | [crc32c.md](crc32c.md) |
| CRC-64/NVME | 64 | 0 | 0 | passed | [crc64-nvme.md](crc64-nvme.md) |
| CRC-64/XZ | 69 | 0 | 0 | passed | [crc64-xz.md](crc64-xz.md) |
| FarmHash Fingerprint64 | 46 | 0 | 0 | passed | [farmhash-fingerprint64.md](farmhash-fingerprint64.md) |
| FNV-1a 32 | 42 | 0 | 0 | passed | [fnv1a-32.md](fnv1a-32.md) |
| FNV-1a 64 | 40 | 0 | 0 | passed | [fnv1a-64.md](fnv1a-64.md) |
| KangarooTwelve (KT128) | 49 | 0 | 0 | passed | [kt128.md](kt128.md) |
| Keccak-256 | 36 | 0 | 0 | passed | [keccak-256.md](keccak-256.md) |
| MD4 | 42 | 0 | 0 | passed | [md4.md](md4.md) |
| MD5 | 30 | 0 | 0 | passed | [md5.md](md5.md) |
| MurmurHash2 | 65 | 0 | 1 | passed | [murmur2.md](murmur2.md) |
| MurmurHash3 x64_128 | 49 | 0 | 0 | passed | [murmur3-x64-128.md](murmur3-x64-128.md) |
| MurmurHash3 x86_32 | 48 | 0 | 0 | passed | [murmur3-x86-32.md](murmur3-x86-32.md) |
| POSIX `cksum` CRC | 65 | 0 | 0 | passed | [crc32-cksum.md](crc32-cksum.md) |
| QuickXorHash | 46 | 0 | 0 | passed | [quickxorhash.md](quickxorhash.md) |
| rapidhash V3 | 50 | 0 | 0 | passed | [rapidhash-v3.md](rapidhash-v3.md) |
| RIPEMD-160 | 45 | 0 | 0 | passed | [ripemd160.md](ripemd160.md) |
| SHA-1 | 29 | 0 | 0 | passed | [sha1.md](sha1.md) |
| SHA-224 | 35 | 0 | 0 | passed | [sha224.md](sha224.md) |
| SHA-256 | 66 | 0 | 1 | passed | [sha256.md](sha256.md) |
| SHA-384 | 29 | 0 | 0 | passed | [sha384.md](sha384.md) |
| SHA-512 | 30 | 0 | 0 | passed | [sha512.md](sha512.md) |
| SHA-512/224 | 38 | 0 | 0 | passed | [sha512-224.md](sha512-224.md) |
| SHA-512/256 | 35 | 0 | 0 | passed | [sha512-256.md](sha512-256.md) |
| SHA3-224 | 36 | 0 | 0 | passed | [sha3-224.md](sha3-224.md) |
| SHA3-256 | 37 | 0 | 0 | passed | [sha3-256.md](sha3-256.md) |
| SHA3-384 | 36 | 0 | 0 | passed | [sha3-384.md](sha3-384.md) |
| SHA3-512 | 36 | 0 | 0 | passed | [sha3-512.md](sha3-512.md) |
| SHAKE128 | 49 | 0 | 0 | passed | [shake128.md](shake128.md) |
| SHAKE256 | 54 | 0 | 0 | passed | [shake256.md](shake256.md) |
| SipHash-1-3 | 49 | 0 | 0 | passed | [siphash-1-3.md](siphash-1-3.md) |
| SipHash-2-4 | 49 | 0 | 0 | passed | [siphash-2-4.md](siphash-2-4.md) |
| SM3 | 40 | 0 | 0 | passed | [sm3.md](sm3.md) |
| Streebog-256 | 41 | 0 | 0 | passed | [streebog-256.md](streebog-256.md) |
| System V `sum` | 44 | 0 | 0 | passed | [sum-sysv.md](sum-sysv.md) |
| Whirlpool | 46 | 0 | 1 | passed | [whirlpool.md](whirlpool.md) |
| wyhash | 50 | 0 | 0 | passed | [wyhash.md](wyhash.md) |
| XXH3-128 (XXH128) | 44 | 0 | 0 | passed | [xxh3-128.md](xxh3-128.md) |
| XXH3-64 | 44 | 0 | 0 | passed | [xxh3-64.md](xxh3-64.md) |
| XXH32 | 50 | 0 | 0 | passed | [xxh32.md](xxh32.md) |
| XXH64 | 40 | 0 | 0 | passed | [xxh64.md](xxh64.md) |
