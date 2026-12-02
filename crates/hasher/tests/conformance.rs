// Each test runs only when the features for the algorithms it uses are enabled.
#![cfg(any(
    feature = "sha256",
    feature = "sha512",
    feature = "md5",
    feature = "sha1",
    feature = "crc32",
    feature = "crc32c",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "siphash-2-4",
    feature = "siphash-1-3",
    feature = "shake256",
    feature = "crc32-cksum",
    feature = "shake128",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "kt128",
    feature = "streebog-256",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "crc64-xz",
    feature = "whirlpool",
    feature = "sum-bsd",
    feature = "sum-sysv",
    feature = "crc16-xmodem",
    feature = "crc16-modbus",
))]

mod common;

use hasher::{Algorithm, Hasher, hash_bytes};
#[cfg(any(
    feature = "sha256",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "crc64-xz",
    feature = "whirlpool"
))]
use hasher::{Digest, hash_reader};
#[cfg(any(
    feature = "sha256",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "crc64-xz",
    feature = "whirlpool"
))]
use std::io::{self, Read};

#[cfg(feature = "sha256")]
const CASES: &str = include_str!("../../../tests/vectors/sha256/cases.tsv");
#[cfg(feature = "sha256")]
const SHA256: Algorithm = Algorithm::Sha256;
#[cfg(feature = "sha512")]
const SHA512: Algorithm = Algorithm::Sha512;
#[cfg(feature = "md5")]
const MD5: Algorithm = Algorithm::Md5;
#[cfg(feature = "sha1")]
const SHA1: Algorithm = Algorithm::Sha1;

#[cfg(any(
    feature = "sha256",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "whirlpool"
))]
fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "sha256")]
#[derive(Clone)]
struct Vector<'a> {
    name: &'a str,
    input: Vec<u8>,
    hex: &'a str,
    source: &'a str,
}

#[cfg(feature = "sha256")]
impl Vector<'_> {
    fn check(&self, digest: Digest, mode: impl std::fmt::Display) {
        let context = format!("{} ({}) via {mode}", self.name, self.source);
        assert_eq!(digest.algorithm(), SHA256, "{context}");
        assert_eq!(digest.as_bytes().len(), 32, "{context}");
        assert_eq!(digest.as_bytes(), decode_hex(self.hex), "{context}");
        assert_eq!(digest.to_hex(), self.hex, "{context}");
    }
}

#[cfg(feature = "sha256")]
fn vectors() -> impl Iterator<Item = Vector<'static>> {
    CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, recipe, input, hex, source] = fields.as_slice() else {
                panic!("invalid fixture: {line}");
            };
            let input = match *recipe {
                "hex" => decode_hex(input),
                "repeat-a" => vec![b'a'; input.parse().unwrap()],
                "ascending" => (0..input.parse::<usize>().unwrap())
                    .map(|index| index as u8)
                    .collect(),
                recipe => panic!("unknown fixture recipe: {recipe}"),
            };
            Vector {
                name,
                input,
                hex,
                source,
            }
        })
}

#[cfg(any(
    feature = "sha256",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "crc64-xz",
    feature = "whirlpool"
))]
struct ShortReader<'a> {
    remaining: &'a [u8],
    interrupts: usize,
}

#[cfg(any(
    feature = "sha256",
    feature = "sha384",
    feature = "xxh64",
    feature = "blake2b-512",
    feature = "sha3-256",
    feature = "blake3",
    feature = "xxh3-64",
    feature = "xxh3-128",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "sha224",
    feature = "sha3-512",
    feature = "keccak-256",
    feature = "sha512-256",
    feature = "sha512-224",
    feature = "blake2sp-256",
    feature = "murmur2",
    feature = "cityhash64",
    feature = "farmhash-fingerprint64",
    feature = "wyhash",
    feature = "rapidhash-v3",
    feature = "quickxorhash",
    feature = "xxh32",
    feature = "fnv1a-64",
    feature = "fnv1a-32",
    feature = "murmur3-x86-32",
    feature = "murmur3-x64-128",
    feature = "sm3",
    feature = "ripemd160",
    feature = "blake2s-256",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "md4",
    feature = "crc64-xz",
    feature = "whirlpool"
))]
impl Read for ShortReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.interrupts != 0 {
            self.interrupts -= 1;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let limit = buffer.len().min(13);
        self.remaining.read(&mut buffer[..limit])
    }
}

#[cfg(feature = "sha256")]
#[test]
fn sha256_vectors_cover_one_shot_and_short_readers() {
    assert_eq!(vectors().count(), 23);
    for case in vectors() {
        case.check(hash_bytes(SHA256, &case.input).unwrap(), "one-shot");
        let reader = ShortReader {
            remaining: &case.input,
            interrupts: 3,
        };
        case.check(hash_reader(SHA256, reader).unwrap(), "reader");
        for execution in common::executions(SHA256) {
            let mut state = common::hasher_with(SHA256, &execution);
            state.update(&case.input).unwrap();
            case.check(state.finalize(), format_args!("{execution:?}, one update"));
            let reader = ShortReader {
                remaining: &case.input,
                interrupts: 3,
            };
            let digest = common::hasher_with(SHA256, &execution)
                .digest_reader(reader)
                .unwrap();
            case.check(digest, format_args!("{execution:?}, reader"));
        }
    }
}

#[cfg(feature = "sha256")]
#[test]
fn sha256_vectors_cover_all_two_way_splits_of_short_messages() {
    for execution in common::executions(SHA256) {
        for case in vectors().filter(|case| case.input.len() <= 256) {
            for split in 0..=case.input.len() {
                let mut state = common::hasher_with(SHA256, &execution);
                state.update(&case.input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&case.input[split..]).unwrap();
                case.check(
                    state.finalize(),
                    format_args!("{execution:?}, split at {split}"),
                );
            }
        }
    }
}

#[cfg(feature = "sha256")]
#[test]
fn sha256_vectors_cover_byte_updates_and_seeded_partitions() {
    for (case, execution) in vectors().flat_map(|case| {
        common::executions(SHA256)
            .into_iter()
            .map(move |execution| (case.clone(), execution))
    }) {
        let mut state = common::hasher_with(SHA256, &execution);
        for byte in case.input.chunks(1) {
            state.update(byte).unwrap();
        }
        case.check(
            state.finalize(),
            format_args!("{execution:?}, one-byte updates"),
        );

        for seed in [1u32, 0xabcdef01, 0x12345678] {
            let mut stream = seed;
            let mut state = common::hasher_with(SHA256, &execution);
            let mut offsets = vec![0];
            while let Some(&start) = offsets.last().filter(|&&start| start < case.input.len()) {
                stream = stream.wrapping_mul(1664525).wrapping_add(1013904223);
                let end = (start + 1 + ((stream >> 16) as usize % 113)).min(case.input.len());
                state.update(&case.input[start..end]).unwrap();
                offsets.push(end);
            }
            case.check(
                state.finalize(),
                format_args!("{execution:?}, seed {seed:#x}, splits {offsets:?}"),
            );
        }
    }
}

#[cfg(feature = "sha256")]
struct Fault;

#[cfg(feature = "sha256")]
impl Read for Fault {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scripted failure",
        ))
    }
}

#[cfg(feature = "sha256")]
#[test]
fn sha256_reader_preserves_io_errors_before_or_during_input() {
    for prefix in [&b""[..], &b"already hashed"[..]] {
        let error = hash_reader(SHA256, prefix.chain(Fault)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "scripted failure");
    }
}

#[cfg(feature = "sha256")]
#[test]
#[ignore = "large stream, run explicitly in release mode"]
fn sha256_reader_crosses_four_gibibytes() {
    let reader = io::repeat(0).take((1u64 << 32) + 1);
    let digest = hash_reader(SHA256, reader).unwrap();
    // Frozen independently with Python hashlib/OpenSSL, feeding 4096 MiB of zeroes plus one byte.
    assert_eq!(
        digest.to_hex(),
        "fbb82f7b353676bb562eb82157fcf0ea42c36492ca13ee56dbf82c08b6802c5c"
    );
}

#[cfg(feature = "sha512")]
#[test]
fn sha512_published_vectors_and_chunk_boundaries() {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmfghijklmnghijklmno",
            "91452c161291f3c0d68ed9a97d8193dcd8c078ea9f57c9d30f439e8371be1d6f70450b35b96fe798d48ca1803f688dfd97e13c50e95bd5a25c893ae30333c53f",
        ),
    ];
    for (input, expected) in vectors.iter().take(2) {
        let digest = hash_bytes(SHA512, input).unwrap();
        assert_eq!(digest.algorithm(), SHA512);
        assert_eq!(digest.as_bytes().len(), 64);
        assert_eq!(digest.to_hex(), *expected);
    }

    for len in [
        111, 112, 113, 127, 128, 129, 255, 256, 257, 32767, 32768, 32769,
    ] {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let expected = hash_bytes(SHA512, &input).unwrap().to_hex();
        for execution in common::executions(SHA512) {
            let mut state = common::hasher_with(SHA512, &execution);
            for chunk in input.chunks(37) {
                state.update(chunk).unwrap();
            }
            let ours = state.finalize().to_hex();
            assert_eq!(ours, expected, "length {len}, {execution:?}");
            let mut state = common::hasher_with(SHA512, &execution);
            state.update(&input).unwrap();
            let ours = state.finalize().to_hex();
            assert_eq!(ours, expected, "length {len}, {execution:?}, one update");
        }
    }
    for execution in common::executions(SHA512) {
        for (input, expected) in vectors {
            let mut state = common::hasher_with(SHA512, &execution);
            state.update(input).unwrap();
            assert_eq!(state.finalize().to_hex(), *expected, "{execution:?}");
        }
    }
}

/// The digest the system `md5 -q` tool prints for `input`, or `None` when the
/// tool did not run. Under QEMU and Rosetta, spawning a missing program can
/// succeed and the child then exits with status 127 without reading its
/// stdin, so a failed spawn, a broken pipe on stdin, an unsuccessful exit and
/// output that is not 32 lowercase hex digits all count as "did not run".
#[cfg(feature = "md5")]
fn system_md5(input: &[u8]) -> Option<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("md5")
        .arg("-q")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    match written {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return None,
        Err(error) => panic!("writing to md5 -q: {error}"),
    }
    if !output.status.success() {
        return None;
    }
    let digest = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    let is_digest = digest.len() == 32
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    is_digest.then_some(digest)
}

#[cfg(feature = "md5")]
#[test]
fn md5_rfc_vectors_and_padding_boundaries() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
    ];
    for (input, expected) in cases {
        let digest = hash_bytes(MD5, input).unwrap();
        assert_eq!(digest.algorithm(), MD5);
        assert_eq!(digest.as_bytes().len(), 16);
        assert_eq!(digest.to_hex(), *expected);
        for split in 0..=input.len() {
            let mut h = Hasher::new(MD5);
            h.update(&input[..split]).unwrap();
            h.update(&input[split..]).unwrap();
            assert_eq!(h.finalize().to_hex(), *expected);
        }
    }
    for len in [55, 56, 57, 63, 64, 65, 127, 128, 129] {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let result = hash_bytes(MD5, &input).unwrap().to_hex();
        if let Some(expected) = system_md5(&input) {
            assert_eq!(result, expected, "md5 -q, {len} bytes");
        }
    }
}

#[cfg(feature = "sha1")]
#[test]
fn sha1_vectors_padding_and_million_a() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
        (
            b"The quick brown fox jumps over the lazy dog",
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
        ),
    ];
    for (input, expected) in cases {
        let digest = hash_bytes(SHA1, input).unwrap();
        assert_eq!(digest.algorithm(), SHA1);
        assert_eq!(digest.as_bytes().len(), 20);
        assert_eq!(digest.to_hex(), *expected);
        for execution in common::executions(SHA1) {
            for split in 0..=input.len() {
                let mut h = common::hasher_with(SHA1, &execution);
                h.update(&input[..split]).unwrap();
                h.update(&input[split..]).unwrap();
                assert_eq!(h.finalize().to_hex(), *expected, "{execution:?}");
            }
        }
    }
    let million = vec![b'a'; 1_000_000];
    for execution in common::executions(SHA1) {
        let mut h = common::hasher_with(SHA1, &execution);
        h.update(&million).unwrap();
        assert_eq!(
            h.finalize().to_hex(),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
            "{execution:?}"
        );
    }
    let padding_vectors: &[(usize, &str)] = &[
        (55, "8ae2d46729cfe68ff927af5eec9c7d1b66d65ac2"),
        (56, "636e2ec698dac903498e648bd2f3af641d3c88cb"),
        (57, "7cb1330f35244b57437539253304ea78a6b7c443"),
        (63, "6d942da0c4392b123528f2905c713a3ce28364bd"),
        (64, "c6138d514ffa2135bfce0ed0b8fac65669917ec7"),
        (65, "69bd728ad6e13cd76ff19751fde427b00e395746"),
        (127, "89d7312a903f65cd2b3e34a975e55dbea9033353"),
        (128, "e6434bc401f98603d7eda504790c98c67385d535"),
        (129, "3352e41cc30b40ae80108970492b21014049e625"),
    ];
    for &(len, expected) in padding_vectors {
        let data = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        assert_eq!(
            hash_bytes(SHA1, &data).unwrap().to_hex(),
            expected,
            "length {len}"
        );
        for execution in common::executions(SHA1) {
            let mut h = common::hasher_with(SHA1, &execution);
            h.update(&data).unwrap();
            assert_eq!(
                h.finalize().to_hex(),
                expected,
                "length {len}, {execution:?}"
            );
        }
    }
}

#[cfg(feature = "crc32")]
#[test]
fn crc32_ieee_vectors_and_incremental_updates() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "00000000"),
        (b"123456789", "cbf43926"),
        (b"The quick brown fox jumps over the lazy dog", "414fa339"),
        (b"The quick brown fox jumps over the lazy dog.", "519025e9"),
    ];
    for (input, expected) in cases {
        let digest = hash_bytes(Algorithm::Crc32, input).unwrap();
        assert_eq!(digest.as_bytes().len(), 4);
        assert_eq!(digest.to_hex(), *expected);
        for execution in common::executions(Algorithm::Crc32) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(Algorithm::Crc32, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(state.finalize().to_hex(), *expected, "{execution:?}");
            }
        }
    }
    let input = (0..32769).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(Algorithm::Crc32, &input).unwrap();
    for execution in common::executions(Algorithm::Crc32) {
        for split in [1, 54, 55, 56, 57, 63, 64, 65, 127, 128, 129, 32767, 32768] {
            let mut state = common::hasher_with(Algorithm::Crc32, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize(), expected, "split {split}, {execution:?}");
        }
    }
}

#[cfg(feature = "crc32c")]
#[test]
fn crc32c_castagnoli_vectors_and_incremental_updates() {
    let ascending = (0..32u8).collect::<Vec<_>>();
    let descending = (0..32u8).rev().collect::<Vec<_>>();
    let cases: &[(&[u8], &str)] = &[
        (b"", "00000000"),
        (b"123456789", "e3069283"),
        (&[0x00; 32], "8a9136aa"),
        (&[0xff; 32], "62a8ab43"),
        (&ascending, "46dd794e"),
        (&descending, "113fdb5c"),
    ];
    for (input, expected) in cases {
        let digest = hash_bytes(Algorithm::Crc32c, input).unwrap();
        assert_eq!(digest.algorithm(), Algorithm::Crc32c);
        assert_eq!(digest.as_bytes().len(), 4);
        assert_eq!(digest.to_hex(), *expected);
        for execution in common::executions(Algorithm::Crc32c) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(Algorithm::Crc32c, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(state.finalize().to_hex(), *expected, "{execution:?}");
            }
        }
    }
    #[cfg(feature = "crc32")]
    assert_ne!(
        hash_bytes(Algorithm::Crc32c, b"123456789")
            .unwrap()
            .as_bytes(),
        hash_bytes(Algorithm::Crc32, b"123456789")
            .unwrap()
            .as_bytes()
    );
    let input = (0..32769).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(Algorithm::Crc32c, &input).unwrap();
    for execution in common::executions(Algorithm::Crc32c) {
        for split in [1, 54, 55, 56, 57, 63, 64, 65, 127, 128, 129, 32767, 32768] {
            let mut state = common::hasher_with(Algorithm::Crc32c, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize(), expected, "split {split}, {execution:?}");
        }
    }
}

#[cfg(feature = "crc32-cksum")]
const CRC32_CKSUM: Algorithm = Algorithm::Crc32Cksum;

/// Named inputs and the POSIX `cksum` values of them, as printed by the macOS
/// `/usr/bin/cksum` (decimal there, hex here) and confirmed with Perl's
/// Digest::CRC over the data and its length octets.
#[cfg(feature = "crc32-cksum")]
const CRC32_CKSUM_STRINGS: &[(&[u8], &str)] = &[
    (b"", "ffffffff"),
    (b"123456789", "377a6011"),
    (b"a", "48c279fe"),
    (b"abc", "48aa78a2"),
    (b"message digest", "d934b396"),
    (b"The quick brown fox jumps over the lazy dog", "7bab9ce8"),
];

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_empty_input_and_check_string_match_cksum() {
    // `cksum` prints 4294967295 for the empty input and 930766865 for
    // `123456789`; the digest is the same number as 8 big-endian hex digits.
    for (digest, expected, context) in [
        (hash_bytes(CRC32_CKSUM, b"").unwrap(), "ffffffff", "empty"),
        (Hasher::new(CRC32_CKSUM).finalize(), "ffffffff", "no update"),
        (
            hash_bytes(CRC32_CKSUM, b"123456789").unwrap(),
            "377a6011",
            "check",
        ),
    ] {
        assert_eq!(digest.algorithm(), CRC32_CKSUM, "{context}");
        assert_eq!(digest.as_bytes().len(), 4, "{context}");
        assert_eq!(digest.to_hex(), expected, "{context}");
    }
    assert_eq!(0x377a_6011_u32, 930_766_865);
    assert_eq!(0xffff_ffff_u32, 4_294_967_295);
    // The digest has leading zeroes where the value is small: 8 digits always.
    for len in 0..300 {
        let input = common::pattern(len);
        assert_eq!(hash_bytes(CRC32_CKSUM, &input).unwrap().to_hex().len(), 8);
    }
}

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_is_not_another_crc32_variant() {
    let check = hash_bytes(CRC32_CKSUM, b"123456789").unwrap().to_hex();
    // The CRC RevEng catalogue's CRC-32/CKSUM check value, the same CRC
    // without the length octets.
    assert_ne!(check, "765e7680");
    // CRC-32 (IEEE) and CRC-32C of the same input.
    assert_ne!(check, "cbf43926");
    assert_ne!(check, "e3069283");
    #[cfg(feature = "crc32")]
    assert_ne!(
        hash_bytes(Algorithm::Crc32, b"123456789")
            .unwrap()
            .as_bytes(),
        hash_bytes(CRC32_CKSUM, b"123456789").unwrap().as_bytes()
    );
    #[cfg(feature = "crc32c")]
    assert_ne!(
        hash_bytes(Algorithm::Crc32c, b"123456789")
            .unwrap()
            .as_bytes(),
        hash_bytes(CRC32_CKSUM, b"123456789").unwrap().as_bytes()
    );
    // CRC-32 gives zero for the empty input; this checksum gives all ones.
    assert_ne!(hash_bytes(CRC32_CKSUM, b"").unwrap().to_hex(), "00000000");
}

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in CRC32_CKSUM_STRINGS {
        let name = String::from_utf8_lossy(input);
        assert_eq!(
            hash_bytes(CRC32_CKSUM, input).unwrap().to_hex(),
            expected,
            "{name}"
        );
        for split in 0..=input.len() {
            let mut state = Hasher::new(CRC32_CKSUM);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), expected, "{name}, split {split}");
        }
        let mut state = Hasher::new(CRC32_CKSUM);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
            state.update(&[]).unwrap();
        }
        assert_eq!(
            state.finalize().to_hex(),
            expected,
            "{name}, byte at a time"
        );
    }
}

/// The length enters the checksum, so runs of zero bytes of 0 to 255 bytes
/// all differ, although the register over the data stays zero. Because that
/// register starts at zero, leading zero bytes do not change it, and 1 zero
/// byte (data `00`, length octet `01`) and 256 zero bytes (length octets
/// `00 01`) feed the same nonzero bits: both give 4215202376, as the system
/// `cksum` also prints for them.
#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_zero_runs_follow_the_length_octets() {
    let zeros = |len: usize| hash_bytes(CRC32_CKSUM, &vec![0; len]).unwrap().to_hex();
    let mut digests = (0..256).map(zeros).collect::<Vec<_>>();
    digests.sort();
    digests.dedup();
    assert_eq!(digests.len(), 256);
    assert_eq!(zeros(1), "fb3ee248");
    assert_eq!(zeros(256), "fb3ee248");
    assert_eq!(0xfb3e_e248_u32, 4_215_202_376);
}

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_large_input_splits_chunks_and_readers() {
    let input = common::pattern(70_000);
    let expected = hash_bytes(CRC32_CKSUM, &input).unwrap().to_hex();
    for split in [
        1, 7, 8, 9, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536,
        65537,
    ] {
        let mut state = Hasher::new(CRC32_CKSUM);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize().to_hex(), expected, "split {split}");
    }
    for chunk in [1, 3, 8, 13, 255, 4096] {
        let mut state = Hasher::new(CRC32_CKSUM);
        for piece in input.chunks(chunk) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize().to_hex(), expected, "chunks of {chunk}");
    }
    let reader = common::LimitedReader::new(&input, 4097, 3);
    let digest = Hasher::new(CRC32_CKSUM).digest_reader(reader).unwrap();
    assert_eq!(digest.to_hex(), expected, "reader");
}

#[cfg(feature = "crc64-nvme")]
const CRC64_NVME: Algorithm = Algorithm::Crc64Nvme;

#[cfg(feature = "crc64-nvme")]
fn crc64_nvme_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), CRC64_NVME, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Named inputs and their CRC-64/NVME values. The check value is from the CRC
/// RevEng catalogue entry; the strings were computed with the `crc` crate 3.4.0
/// (`CRC_64_NVME`) and `crc64fast-nvme` 1.2.1, which agreed on every one.
#[cfg(feature = "crc64-nvme")]
const CRC64_NVME_STRINGS: &[(&[u8], &str)] = &[
    (b"", "0000000000000000"),
    (b"123456789", "ae8b14860a799888"),
    (b"a", "8c2f8445b4cbfc3c"),
    (b"abc", "05e5cabb3fc1faeb"),
    (b"message digest", "dc4a92ab26fba23f"),
    (
        b"The quick brown fox jumps over the lazy dog",
        "d76c54054954c143",
    ),
];

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_empty_input_is_zero_and_check_value_matches_the_catalogue() {
    crc64_nvme_check(
        hash_bytes(CRC64_NVME, b"").unwrap(),
        "0000000000000000",
        "empty",
    );
    crc64_nvme_check(
        Hasher::new(CRC64_NVME).finalize(),
        "0000000000000000",
        "no update",
    );
    crc64_nvme_check(
        hash_bytes(CRC64_NVME, b"123456789").unwrap(),
        "ae8b14860a799888",
        "check",
    );
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_is_not_the_xz_polynomial() {
    // CRC-64/XZ shares every parameter except the polynomial; its catalogue
    // check value is 0x995dc9bbdf1939fa.
    assert_ne!(
        hash_bytes(CRC64_NVME, b"123456789").unwrap().to_hex(),
        "995dc9bbdf1939fa"
    );
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in CRC64_NVME_STRINGS {
        let name = String::from_utf8_lossy(input);
        crc64_nvme_check(hash_bytes(CRC64_NVME, input).unwrap(), expected, &name);
        for execution in common::executions(CRC64_NVME) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(CRC64_NVME, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                crc64_nvme_check(
                    state.finalize(),
                    expected,
                    &format!("{name}, split {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(CRC64_NVME, &execution);
            for byte in input {
                state.update(std::slice::from_ref(byte)).unwrap();
            }
            state.update(&[]).unwrap();
            crc64_nvme_check(
                state.finalize(),
                expected,
                &format!("{name}, byte at a time, {execution:?}"),
            );
        }
    }
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_large_input_splits_chunks_and_readers() {
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    let input = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(CRC64_NVME, &input).unwrap().to_hex();
    for execution in common::executions(CRC64_NVME) {
        for split in [
            1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 127, 128, 129, 4095, 4096, 4097, 32767, 32768,
            32769, 65535, 65536, 65537,
        ] {
            let mut state = common::hasher_with(CRC64_NVME, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            crc64_nvme_check(
                state.finalize(),
                &expected,
                &format!("split {split}, {execution:?}"),
            );
        }
        let mut state = common::hasher_with(CRC64_NVME, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        crc64_nvme_check(
            state.finalize(),
            &expected,
            &format!("37-byte chunks, {execution:?}"),
        );
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 3,
    };
    crc64_nvme_check(
        hash_reader(CRC64_NVME, reader).unwrap(),
        &expected,
        "short reader",
    );
    crc64_nvme_check(
        hash_reader(CRC64_NVME, &input[..]).unwrap(),
        &expected,
        "slice reader",
    );
    for len in [32767, 32768, 32769] {
        crc64_nvme_check(
            hash_reader(CRC64_NVME, &input[..len]).unwrap(),
            &hash_bytes(CRC64_NVME, &input[..len]).unwrap().to_hex(),
            &format!("reader, length {len}"),
        );
    }
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_short_reader_matches_named_strings() {
    for &(input, expected) in CRC64_NVME_STRINGS {
        let reader = ShortReader {
            remaining: input,
            interrupts: 2,
        };
        crc64_nvme_check(
            hash_reader(CRC64_NVME, reader).unwrap(),
            expected,
            &String::from_utf8_lossy(input),
        );
    }
}

#[cfg(feature = "crc64-xz")]
const CRC64_XZ: Algorithm = Algorithm::Crc64Xz;

#[cfg(feature = "crc64-xz")]
fn crc64_xz_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), CRC64_XZ, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Named inputs and their CRC-64/XZ values. The check value is from the CRC
/// RevEng catalogue entry; `a` and `abc` are in the golden table of Go's
/// `hash/crc64`; every non-empty value was reproduced with XZ Utils 5.8.4
/// (the CRC-64 check field of an `.xz` file).
#[cfg(feature = "crc64-xz")]
const CRC64_XZ_STRINGS: &[(&[u8], &str)] = &[
    (b"", "0000000000000000"),
    (b"123456789", "995dc9bbdf1939fa"),
    (b"a", "330284772e652b05"),
    (b"abc", "2cd8094a1a277627"),
    (b"message digest", "5dbcc956318a9b6f"),
    (
        b"The quick brown fox jumps over the lazy dog",
        "5b5eb8c2e54aa1c4",
    ),
];

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_empty_input_is_zero_and_check_value_matches_the_catalogue() {
    crc64_xz_check(
        hash_bytes(CRC64_XZ, b"").unwrap(),
        "0000000000000000",
        "empty",
    );
    crc64_xz_check(
        Hasher::new(CRC64_XZ).finalize(),
        "0000000000000000",
        "no update",
    );
    crc64_xz_check(
        hash_bytes(CRC64_XZ, b"123456789").unwrap(),
        "995dc9bbdf1939fa",
        "check",
    );
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_is_not_the_nvme_polynomial() {
    // CRC-64/NVME shares every parameter except the polynomial; its catalogue
    // check value is 0xae8b14860a799888.
    assert_ne!(
        hash_bytes(CRC64_XZ, b"123456789").unwrap().to_hex(),
        "ae8b14860a799888"
    );
    #[cfg(feature = "crc64-nvme")]
    for len in [1, 9, 64, 1000] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(CRC64_XZ, &input).unwrap(),
            hash_bytes(CRC64_NVME, &input).unwrap(),
            "length {len}"
        );
    }
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in CRC64_XZ_STRINGS {
        let name = String::from_utf8_lossy(input);
        crc64_xz_check(hash_bytes(CRC64_XZ, input).unwrap(), expected, &name);
        for execution in common::executions(CRC64_XZ) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(CRC64_XZ, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                crc64_xz_check(
                    state.finalize(),
                    expected,
                    &format!("{name}, split {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(CRC64_XZ, &execution);
            for byte in input {
                state.update(std::slice::from_ref(byte)).unwrap();
            }
            state.update(&[]).unwrap();
            crc64_xz_check(
                state.finalize(),
                expected,
                &format!("{name}, byte at a time, {execution:?}"),
            );
        }
    }
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_large_input_splits_chunks_and_readers() {
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    let input = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(CRC64_XZ, &input).unwrap().to_hex();
    for execution in common::executions(CRC64_XZ) {
        for split in [
            1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 127, 128, 129, 4095, 4096, 4097, 32767, 32768,
            32769, 65535, 65536, 65537,
        ] {
            let mut state = common::hasher_with(CRC64_XZ, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            crc64_xz_check(
                state.finalize(),
                &expected,
                &format!("split {split}, {execution:?}"),
            );
        }
        let mut state = common::hasher_with(CRC64_XZ, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        crc64_xz_check(
            state.finalize(),
            &expected,
            &format!("37-byte chunks, {execution:?}"),
        );
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 3,
    };
    crc64_xz_check(
        hash_reader(CRC64_XZ, reader).unwrap(),
        &expected,
        "short reader",
    );
    crc64_xz_check(
        hash_reader(CRC64_XZ, &input[..]).unwrap(),
        &expected,
        "slice reader",
    );
    for len in [32767, 32768, 32769] {
        crc64_xz_check(
            hash_reader(CRC64_XZ, &input[..len]).unwrap(),
            &hash_bytes(CRC64_XZ, &input[..len]).unwrap().to_hex(),
            &format!("reader, length {len}"),
        );
    }
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_takes_no_parameter_and_has_a_back_end_only_with_simd() {
    assert_eq!(CRC64_XZ.name(), "crc64-xz");
    assert_eq!(CRC64_XZ.parameters(), &[]);
    assert!(CRC64_XZ.supports_parallel());
    // The carry-less-multiply back end shared with CRC-64/NVME; `simd.rs`
    // checks exactly where it is usable.
    if !hasher::simd_compiled() {
        assert!(!CRC64_XZ.accelerated());
    }
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(8),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(CRC64_XZ, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: CRC64_XZ,
                parameter
            })
        );
    }
    // `simd` is accepted and gives the same check value.
    let mut state = Hasher::with_execution(
        CRC64_XZ,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"123456789").unwrap();
    crc64_xz_check(state.finalize(), "995dc9bbdf1939fa", "with simd");
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(CRC64_XZ, &hasher::Params::new());
}

#[cfg(feature = "crc64-xz")]
#[test]
fn crc64_xz_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(CRC64_XZ);
}

#[cfg(feature = "adler32")]
const ADLER32: Algorithm = Algorithm::Adler32;

#[cfg(feature = "adler32")]
fn adler32_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), ADLER32, "{context}");
    assert_eq!(digest.as_bytes().len(), 4, "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Named inputs and their Adler-32 values, all computed with Python 3.14.8's
/// `zlib.adler32` (zlib 1.2.12).
#[cfg(feature = "adler32")]
const ADLER32_STRINGS: &[(&[u8], &str)] = &[
    (b"", "00000001"),
    (b"a", "00620062"),
    (b"abc", "024d0127"),
    (b"Wikipedia", "11e60398"),
];

#[cfg(feature = "adler32")]
#[test]
fn adler32_empty_input_is_one() {
    adler32_check(hash_bytes(ADLER32, b"").unwrap(), "00000001", "empty");
    adler32_check(Hasher::new(ADLER32).finalize(), "00000001", "no update");
    let mut state = Hasher::new(ADLER32);
    state.update(&[]).unwrap();
    adler32_check(state.finalize(), "00000001", "empty update");
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in ADLER32_STRINGS {
        let name = String::from_utf8_lossy(input);
        adler32_check(hash_bytes(ADLER32, input).unwrap(), expected, &name);
        for split in 0..=input.len() {
            let mut state = Hasher::new(ADLER32);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            adler32_check(
                state.finalize(),
                expected,
                &format!("{name}, split {split}"),
            );
        }
        let mut state = Hasher::new(ADLER32);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
        }
        adler32_check(
            state.finalize(),
            expected,
            &format!("{name}, byte at a time"),
        );
    }
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_pattern_lengths_around_the_modulus_and_the_deferral_bound() {
    // Byte i is i % 251; values from Python's zlib.adler32 (zlib 1.2.12).
    const CASES: &[(usize, &str)] = &[
        (1, "00010001"),
        (2, "00030002"),
        (255, "24a77a96"),
        (256, "9f417a9a"),
        (5551, "049d8a77"),
        (5552, "8f318a94"),
        (5553, "19f28ab2"),
        (65520, "b792fb34"),
        (65521, "b2defb3d"),
        (65522, "ae34fb47"),
    ];
    let input = (0..65522).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for &(len, expected) in CASES {
        adler32_check(
            hash_bytes(ADLER32, &input[..len]).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_long_runs_stress_the_modulus() {
    // Values from Python's zlib.adler32 (zlib 1.2.12).
    adler32_check(
        hash_bytes(ADLER32, &[0xff; 1_000_000]).unwrap(),
        "3843e1be",
        "1,000,000 bytes of 0xff",
    );
    adler32_check(
        hash_bytes(ADLER32, &[b'a'; 1_000_000]).unwrap(),
        "15d870f9",
        "1,000,000 bytes of 'a'",
    );
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_large_input_splits_chunks_and_readers() {
    let input = vec![0xff; 1_000_000];
    let expected = "3843e1be";
    for split in [1, 5551, 5552, 5553, 65535, 65536] {
        let mut state = Hasher::new(ADLER32);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        adler32_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(ADLER32);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    adler32_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input[..70_000],
        interrupts: 3,
    };
    adler32_check(
        hash_reader(ADLER32, reader).unwrap(),
        // 70,000 bytes of 0xff, from Python's zlib.adler32.
        "2a286e81",
        "short reader",
    );
    adler32_check(
        hash_reader(ADLER32, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_short_reader_matches_named_strings() {
    for &(input, expected) in ADLER32_STRINGS {
        let reader = ShortReader {
            remaining: input,
            interrupts: 2,
        };
        adler32_check(
            hash_reader(ADLER32, reader).unwrap(),
            expected,
            &String::from_utf8_lossy(input),
        );
    }
}

#[cfg(feature = "sha384")]
#[test]
fn sha384_vectors_padding_boundaries_and_splits() {
    const SHA384: Algorithm = Algorithm::Sha384;
    let check = |digest: Digest, expected: &str, context: &str| {
        assert_eq!(digest.algorithm(), SHA384, "{context}");
        assert_eq!(digest.as_bytes().len(), 48, "{context}");
        assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
        assert_eq!(digest.to_hex(), expected, "{context}");
    };
    // FIPS 180-4 / NIST example values.
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            b"abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
    ];
    for (input, expected) in cases {
        check(hash_bytes(SHA384, input).unwrap(), expected, "one-shot");
        for execution in common::executions(SHA384) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA384, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("split at {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA384, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("one-byte updates, {execution:?}"),
            );
        }
    }
    let million = vec![b'a'; 1_000_000];
    for execution in common::executions(SHA384) {
        let mut state = common::hasher_with(SHA384, &execution);
        state.update(&million).unwrap();
        check(
            state.finalize(),
            "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
            &format!("one million 'a', {execution:?}"),
        );
    }

    // Byte i = i % 251. Expected values from Python 3.14.8 hashlib.sha384
    // (OpenSSL 3.5.9), cross-checked with shasum 6.02 -a 384.
    let padding_vectors: &[(usize, &str)] = &[
        (
            111,
            "f5f9fe110d809d34029de262a01b208356caec6e054c7f926b2591f6c9780579d4b59f5578c6f531a84f158a33660cef",
        ),
        (
            112,
            "33ba080ec0ccb378e4e95fed3b26c23aa1a280476e007519ee47f60cd9c5c8a65d627259a9aa2fd33ca06d3c14ee5548",
        ),
        (
            113,
            "f14fc73c4192759b70993dc35fbee193a60a98dbd1f8b2421afa253dec63015a0d6b75fb50f9f9a5f7fb8e7241540699",
        ),
        (
            127,
            "d5fcfe2fcf6b3ef375ede37c8123d9b78065fecc1d55197e2f7721e6e9a93d0ba4d7fd15f9b96dea2744df24141ba2ef",
        ),
        (
            128,
            "ca2385773319124534111a36d0581fc3f00815e907034b90cff9c3a861e126a741d5dfcff65a417b6d7296863ac0ec17",
        ),
        (
            129,
            "ef49ae5b9ad51433d00323528d81ea8d2e4d2b507dbd9f1cb84f952b66249a788b1c89fcdb77a0db9f1feb901d47fc73",
        ),
    ];
    for &(len, expected) in padding_vectors {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let context = format!("length {len}");
        check(hash_bytes(SHA384, &input).unwrap(), expected, &context);
        for execution in common::executions(SHA384) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA384, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA384, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("{context}, one-byte, {execution:?}"),
            );
        }
    }

    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(SHA384, &input).unwrap();
    for execution in common::executions(SHA384) {
        for split in [
            1, 111, 112, 113, 127, 128, 129, 255, 256, 257, 32767, 32768, 32769, 65535, 65536,
        ] {
            let mut state = common::hasher_with(SHA384, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize(), expected, "split {split}, {execution:?}");
        }
        let mut state = common::hasher_with(SHA384, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        assert_eq!(state.finalize(), expected, "37-byte chunks, {execution:?}");
        let reader = ShortReader {
            remaining: &input,
            interrupts: 2,
        };
        assert_eq!(
            common::hasher_with(SHA384, &execution)
                .digest_reader(reader)
                .unwrap(),
            expected,
            "short reader, {execution:?}"
        );
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(SHA384, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(SHA384, &input[..]).unwrap(),
        expected,
        "slice reader"
    );

    // SHA-384 is not a truncation of SHA-512: the initial values differ.
    #[cfg(feature = "sha512")]
    {
        let sha384 = hash_bytes(SHA384, b"abc").unwrap();
        let sha512 = hash_bytes(SHA512, b"abc").unwrap();
        assert_ne!(sha384.as_bytes(), &sha512.as_bytes()[..48]);
    }
}

#[cfg(feature = "sha512-256")]
#[test]
fn sha512_256_vectors_padding_boundaries_and_splits() {
    const SHA512_256: Algorithm = Algorithm::Sha512_256;
    let check = |digest: Digest, expected: &str, context: &str| {
        assert_eq!(digest.algorithm(), SHA512_256, "{context}");
        assert_eq!(digest.as_bytes().len(), 32, "{context}");
        assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
        assert_eq!(digest.to_hex(), expected, "{context}");
    };
    // The empty message from NIST CAVP SHA512_256ShortMsg.rsp, and the NIST
    // FIPS 180-4 example values: one block and the 112-byte message that
    // needs a second block for the padding. All three confirmed with Python
    // 3.14.8 hashlib.new("sha512_256").
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
        ),
        (
            b"abc",
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",
        ),
    ];
    for (input, expected) in cases {
        check(hash_bytes(SHA512_256, input).unwrap(), expected, "one-shot");
        for execution in common::executions(SHA512_256) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA512_256, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("split at {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA512_256, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("one-byte updates, {execution:?}"),
            );
        }
    }
    // Python 3.14.8 hashlib.new("sha512_256") (OpenSSL 3.5.9), cross-checked
    // with shasum 6.02 -a 512256 and OpenSSL 4.1.0 dgst -sha512-256.
    let million = vec![b'a'; 1_000_000];
    for execution in common::executions(SHA512_256) {
        let mut state = common::hasher_with(SHA512_256, &execution);
        state.update(&million).unwrap();
        check(
            state.finalize(),
            "9a59a052930187a97038cae692f30708aa6491923ef5194394dc68d56c74fb21",
            &format!("one million 'a', {execution:?}"),
        );
    }

    // Byte i = i % 251, around the 112-byte padding limit and the 128-byte
    // block. Expected values from Python 3.14.8 hashlib.new("sha512_256")
    // (OpenSSL 3.5.9), cross-checked with shasum 6.02 -a 512256 and
    // OpenSSL 4.1.0 dgst -sha512-256.
    let padding_vectors: &[(usize, &str)] = &[
        (
            111,
            "bd209f60b0d04102a09175297fd255367e54b5a5605b928635c606306914363f",
        ),
        (
            112,
            "2cafeb0882cc405167e9a255b8581a66dc683212474902dd453dbca20a94e61a",
        ),
        (
            113,
            "3222333be019dc995e5dd1496d5859ddaa491e03e7df81a659d5e74957bf3b53",
        ),
        (
            127,
            "c26bc7e9315e62ab0dc6aeb577724d07c09b0c6fdfc0a9f08d8548047c032248",
        ),
        (
            128,
            "2ff11194b2aec1f943cb5f130ba647c151334068083194d7281a55d607ae255f",
        ),
        (
            129,
            "c4a3bbf841ed2a289e5109fb392229c80db61c72fd92079b5a4f0441f095a111",
        ),
        (
            239,
            "b81472d255d80182e196481e5866aa207761a152302a0237e242eb88c577a428",
        ),
        (
            240,
            "6ca13c55886b74a5ca2ac9782c4b9a49fe3aeeefdfc0cefc34984872fb4c54fd",
        ),
        (
            241,
            "1a488e47268942a41b5733238286fb218ae45d4bd9b59b48e1c20478410943f6",
        ),
        (
            255,
            "282a7af172c05b48cb02870d79ec5bc32fc2c6fd32d237d9b84728b6c36d2ed1",
        ),
        (
            256,
            "0ea4199eb79185d8198973ee464a7e0eb26345b54b361ac6af8b1dc10d41911c",
        ),
        (
            257,
            "df2a5529f911b588c655586748d8c988eff070ba25478b47ff33f2662497d197",
        ),
    ];
    for &(len, expected) in padding_vectors {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let context = format!("length {len}");
        check(hash_bytes(SHA512_256, &input).unwrap(), expected, &context);
        for execution in common::executions(SHA512_256) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA512_256, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA512_256, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("{context}, one-byte, {execution:?}"),
            );
        }
    }

    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(SHA512_256, &input).unwrap();
    for execution in common::executions(SHA512_256) {
        for split in [
            1, 111, 112, 113, 127, 128, 129, 255, 256, 257, 32767, 32768, 32769, 65535, 65536,
        ] {
            let mut state = common::hasher_with(SHA512_256, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize(), expected, "split {split}, {execution:?}");
        }
        let mut state = common::hasher_with(SHA512_256, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        assert_eq!(state.finalize(), expected, "37-byte chunks, {execution:?}");
        let reader = ShortReader {
            remaining: &input,
            interrupts: 2,
        };
        assert_eq!(
            common::hasher_with(SHA512_256, &execution)
                .digest_reader(reader)
                .unwrap(),
            expected,
            "short reader, {execution:?}"
        );
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(SHA512_256, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(SHA512_256, &input[..]).unwrap(),
        expected,
        "slice reader"
    );
    assert_eq!(SHA512_256.name(), "sha512-256");
    assert_eq!(SHA512_256.parameters(), &[]);
    assert!(!SHA512_256.supports_parallel());
}

/// SHA-512/256 is not SHA-512 truncated to 32 bytes, because the initial
/// values differ, nor SHA-256, whose output has the same length.
#[cfg(all(feature = "sha512-256", any(feature = "sha512", feature = "sha256")))]
#[test]
fn sha512_256_differs_from_truncated_sha512_and_from_sha256() {
    for input in [&b""[..], b"abc", &[0x5a; 200][..]] {
        let digest = hash_bytes(Algorithm::Sha512_256, input).unwrap();
        #[cfg(feature = "sha512")]
        assert_ne!(
            digest.as_bytes(),
            &hash_bytes(SHA512, input).unwrap().as_bytes()[..32]
        );
        #[cfg(feature = "sha256")]
        assert_ne!(
            digest.as_bytes(),
            hash_bytes(SHA256, input).unwrap().as_bytes()
        );
    }
}

#[cfg(feature = "sha512-224")]
#[test]
fn sha512_224_vectors_padding_boundaries_and_splits() {
    const SHA512_224: Algorithm = Algorithm::Sha512_224;
    let check = |digest: Digest, expected: &str, context: &str| {
        assert_eq!(digest.algorithm(), SHA512_224, "{context}");
        assert_eq!(digest.as_bytes().len(), 28, "{context}");
        assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
        assert_eq!(digest.to_hex(), expected, "{context}");
    };
    // The empty message from NIST CAVP SHA512_224ShortMsg.rsp, and the NIST
    // FIPS 180-4 example values: one block and the 112-byte message that
    // needs a second block for the padding. All three confirmed with Python
    // 3.14.8 hashlib.new("sha512_224").
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        ),
        (
            b"abc",
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9",
        ),
    ];
    for (input, expected) in cases {
        check(hash_bytes(SHA512_224, input).unwrap(), expected, "one-shot");
        for execution in common::executions(SHA512_224) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA512_224, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("split at {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA512_224, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("one-byte updates, {execution:?}"),
            );
        }
    }
    // Python 3.14.8 hashlib.new("sha512_224") (OpenSSL 3.5.9), cross-checked
    // with shasum 6.02 -a 512224 and OpenSSL 4.1.0 dgst -sha512-224.
    let million = vec![b'a'; 1_000_000];
    for execution in common::executions(SHA512_224) {
        let mut state = common::hasher_with(SHA512_224, &execution);
        state.update(&million).unwrap();
        check(
            state.finalize(),
            "37ab331d76f0d36de422bd0edeb22a28accd487b7a8453ae965dd287",
            &format!("one million 'a', {execution:?}"),
        );
    }

    // Byte i = i % 251, around the 112-byte padding limit and the 128-byte
    // block. Expected values from Python 3.14.8 hashlib.new("sha512_224")
    // (OpenSSL 3.5.9), cross-checked with shasum 6.02 -a 512224 and
    // OpenSSL 4.1.0 dgst -sha512-224.
    let padding_vectors: &[(usize, &str)] = &[
        (
            111,
            "f8810ee322210d0f4cbd7a4e92e7d7e72b63d2777dcb531e13ddd690",
        ),
        (
            112,
            "8099918892ebbd31215c9bb5e4e53c0b52927b000ced0720d2c65a22",
        ),
        (
            113,
            "8aa886cfb7357d802e9043498bb9ca36c80a79dcbfe06c9324f8c027",
        ),
        (
            127,
            "29d2c4166a36e07b2dcd3a7c988dcb14776dc187040f6a733162efb7",
        ),
        (
            128,
            "49a64b72a88a3c93432b6e4c59a1b4908403f70e46e13bf7494fbe88",
        ),
        (
            129,
            "aa05964c59a40bb5140f3f1b9ca03c3eee0a1044bbd3fe84e5936877",
        ),
        (
            239,
            "5f3fd8a5a4ef847d833b2faaa74a30fe51d22c68244298a25302b7ed",
        ),
        (
            240,
            "181dbae9308b111d4ae06a6229d6038c4afffb93a0eafda9cf1e83aa",
        ),
        (
            241,
            "671d5ce9a1dbffb15b4449cde3dd91569f875d4bdf427e0b42de0974",
        ),
        (
            255,
            "b411a5a0806d83eba9455301f9cc947cfe2b705eeedb89549e887fe0",
        ),
        (
            256,
            "6fa84e430acfc84bdb28c830dea2feb2d23b536216fdf60ac4225edc",
        ),
        (
            257,
            "aa4f20c7a0dfdec9f52d08e85145bedfeaeb38332e440b2e0176a211",
        ),
    ];
    for &(len, expected) in padding_vectors {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let context = format!("length {len}");
        check(hash_bytes(SHA512_224, &input).unwrap(), expected, &context);
        for execution in common::executions(SHA512_224) {
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA512_224, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}, {execution:?}"),
                );
            }
            let mut state = common::hasher_with(SHA512_224, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            check(
                state.finalize(),
                expected,
                &format!("{context}, one-byte, {execution:?}"),
            );
        }
    }

    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(SHA512_224, &input).unwrap();
    for execution in common::executions(SHA512_224) {
        for split in [
            1, 111, 112, 113, 127, 128, 129, 255, 256, 257, 32767, 32768, 32769, 65535, 65536,
        ] {
            let mut state = common::hasher_with(SHA512_224, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize(), expected, "split {split}, {execution:?}");
        }
        let mut state = common::hasher_with(SHA512_224, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        assert_eq!(state.finalize(), expected, "37-byte chunks, {execution:?}");
        let reader = ShortReader {
            remaining: &input,
            interrupts: 2,
        };
        assert_eq!(
            common::hasher_with(SHA512_224, &execution)
                .digest_reader(reader)
                .unwrap(),
            expected,
            "short reader, {execution:?}"
        );
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(SHA512_224, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(SHA512_224, &input[..]).unwrap(),
        expected,
        "slice reader"
    );
    assert_eq!(SHA512_224.name(), "sha512-224");
    assert_eq!(SHA512_224.parameters(), &[]);
    assert!(!SHA512_224.supports_parallel());
}

/// SHA-512/224 is not SHA-512 or SHA-512/256 truncated to 28 bytes, because
/// the initial values differ, nor SHA-224, whose output has the same length.
#[cfg(all(
    feature = "sha512-224",
    any(feature = "sha512", feature = "sha224", feature = "sha512-256")
))]
#[test]
fn sha512_224_differs_from_truncated_sha512_sha512_256_and_from_sha224() {
    for input in [&b""[..], b"abc", &[0x5a; 200][..]] {
        let digest = hash_bytes(Algorithm::Sha512_224, input).unwrap();
        #[cfg(feature = "sha512")]
        assert_ne!(
            digest.as_bytes(),
            &hash_bytes(SHA512, input).unwrap().as_bytes()[..28]
        );
        #[cfg(feature = "sha512-256")]
        assert_ne!(
            digest.as_bytes(),
            &hash_bytes(Algorithm::Sha512_256, input).unwrap().as_bytes()[..28]
        );
        #[cfg(feature = "sha224")]
        assert_ne!(
            digest.as_bytes(),
            hash_bytes(Algorithm::Sha224, input).unwrap().as_bytes()
        );
    }
}

#[cfg(feature = "sha224")]
const SHA224: Algorithm = Algorithm::Sha224;

#[cfg(feature = "sha224")]
fn sha224_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), SHA224, "{context}");
    assert_eq!(digest.as_bytes().len(), 28, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// FIPS 180-4 example messages; expected values from Python 3.14.8 hashlib.sha224
/// (OpenSSL 3.5.9), cross-checked with OpenSSL 4.1.0 `openssl dgst -sha224`.
#[cfg(feature = "sha224")]
const SHA224_STRINGS: &[(&[u8], &str)] = &[
    (
        b"",
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
    ),
    (
        b"abc",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
    ),
];

#[cfg(feature = "sha224")]
#[test]
fn sha224_fips_examples_cover_all_two_way_splits_and_byte_updates() {
    for execution in common::executions(SHA224) {
        for &(input, expected) in SHA224_STRINGS {
            sha224_check(hash_bytes(SHA224, input).unwrap(), expected, "one-shot");
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA224, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                sha224_check(state.finalize(), expected, &format!("split at {split}"));
            }
            let mut state = common::hasher_with(SHA224, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            sha224_check(state.finalize(), expected, "one-byte updates");
        }
    }
}

#[cfg(feature = "sha224")]
#[test]
fn sha224_one_million_a() {
    for execution in common::executions(SHA224) {
        let million = vec![b'a'; 1_000_000];
        let mut state = common::hasher_with(SHA224, &execution);
        state.update(&million).unwrap();
        sha224_check(
            state.finalize(),
            "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",
            "one million 'a'",
        );
    }
}

#[cfg(feature = "sha224")]
#[test]
fn sha224_padding_and_block_boundaries() {
    for execution in common::executions(SHA224) {
        // Byte i = i % 251. Expected values from Python 3.14.8 hashlib.sha224
        // (OpenSSL 3.5.9), cross-checked with OpenSSL 4.1.0 `openssl dgst -sha224`.
        let padding_vectors: &[(usize, &str)] = &[
            (
                55,
                "8991dfba74284e04dc7581c7c3e4068ff6cb7a63733361429834bb56",
            ),
            (
                56,
                "2b2cd637c16ad7290bb067ad7d8fd04e204fa43a84366afc7130f4ef",
            ),
            (
                57,
                "e87f5bc938c3b981c197d4b163c635a5049fac81c4c6467e1251be48",
            ),
            (
                63,
                "049e8dd7eab3378ce9f823bfb569e5b270235d4b7f9623606971998f",
            ),
            (
                64,
                "c37b88a3522dbf7ac30d1c68ea397ac11d4773571aed01ddab73531e",
            ),
            (
                65,
                "114b5fd665736a96585c5d5837d35250aed73c725252cbf7f8b121f6",
            ),
            (
                119,
                "762f18c0df65c3d0ea64126c8a6e51db4425e76d4d969ed0f83899be",
            ),
            (
                120,
                "d022deb78772a77e8b91d68f90ca1f636e8fe047ae219434ced18eef",
            ),
            (
                121,
                "a802d8b618a503352cdbcc1fbef04ea36499ea72d0e32d314caf83e5",
            ),
            (
                127,
                "554c9c3f7e92b80f4121e00cc147535d377eaeb4fb1fa8e25c7f81c1",
            ),
            (
                128,
                "67d88da33fd632d8742424791dface672ff59d597fe38b3f2a998386",
            ),
            (
                129,
                "a80cb91e08a62f062bd17db00d0e1979d041edeb52b497b205266b9c",
            ),
        ];
        for &(len, expected) in padding_vectors {
            let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let context = format!("length {len}");
            sha224_check(hash_bytes(SHA224, &input).unwrap(), expected, &context);
            for split in 0..=input.len() {
                let mut state = common::hasher_with(SHA224, &execution);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                sha224_check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}"),
                );
            }
            let mut state = common::hasher_with(SHA224, &execution);
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            sha224_check(state.finalize(), expected, &format!("{context}, one-byte"));
        }
    }
}

#[cfg(feature = "sha224")]
#[test]
fn sha224_large_input_splits_chunks_and_readers() {
    for execution in common::executions(SHA224) {
        // 65,600 bytes of i % 251; expected value from Python 3.14.8 hashlib.sha224,
        // cross-checked with OpenSSL 4.1.0 `openssl dgst -sha224`.
        let expected = "be9ac60cc45df1db6d0cea4dd64b8f3186c09327ec4f3cd202afbbf3";
        let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        sha224_check(hash_bytes(SHA224, &input).unwrap(), expected, "one-shot");
        for split in [
            1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 32767, 32768, 32769, 65535, 65536,
        ] {
            let mut state = common::hasher_with(SHA224, &execution);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            sha224_check(state.finalize(), expected, &format!("split {split}"));
        }
        let mut state = common::hasher_with(SHA224, &execution);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        sha224_check(state.finalize(), expected, "37-byte chunks");
        let reader = ShortReader {
            remaining: &input,
            interrupts: 2,
        };
        sha224_check(
            hash_reader(SHA224, reader).unwrap(),
            expected,
            "short reader",
        );
        sha224_check(
            hash_reader(SHA224, &input[..]).unwrap(),
            expected,
            "slice reader",
        );
    }
}

#[cfg(feature = "sha224")]
#[test]
fn sha224_short_reader_matches_fips_examples() {
    for &(input, expected) in SHA224_STRINGS {
        let reader = ShortReader {
            remaining: input,
            interrupts: 1,
        };
        sha224_check(
            hash_reader(SHA224, reader).unwrap(),
            expected,
            &String::from_utf8_lossy(input),
        );
    }
}

/// SHA-224 is not a truncation of SHA-256: the initial values differ.
#[cfg(all(feature = "sha224", feature = "sha256"))]
#[test]
fn sha224_is_not_truncated_sha256() {
    let sha224 = hash_bytes(SHA224, b"abc").unwrap();
    let sha256 = hash_bytes(SHA256, b"abc").unwrap();
    assert_ne!(sha224.as_bytes(), &sha256.as_bytes()[..28]);
    assert_eq!(
        &sha256.to_hex()[..56],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61"
    );
}

/// XXH64 (seed 0) of the input where byte i = i % 251, for every length 0..=65.
/// Expected values from the official xxHash reference implementation, xxhash.h 0.8.5
/// (Cyan4973/xxHash commit 2ec67caeb18ec15ae60c0853174331089acddfc0), compiled with cc
/// and printed in canonical (big-endian) form with XXH64_canonicalFromHash.
#[cfg(feature = "xxh64")]
const XXH64_ASCENDING: [&str; 66] = [
    "ef46db3751d8e999",
    "e934a84adb052768",
    "4865a00ba85b7cd6",
    "e5c7bb4533bc65dd",
    "ffced8604453cc1e",
    "dd0274386e26030c",
    "438e2507bf950423",
    "14cc643f630c72d2",
    "884a173614b81b8d",
    "67d85784a7c78c5b",
    "f76d60ec32541987",
    "652a564a95365aca",
    "424af23f1f08dca5",
    "13d17c4c779723a8",
    "5cda8b69bbfc1d45",
    "a948f5f0f6abac2d",
    "44b6ef2fb84169f7",
    "5603e60c527599b6",
    "50297af5a62c6c94",
    "f74e4b128deb27ae",
    "a3e3fbe96798d8ac",
    "742b5135879d8608",
    "e85325844a45e58b",
    "9261c231bda56181",
    "dd14a0292632be9b",
    "73f9acb5acbae666",
    "c2bf3773323881b0",
    "ac2d59a1653fcb2b",
    "1424bb04e9f164ff",
    "91b302cb6ee942e4",
    "76e444d8a036c867",
    "c346d2b59b4d8ee1",
    "cbf59c5116ff32b4",
    "0c535d1acafb8ead",
    "fcd5494424f0c640",
    "f8c4b2dacbdcba83",
    "dde0ef85e3aef05c",
    "d93fa2dfee5c24c9",
    "68367a0ec49135ca",
    "00a396ef1679a859",
    "f5da40f1b11741e9",
    "0cf5f0ea71233ff0",
    "4e096c2d626cbdc8",
    "599bd13c3d820df7",
    "a733d156db2bb292",
    "10fdd84d6409abdf",
    "f311d6de73d58535",
    "0d9883a03e7bfbb8",
    "8fe437632da06964",
    "feb66c71a897fc0f",
    "21044de93561a992",
    "1caae8c4c69354a7",
    "bafd7b56910eeafd",
    "9a0bc735db8cff3a",
    "40dff9f7804ed13a",
    "511cd496994ea839",
    "0cd869f80ff2b918",
    "714d82b2bae0ed0e",
    "471c1f758cb86bd7",
    "bf847336dbc5aa7d",
    "41b11a75c6f245c5",
    "ffe93b2f24455ed0",
    "66c42974c8c1ca8c",
    "e26aa9e2a95f8e4f",
    "f7c67301db6713f0",
    "c31eb63b2ae4465b",
];

#[cfg(feature = "xxh64")]
fn xxh64_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Xxh64, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "xxh64")]
#[test]
fn xxh64_reference_vectors_one_shot() {
    // Same reference implementation as `XXH64_ASCENDING`.
    let cases: &[(&[u8], &str)] = &[
        (b"", "ef46db3751d8e999"),
        (b"abc", "44bc2cf5ad770999"),
        (b"123456789", "8cb841db40e6ae83"),
    ];
    for (input, expected) in cases {
        xxh64_check(
            hash_bytes(Algorithm::Xxh64, input).unwrap(),
            expected,
            "one-shot",
        );
    }
    let million = vec![b'a'; 1_000_000];
    xxh64_check(
        hash_bytes(Algorithm::Xxh64, &million).unwrap(),
        "dc483aaa9b4fdc40",
        "one million 'a'",
    );
    for (len, expected) in XXH64_ASCENDING.iter().enumerate() {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        xxh64_check(
            hash_bytes(Algorithm::Xxh64, &input).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "xxh64")]
#[test]
fn xxh64_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in XXH64_ASCENDING.iter().enumerate() {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Xxh64);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            xxh64_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Xxh64);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        xxh64_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "xxh64")]
#[test]
fn xxh64_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(Algorithm::Xxh64, &input).unwrap();
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [
        1, 31, 32, 33, 63, 64, 65, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Xxh64);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(Algorithm::Xxh64);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(Algorithm::Xxh64, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(Algorithm::Xxh64, &input[..]).unwrap(),
        expected,
        "slice reader"
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    xxh64_check(
        hash_reader(Algorithm::Xxh64, reader).unwrap(),
        "dc483aaa9b4fdc40",
        "one million 'a', short reader",
    );
}

/// Generated with the official xxhash.h 0.8.5 library; see the header of the file.
#[cfg(feature = "xxh64")]
const XXH64_REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh64/reference-lengths.tsv");

#[cfg(feature = "xxh64")]
#[test]
fn xxh64_reference_lengths_match_the_reference_library() {
    let cases = XXH64_REFERENCE_LENGTHS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (len, hex) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("invalid fixture: {line}"));
            assert_eq!(hex.len(), 16, "invalid fixture: {line}");
            (len.parse::<usize>().unwrap(), hex)
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 4161);
    let input = (0..4160).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for (index, &(len, expected)) in cases.iter().enumerate() {
        assert_eq!(len, index, "lengths must be 0..=4160 in order");
        let message = &input[..len];
        xxh64_check(
            hash_bytes(Algorithm::Xxh64, message).unwrap(),
            expected,
            &format!("length {len}"),
        );
        let mut state = Hasher::new(Algorithm::Xxh64);
        state.update(&message[..len / 2]).unwrap();
        state.update(&message[len / 2..]).unwrap();
        xxh64_check(
            state.finalize(),
            expected,
            &format!("length {len}, split at {}", len / 2),
        );
        let mut state = Hasher::new(Algorithm::Xxh64);
        for chunk in message.chunks(37) {
            state.update(chunk).unwrap();
        }
        xxh64_check(
            state.finalize(),
            expected,
            &format!("length {len}, 37-byte chunks"),
        );
    }
}

/// XXH32 (seed 0) of the input where byte i = i % 251, for every length 0..=65,
/// which reaches every tail shape (4-byte lanes and single bytes) and the one-,
/// two-, three- and four-stripe boundaries. Expected values from the official
/// xxHash reference implementation, xxhash.h 0.8.5 (Cyan4973/xxHash commit
/// 2ec67caeb18ec15ae60c0853174331089acddfc0), compiled with cc and printed in
/// canonical (big-endian) form with XXH32_canonicalFromHash.
#[cfg(feature = "xxh32")]
const XXH32_ASCENDING: [&str; 66] = [
    "02cc5d05", "cf65b03e", "c671e7b8", "663e9a55", "80691e66", "9ea1b7c4", "874131df", "a74336dc",
    "a3ad90b9", "3f5eb53f", "6ccca2a6", "b7181399", "606734ab", "e31d9d5a", "b40496fa", "57c01ece",
    "b72837f4", "7c77adc2", "94101d96", "1bd0703f", "828b819c", "c6bab491", "d67a1cd1", "c8461e09",
    "4c5b8323", "08431ef5", "37f107d9", "cbea6bcf", "79586156", "1436f6fd", "ba9df801", "ef24f709",
    "830741c1", "f1e6a545", "daddb915", "644c3ced", "58118a69", "778632d9", "e60e6dd2", "ddd46630",
    "d6a6cf02", "d313e3a0", "9644b298", "29e329e7", "f699f8cc", "024c8507", "9f204c78", "358c85c6",
    "afabf406", "fe24c9b1", "9cff8cf8", "982e5424", "fd653d74", "3b1e2621", "943e33fc", "b308cf59",
    "bf3049ca", "304f138b", "bf4c90a3", "7d266b79", "f3970525", "0bc92326", "c32b843b", "4c80747b",
    "31120435", "a4da78a4",
];

#[cfg(feature = "xxh32")]
fn xxh32_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Xxh32, "{context}");
    assert_eq!(digest.as_bytes().len(), 4, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_reference_vectors_one_shot() {
    // Same reference implementation as `XXH32_ASCENDING`; the empty input, `abc`
    // and one million 'a' bytes also from `xxhsum -H0` built from the same commit.
    let cases: &[(&[u8], &str)] = &[
        (b"", "02cc5d05"),
        (b"abc", "32d153ff"),
        (b"123456789", "937bad67"),
    ];
    for (input, expected) in cases {
        xxh32_check(
            hash_bytes(Algorithm::Xxh32, input).unwrap(),
            expected,
            "one-shot",
        );
    }
    let million = vec![b'a'; 1_000_000];
    xxh32_check(
        hash_bytes(Algorithm::Xxh32, &million).unwrap(),
        "e1155920",
        "one million 'a'",
    );
    for (len, expected) in XXH32_ASCENDING.iter().enumerate() {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        xxh32_check(
            hash_bytes(Algorithm::Xxh32, &input).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in XXH32_ASCENDING.iter().enumerate() {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Xxh32);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            xxh32_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Xxh32);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        xxh32_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_three_way_splits_around_stripe_multiples() {
    // Every pair of split points within three bytes of a multiple of 16, for
    // lengths around 16, 32, 48 and 64, so a pending partial stripe is
    // completed from either side.
    for (len, expected) in XXH32_ASCENDING.iter().enumerate().skip(13) {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let near = (0..=len)
            .filter(|point| (1..=4).any(|k| point.abs_diff(16 * k) <= 3))
            .collect::<Vec<_>>();
        for &first in &near {
            for &second in near.iter().filter(|&&second| second >= first) {
                let mut state = Hasher::new(Algorithm::Xxh32);
                state.update(&input[..first]).unwrap();
                state.update(&input[first..second]).unwrap();
                state.update(&input[second..]).unwrap();
                xxh32_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, splits {first} and {second}"),
                );
            }
        }
    }
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(Algorithm::Xxh32, &input).unwrap();
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [
        1, 15, 16, 17, 31, 32, 33, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Xxh32);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(Algorithm::Xxh32);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(Algorithm::Xxh32, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(Algorithm::Xxh32, &input[..]).unwrap(),
        expected,
        "slice reader"
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    xxh32_check(
        hash_reader(Algorithm::Xxh32, reader).unwrap(),
        "e1155920",
        "one million 'a', short reader",
    );
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_multi_megabyte_input_matches_the_reference_library() {
    // XXH32 of the first 4,194,319 bytes (4 MiB plus 15, so the input ends
    // with a full tail) of the pattern input, from the same reference library.
    let input = (0..4_194_319).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    xxh32_check(
        hash_bytes(Algorithm::Xxh32, &input).unwrap(),
        "84e9e761",
        "one update",
    );
    for size in [16, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Xxh32);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        xxh32_check(state.finalize(), "84e9e761", &format!("{size}-byte chunks"));
    }
    xxh32_check(
        hash_reader(Algorithm::Xxh32, &input[..]).unwrap(),
        "84e9e761",
        "hash_reader",
    );
}

/// Generated with the official xxhash.h 0.8.5 library; see the header of the file.
#[cfg(feature = "xxh32")]
const XXH32_REFERENCE_LENGTHS: &str =
    include_str!("../../../tests/vectors/xxh32/reference-lengths.tsv");

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_reference_lengths_match_the_reference_library() {
    // Exactly the lengths 0..=4160 in order with seed 0: 4,161 cases, each
    // through every update pattern of `check_with_params` with no parameter.
    let cases = common::parse_reference_lengths(XXH32_REFERENCE_LENGTHS, 8);
    let input = common::pattern(4160);
    for (len, expected) in &cases {
        common::check_with_params(
            Algorithm::Xxh32,
            &hasher::Params::new(),
            &input[..*len],
            expected,
            &[1, 15, 16, 17, 37],
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_seeds_change_the_digest_and_the_largest_is_accepted() {
    // From the reference `XXH32(buffer, length, seed)`.
    let cases: &[(u64, &[u8], &str)] = &[
        (0, b"abc", "32d153ff"),
        (0x9E37_79B1, b"abc", "a1ae7709"),
        (0x9E37_79B1, b"123456789", "9355e7ec"),
        (u64::from(u32::MAX), b"abc", "b22b1420"),
    ];
    for &(seed, input, expected) in cases {
        let params = hasher::Params::new().seed(seed);
        let mut state = Hasher::with_params(Algorithm::Xxh32, &params).unwrap();
        state.update(input).unwrap();
        xxh32_check(state.finalize(), expected, &format!("seed {seed:#x}"));
    }
    let seeded = Hasher::with_params(Algorithm::Xxh32, &hasher::Params::new().seed(1))
        .unwrap()
        .finalize();
    assert_ne!(seeded, hash_bytes(Algorithm::Xxh32, b"").unwrap());
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_seed_above_32_bits_is_rejected_not_truncated() {
    for seed in [
        u64::from(u32::MAX) + 1,
        0x1_0000_0001,
        0x9E37_79B1_85EB_CA8D,
        u64::MAX,
    ] {
        let params = hasher::Params::new().seed(seed);
        let error = Hasher::with_params(Algorithm::Xxh32, &params)
            .err()
            .unwrap_or_else(|| panic!("seed {seed:#x} was accepted"));
        assert_eq!(
            error,
            hasher::ParamError::InvalidSeed {
                algorithm: Algorithm::Xxh32,
                max: 4_294_967_295,
                actual: seed,
            }
        );
        assert_eq!(error.algorithm(), Algorithm::Xxh32);
        assert_eq!(error.parameter(), hasher::Parameter::Seed);
        assert_eq!(
            error.to_string(),
            format!("xxh32 takes a seed of at most 4294967295, not {seed}")
        );
        let execution = hasher::Execution::new().simd(true);
        assert_eq!(
            Hasher::with_execution(Algorithm::Xxh32, &params, &execution).err(),
            Some(error)
        );
    }
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_is_not_the_low_half_of_xxh64() {
    // XXH64 (seed 0) of the empty input, `abc` and the 16-byte pattern input,
    // from the same reference library: `ef46db3751d8e999`, `44bc2cf5ad770999`
    // and `44b6ef2fb84169f7`.
    let cases: &[(&[u8], &str)] = &[
        (b"", "ef46db3751d8e999"),
        (b"abc", "44bc2cf5ad770999"),
        (
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            "44b6ef2fb84169f7",
        ),
    ];
    for (input, xxh64) in cases {
        let xxh32 = hash_bytes(Algorithm::Xxh32, input).unwrap().to_hex();
        assert_ne!(xxh32, xxh64[8..], "low half, input {input:?}");
        assert_ne!(xxh32, xxh64[..8], "high half, input {input:?}");
    }
    #[cfg(feature = "xxh64")]
    for len in 0..=64 {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let xxh32 = hash_bytes(Algorithm::Xxh32, &input).unwrap();
        let xxh64 = hash_bytes(Algorithm::Xxh64, &input).unwrap();
        assert_ne!(xxh32.as_bytes(), &xxh64.as_bytes()[4..], "length {len}");
    }
}

/// FNV-1a 64 of the input where byte i = i % 251, for every length 0..=64.
/// Expected values from Go 1.27.1's standard library `hash/fnv` (`New64a`,
/// `Sum`, which writes the hash big-endian), and the same from a separate
/// Python implementation of the RFC 9923 pseudocode.
#[cfg(feature = "fnv1a-64")]
const FNV1A_64_ASCENDING: [&str; 65] = [
    "cbf29ce484222325",
    "af63bd4c8601b7df",
    "08328707b4eb6e3a",
    "d949aa186c0c4928",
    "4475327f98e05411",
    "3378e3d0c52edfaf",
    "a54ac5bf0ea60dde",
    "841bdba5e4298608",
    "a4dc49e2b28ecb7d",
    "b11d013568a3b7cf",
    "9800d3c0ce314572",
    "7aad489e5db90ae8",
    "2d7d4819416d7fb9",
    "b96137ea2d10008f",
    "103284ea9230dce6",
    "b6b4c29669075e38",
    "7c84dc9477851775",
    "1ada35471726c09f",
    "c78915cc56d9314a",
    "e7216237930ed888",
    "cc927f6ee23a0f61",
    "d6fdfe6a68a843cf",
    "f9db28cfd5eb4b6e",
    "7ab1d1287ed13ce8",
    "4d6366cf7d8aa54d",
    "0a8d07925296ef6f",
    "849353a25678e582",
    "bf3cb4d8ef6e2148",
    "62489f9ed822a009",
    "24074fe942d603af",
    "0e707b5c91a84776",
    "3169064b80f155b8",
    "e6cb594c1a148ac5",
    "4013a15050e8031f",
    "c95e59797a3d825a",
    "68d4816ab684b1e8",
    "a5c9b354237a1bf1",
    "2fd78cf8487d4aef",
    "c88f53e32ce6153e",
    "b1a0a3054af5d7c8",
    "c9ccf0fe5fbdeb1d",
    "a528b53cafb6ab0f",
    "5ad71c1e9364d192",
    "c0567ff474505ba8",
    "2356ef61a48b7f99",
    "983877ea990a008f",
    "b1f465a20bff1346",
    "615c1a5a626df9b8",
    "dd7a5e9540df1b95",
    "360a5c9d3b1bf95f",
    "ef94cd2b7088d5ea",
    "a2ae78d038835e08",
    "f1d584d007391e41",
    "26ef227c460ec0cf",
    "3718932b0b11e8ce",
    "b0ab0a23cf6edd68",
    "a17f99d97962286d",
    "cdfac18941ca886f",
    "cb9f323acb25aa22",
    "252c71e7310006c8",
    "2a8c7ed8430bcee9",
    "588a5e79ed1073ef",
    "83925b2dd2f4cdd6",
    "867ed6dd75f9e138",
    "8368214f77995ee5",
];

#[cfg(feature = "fnv1a-64")]
fn fnv1a_64_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Fnv1a64, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_reference_vectors_one_shot() {
    // The empty input (the offset basis), `a` and `foobar` are test values of
    // RFC 9923 section 8.3; all values also from Go's `hash/fnv` and Python.
    let cases: &[(&[u8], &str)] = &[
        (b"", "cbf29ce484222325"),
        (b"a", "af63dc4c8601ec8c"),
        (b"foobar", "85944171f73967e8"),
        (b"abc", "e71fa2190541574b"),
        (b"123456789", "06d5573923c6cdfc"),
    ];
    for (input, expected) in cases {
        fnv1a_64_check(
            hash_bytes(Algorithm::Fnv1a64, input).unwrap(),
            expected,
            &format!("one-shot {input:?}"),
        );
    }
    fnv1a_64_check(
        Hasher::new(Algorithm::Fnv1a64).finalize(),
        "cbf29ce484222325",
        "no update",
    );
    let million = vec![b'a'; 1_000_000];
    fnv1a_64_check(
        hash_bytes(Algorithm::Fnv1a64, &million).unwrap(),
        "24c638d05c2865e5",
        "one million 'a'",
    );
    for (len, expected) in FNV1A_64_ASCENDING.iter().enumerate() {
        fnv1a_64_check(
            hash_bytes(Algorithm::Fnv1a64, &common::pattern(len)).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in FNV1A_64_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Fnv1a64);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            fnv1a_64_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Fnv1a64);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        fnv1a_64_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_large_input_splits_chunks_and_readers() {
    // From Go's `hash/fnv`, and the same from Python.
    let input = common::pattern(65_600);
    let expected = "5fac6942301be97c";
    fnv1a_64_check(
        hash_bytes(Algorithm::Fnv1a64, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 7, 8, 9, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::Fnv1a64);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        fnv1a_64_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Fnv1a64);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    fnv1a_64_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    fnv1a_64_check(
        hash_reader(Algorithm::Fnv1a64, reader).unwrap(),
        expected,
        "short reader",
    );
    fnv1a_64_check(
        Hasher::new(Algorithm::Fnv1a64)
            .digest_reader(&input[..])
            .unwrap(),
        expected,
        "digest_reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Fnv1a64.supports_parallel());
    fnv1a_64_check(
        Hasher::new(Algorithm::Fnv1a64)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_multi_megabyte_input_matches_go_hash_fnv() {
    // FNV-1a 64 of the first 4,194,319 bytes of the pattern input, from Go's
    // `hash/fnv`, and the same from Python.
    let input = common::pattern(4_194_319);
    let expected = "ae61489014ce570d";
    fnv1a_64_check(
        hash_bytes(Algorithm::Fnv1a64, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [8, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Fnv1a64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        fnv1a_64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    fnv1a_64_check(
        hash_reader(Algorithm::Fnv1a64, &input[..]).unwrap(),
        expected,
        "hash_reader",
    );
}

/// FNV-1 64, which multiplies before the XOR (RFC 9923 section 2), computed
/// here so the tests can tell it from FNV-1a.
#[cfg(feature = "fnv1a-64")]
fn fnv1_64(input: &[u8]) -> u64 {
    input
        .iter()
        .fold(0xcbf2_9ce4_8422_2325, |hash: u64, &byte| {
            hash.wrapping_mul(0x0000_0100_0000_01b3) ^ u64::from(byte)
        })
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_is_not_fnv1() {
    // FNV-1 64 of `foobar` is 340d8765a4dda9c2 in Go's `hash/fnv` (`New64`),
    // which confirms the inline FNV-1.
    assert_eq!(fnv1_64(b"foobar"), 0x340d_8765_a4dd_a9c2);
    let fnv1a = hash_bytes(Algorithm::Fnv1a64, b"foobar").unwrap();
    assert_eq!(fnv1a.to_hex(), "85944171f73967e8");
    assert_ne!(fnv1a.as_bytes(), fnv1_64(b"foobar").to_be_bytes());
    // The two agree on the empty input, where both are the offset basis, and
    // on a single zero byte, where the XOR changes nothing; the pattern
    // input starts with one.
    for input in [&b""[..], &[0]] {
        assert_eq!(
            hash_bytes(Algorithm::Fnv1a64, input).unwrap().as_bytes(),
            fnv1_64(input).to_be_bytes()
        );
    }
    for len in 2..=64 {
        let input = common::pattern(len);
        let fnv1a = hash_bytes(Algorithm::Fnv1a64, &input).unwrap();
        assert_ne!(
            fnv1a.as_bytes(),
            fnv1_64(&input).to_be_bytes(),
            "length {len}"
        );
    }
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(Algorithm::Fnv1a64.name(), "fnv1a-64");
    assert!(Algorithm::Fnv1a64.parameters().is_empty());
    assert!(!Algorithm::Fnv1a64.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(8),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Fnv1a64, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Fnv1a64);
    }
    // `simd` is accepted and changes nothing.
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::Fnv1a64, &hasher::Params::new(), &execution).unwrap();
    state.update(b"foobar").unwrap();
    fnv1a_64_check(state.finalize(), "85944171f73967e8", "with simd");
}

#[cfg(feature = "fnv1a-64")]
#[test]
fn fnv1a_64_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Fnv1a64, &hasher::Params::new());
}

/// FNV-1a 32 of the input where byte i = i % 251, for every length 0..=64.
/// Expected values from Go 1.27.1's standard library `hash/fnv` (`New32a`,
/// `Sum`, which writes the hash big-endian), and the same from a separate
/// Python implementation of the RFC 9923 pseudocode.
#[cfg(feature = "fnv1a-32")]
const FNV1A_32_ASCENDING: [&str; 65] = [
    "811c9dc5", "050c5d1f", "1076963a", "22ae7a28", "c3aa51b1", "ba1e9fef", "e835bd5e", "e4991188",
    "6bf6a41d", "0a444d0f", "2f854072", "46c47ce8", "4a509959", "51e160cf", "a7cb5166", "8d1126b8",
    "c8fff215", "6fe9fddf", "fb5a8b4a", "07895b88", "783b3501", "5a34900f", "1abed8ee", "126f8e68",
    "849d51ed", "b8a804af", "667f6a82", "f294cd48", "333f39a9", "6187d7ef", "7ad8f1f6", "4b84d038",
    "0913ad65", "8ef9c39f", "d12f241a", "85360428", "bf085d51", "2f2b1f2f", "4ae1dcbe", "798e4348",
    "c9f427bd", "805a4f8f", "b42b6252", "184c02e8", "02a858f9", "0403d74f", "b40c0f46", "d6fc40b8",
    "0619adb5", "1f6c285f", "e543a52a", "017ce4c8", "529c7721", "214f760f", "aa171d4e", "3a6363e8",
    "c976380d", "5a1a7b6f", "2db02862", "444f8288", "3c2abfc9", "ac4c2eaf", "cded4fd6", "1494ca38",
    "6d3a0905",
];

#[cfg(feature = "fnv1a-32")]
fn fnv1a_32_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Fnv1a32, "{context}");
    assert_eq!(digest.as_bytes().len(), 4, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_reference_vectors_one_shot() {
    // The empty input (the offset basis), `a` and `foobar` are test values of
    // RFC 9923 section 8.3; all values also from Go's `hash/fnv` and Python.
    let cases: &[(&[u8], &str)] = &[
        (b"", "811c9dc5"),
        (b"a", "e40c292c"),
        (b"foobar", "bf9cf968"),
        (b"abc", "1a47e90b"),
        (b"123456789", "bb86b11c"),
    ];
    for (input, expected) in cases {
        fnv1a_32_check(
            hash_bytes(Algorithm::Fnv1a32, input).unwrap(),
            expected,
            &format!("one-shot {input:?}"),
        );
    }
    fnv1a_32_check(
        Hasher::new(Algorithm::Fnv1a32).finalize(),
        "811c9dc5",
        "no update",
    );
    let million = vec![b'a'; 1_000_000];
    fnv1a_32_check(
        hash_bytes(Algorithm::Fnv1a32, &million).unwrap(),
        "8569d985",
        "one million 'a'",
    );
    for (len, expected) in FNV1A_32_ASCENDING.iter().enumerate() {
        fnv1a_32_check(
            hash_bytes(Algorithm::Fnv1a32, &common::pattern(len)).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in FNV1A_32_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Fnv1a32);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            fnv1a_32_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Fnv1a32);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        fnv1a_32_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_large_input_splits_chunks_and_readers() {
    // From Go's `hash/fnv`, and the same from Python.
    let input = common::pattern(65_600);
    let expected = "f19daafc";
    fnv1a_32_check(
        hash_bytes(Algorithm::Fnv1a32, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 7, 8, 9, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::Fnv1a32);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        fnv1a_32_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Fnv1a32);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    fnv1a_32_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    fnv1a_32_check(
        hash_reader(Algorithm::Fnv1a32, reader).unwrap(),
        expected,
        "short reader",
    );
    fnv1a_32_check(
        Hasher::new(Algorithm::Fnv1a32)
            .digest_reader(&input[..])
            .unwrap(),
        expected,
        "digest_reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Fnv1a32.supports_parallel());
    fnv1a_32_check(
        Hasher::new(Algorithm::Fnv1a32)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_multi_megabyte_input_matches_go_hash_fnv() {
    // FNV-1a 32 of the first 4,194,319 bytes of the pattern input, from Go's
    // `hash/fnv`, and the same from Python.
    let input = common::pattern(4_194_319);
    let expected = "fd68872d";
    fnv1a_32_check(
        hash_bytes(Algorithm::Fnv1a32, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [8, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Fnv1a32);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        fnv1a_32_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    fnv1a_32_check(
        hash_reader(Algorithm::Fnv1a32, &input[..]).unwrap(),
        expected,
        "hash_reader",
    );
}

/// FNV-1 32, which multiplies before the XOR (RFC 9923 section 2), computed
/// here so the tests can tell it from FNV-1a.
#[cfg(feature = "fnv1a-32")]
fn fnv1_32(input: &[u8]) -> u32 {
    input.iter().fold(0x811c_9dc5, |hash: u32, &byte| {
        hash.wrapping_mul(0x0100_0193) ^ u32::from(byte)
    })
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_is_not_fnv1() {
    // FNV-1 64 of `foobar` is 31f0b262 in Go's `hash/fnv` (`New32`),
    // which confirms the inline FNV-1.
    assert_eq!(fnv1_32(b"foobar"), 0x31f0_b262);
    let fnv1a = hash_bytes(Algorithm::Fnv1a32, b"foobar").unwrap();
    assert_eq!(fnv1a.to_hex(), "bf9cf968");
    assert_ne!(fnv1a.as_bytes(), fnv1_32(b"foobar").to_be_bytes());
    // The two agree on the empty input, where both are the offset basis, and
    // on a single zero byte, where the XOR changes nothing; the pattern
    // input starts with one.
    for input in [&b""[..], &[0]] {
        assert_eq!(
            hash_bytes(Algorithm::Fnv1a32, input).unwrap().as_bytes(),
            fnv1_32(input).to_be_bytes()
        );
    }
    for len in 2..=64 {
        let input = common::pattern(len);
        let fnv1a = hash_bytes(Algorithm::Fnv1a32, &input).unwrap();
        assert_ne!(
            fnv1a.as_bytes(),
            fnv1_32(&input).to_be_bytes(),
            "length {len}"
        );
    }
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(Algorithm::Fnv1a32.name(), "fnv1a-32");
    assert!(Algorithm::Fnv1a32.parameters().is_empty());
    assert!(!Algorithm::Fnv1a32.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(4),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Fnv1a32, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Fnv1a32);
    }
    // `simd` is accepted and changes nothing.
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::Fnv1a32, &hasher::Params::new(), &execution).unwrap();
    state.update(b"foobar").unwrap();
    fnv1a_32_check(state.finalize(), "bf9cf968", "with simd");
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Fnv1a32, &hasher::Params::new());
}

#[cfg(feature = "fnv1a-32")]
#[test]
fn fnv1a_32_is_not_the_low_half_of_fnv1a_64() {
    // FNV-1a 64 of the empty input, `a` and `foobar` (RFC 9923 section 8.3).
    let cases: &[(&[u8], &str)] = &[
        (b"", "cbf29ce484222325"),
        (b"a", "af63dc4c8601ec8c"),
        (b"foobar", "85944171f73967e8"),
    ];
    for (input, fnv1a_64) in cases {
        let fnv1a_32 = hash_bytes(Algorithm::Fnv1a32, input).unwrap().to_hex();
        assert_ne!(fnv1a_32, fnv1a_64[8..], "low half, input {input:?}");
        assert_ne!(fnv1a_32, fnv1a_64[..8], "high half, input {input:?}");
    }
    #[cfg(feature = "fnv1a-64")]
    for len in 0..=64 {
        let input = common::pattern(len);
        let narrow = hash_bytes(Algorithm::Fnv1a32, &input).unwrap();
        let wide = hash_bytes(Algorithm::Fnv1a64, &input).unwrap();
        assert_ne!(narrow.as_bytes(), &wide.as_bytes()[4..], "length {len}");
        assert_ne!(narrow.as_bytes(), &wide.as_bytes()[..4], "length {len}");
    }
}

/// MurmurHash3 x86_32 (seed 0) of every prefix length 0 to 64 of the pattern
/// input, byte `i` = `i % 251`: every tail length 0 to 3 after 0 to 16
/// blocks. Produced by this implementation after it passed SMHasher's
/// verification value (`public_murmur3_x86_32.rs`); they equal the first 65
/// lines of `tests/vectors/murmur3-x86-32/reference-lengths.tsv`, generated
/// with Apache Commons Codec 1.17.1.
#[cfg(feature = "murmur3-x86-32")]
const MURMUR3_X86_32_ASCENDING: [&str; 65] = [
    "00000000", "b7284e51", "c0a2e170", "d7d0d451", "39ecc0f4", "cbdca4cc", "02c31c90", "14497e8d",
    "73d661d1", "507ae2e7", "fb5ebad5", "fc4bbbf3", "8fa84e06", "0800f060", "ad5ec5f7", "2d95d65b",
    "dd731519", "c68de5cb", "e9533425", "cdff67e4", "442031a6", "02b27167", "1986018c", "b6ca6786",
    "0f512b8c", "17d762f4", "d5a214fd", "c6a83941", "fa94e20c", "bce56079", "aeabf074", "d66a4264",
    "3876c3ca", "7a866054", "c8adc1c1", "cee7421a", "b0fc8c52", "75e247b1", "d9428f68", "74b78624",
    "d76b73ce", "abc7bfef", "b188bc3b", "770f2997", "18e52a23", "94814906", "8bd0fc0e", "82f32631",
    "a6c55695", "a27754a3", "f358f510", "89926cab", "b449ed6a", "ed1d66b3", "eea14362", "ddc975b6",
    "292831de", "f63ce07e", "130c9e2f", "a29cd92e", "693ec649", "a96cdb3d", "1324356a", "41d3ac14",
    "0ba74e89",
];

#[cfg(feature = "murmur3-x86-32")]
fn murmur3_x86_32_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Murmur3X86_32, "{context}");
    assert_eq!(digest.as_bytes().len(), 4, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// MurmurHash3 x86_32 of `input` with `seed`, through `with_params`.
#[cfg(feature = "murmur3-x86-32")]
fn murmur3_x86_32_seeded(seed: u64, input: &[u8]) -> Digest {
    let params = hasher::Params::new().seed(seed);
    let mut state = Hasher::with_params(Algorithm::Murmur3X86_32, &params).unwrap();
    state.update(input).unwrap();
    state.finalize()
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_published_values_in_both_byte_orders() {
    // Widely published values of `MurmurHash3_x86_32`, quoted as the 32-bit
    // integer (Python `mmh3.hash` prints the same integer, signed). The
    // digest is that integer's little-endian bytes, the bytes the reference
    // writes on a little-endian machine, so its hex is the byte reverse.
    let cases: &[(u64, &[u8], u32, &str)] = &[
        (0, b"", 0, "00000000"),
        (1, b"", 0x514e_28b7, "b7284e51"),
        (0xffff_ffff, b"", 0x81f1_6f39, "396ff181"),
        (0, &[0, 0, 0, 0], 0x2362_f9de, "def96223"),
        (0, b"hello", 0x248b_fa47, "47fa8b24"),
        (0, b"foo", 0xf6a5_c420, "20c4a5f6"),
        (0, b"abc", 0xb3dd_93fa, "fa93ddb3"),
        (0, b"123456789", 0xb4fe_f382, "82f3feb4"),
        (0x9747_b28c, b"aaaa", 0x5a97_808a, "8a80975a"),
        (0x9747_b28c, b"Hello, world!", 0x2488_4cba, "ba4c8824"),
        (
            0x9747_b28c,
            b"The quick brown fox jumps over the lazy dog",
            0x2fa8_26cd,
            "cd26a82f",
        ),
    ];
    for &(seed, input, integer, hex) in cases {
        let context = format!("seed {seed:#x}, input {input:?}");
        let digest = murmur3_x86_32_seeded(seed, input);
        let bytes: [u8; 4] = digest.as_bytes().try_into().unwrap();
        assert_eq!(u32::from_le_bytes(bytes), integer, "{context}");
        assert_eq!(digest.as_bytes(), integer.to_le_bytes(), "{context}");
        murmur3_x86_32_check(digest, hex, &context);
    }
    // Seed 0 is the default, through every entry point.
    murmur3_x86_32_check(
        hash_bytes(Algorithm::Murmur3X86_32, b"hello").unwrap(),
        "47fa8b24",
        "hash_bytes",
    );
    murmur3_x86_32_check(
        Hasher::new(Algorithm::Murmur3X86_32).finalize(),
        "00000000",
        "no update",
    );
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in MURMUR3_X86_32_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        murmur3_x86_32_check(
            hash_bytes(Algorithm::Murmur3X86_32, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Murmur3X86_32);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            murmur3_x86_32_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Murmur3X86_32);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        murmur3_x86_32_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_large_input_splits_chunks_and_readers() {
    // Produced by this implementation after the verification value passed.
    let input = common::pattern(65_600);
    let expected = "4ab93352";
    murmur3_x86_32_check(
        hash_bytes(Algorithm::Murmur3X86_32, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 2, 3, 4, 5, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::Murmur3X86_32);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        murmur3_x86_32_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 37] {
        let mut state = Hasher::new(Algorithm::Murmur3X86_32);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur3_x86_32_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    murmur3_x86_32_check(
        hash_reader(Algorithm::Murmur3X86_32, reader).unwrap(),
        expected,
        "short reader",
    );
    murmur3_x86_32_check(
        Hasher::new(Algorithm::Murmur3X86_32)
            .digest_reader(&input[..])
            .unwrap(),
        expected,
        "digest_reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Murmur3X86_32.supports_parallel());
    murmur3_x86_32_check(
        Hasher::new(Algorithm::Murmur3X86_32)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_multi_megabyte_input() {
    // Of the first 4,194,319 bytes of the pattern input and of one million
    // `a` bytes, produced by this implementation after the verification
    // value passed.
    let input = common::pattern(4_194_319);
    let expected = "d5394211";
    murmur3_x86_32_check(
        hash_bytes(Algorithm::Murmur3X86_32, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Murmur3X86_32);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur3_x86_32_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    murmur3_x86_32_check(
        hash_reader(Algorithm::Murmur3X86_32, &input[..]).unwrap(),
        expected,
        "hash_reader",
    );
    murmur3_x86_32_check(
        hash_bytes(Algorithm::Murmur3X86_32, &vec![b'a'; 1_000_000]).unwrap(),
        "0df578af",
        "one million 'a'",
    );
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_seeds_1_and_max_cross_every_tail_length() {
    // Produced by this implementation after the verification value passed,
    // at the lengths of `SEED_CLASS_LENGTHS`. With seed 1 the one zero byte
    // hashes to 0: the block mix of 0 is 0, and the length 1 cancels the
    // seed before `fmix32`, which maps 0 to 0.
    common::check_seed_classes(
        Algorithm::Murmur3X86_32,
        1,
        &[
            "b7284e51", "00000000", "eadfcc5f", "af3ada49", "32abfbfd", "eb800310", "5376a7bb",
            "72d511a1", "b6914bf6", "a426c3a7", "ad59a3d4", "f91cc9f5", "999503e4", "ff83cbc5",
            "4c9bbb6c",
        ],
    );
    common::check_seed_classes(
        Algorithm::Murmur3X86_32,
        u64::from(u32::MAX),
        &[
            "396ff181", "04c39579", "7e9f4552", "b860d35e", "9c032d09", "e35201e8", "60e0d69f",
            "c14189a9", "741d50e4", "43bb9001", "10ffa1ed", "9e7e1bbc", "68440624", "eefb998f",
            "29133af3",
        ],
    );
    common::check_long_seeded(
        Algorithm::Murmur3X86_32,
        &[
            (1, 65_549, "f665c437"),
            (1, 1_000_003, "9016bd76"),
            (0x9747_b28c, 65_549, "4b05e8d0"),
            (0x9747_b28c, 1_000_003, "57fd14a8"),
            (0xFFFF_FFFF, 65_549, "563c2a54"),
            (0xFFFF_FFFF, 1_000_003, "e767ad71"),
        ],
    );
    assert_ne!(
        murmur3_x86_32_seeded(1, b"hello"),
        hash_bytes(Algorithm::Murmur3X86_32, b"hello").unwrap()
    );
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_seed_above_32_bits_is_rejected_not_truncated() {
    for seed in [
        u64::from(u32::MAX) + 1,
        0x1_0000_0001,
        0x9747_b28c_9747_b28c,
        u64::MAX,
    ] {
        let params = hasher::Params::new().seed(seed);
        let error = Hasher::with_params(Algorithm::Murmur3X86_32, &params)
            .err()
            .unwrap_or_else(|| panic!("seed {seed:#x} was accepted"));
        assert_eq!(
            error,
            hasher::ParamError::InvalidSeed {
                algorithm: Algorithm::Murmur3X86_32,
                max: 4_294_967_295,
                actual: seed,
            }
        );
        assert_eq!(error.algorithm(), Algorithm::Murmur3X86_32);
        assert_eq!(error.parameter(), hasher::Parameter::Seed);
        assert_eq!(
            error.to_string(),
            format!("murmur3-x86-32 takes a seed of at most 4294967295, not {seed}")
        );
        let execution = hasher::Execution::new().simd(true);
        assert_eq!(
            Hasher::with_execution(Algorithm::Murmur3X86_32, &params, &execution).err(),
            Some(error)
        );
    }
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_takes_only_the_seed_and_has_no_back_end() {
    assert_eq!(Algorithm::Murmur3X86_32.name(), "murmur3-x86-32");
    assert_eq!(
        Algorithm::Murmur3X86_32.parameters(),
        [hasher::Parameter::Seed]
    );
    assert!(!Algorithm::Murmur3X86_32.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(4),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Murmur3X86_32, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Murmur3X86_32);
    }
    // `simd` is accepted and changes nothing.
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::Murmur3X86_32, &hasher::Params::new(), &execution)
            .unwrap();
    state.update(b"hello").unwrap();
    murmur3_x86_32_check(state.finalize(), "47fa8b24", "with simd");
}

#[cfg(feature = "murmur3-x86-32")]
#[test]
fn murmur3_x86_32_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().seed(u64::from(u32::MAX)),
    ] {
        common::check_reader_boundaries(Algorithm::Murmur3X86_32, &params);
    }
}

/// MurmurHash3 x64_128 (seed 0) of every prefix length 0 to 64 of the
/// pattern input: every tail length 0 to 15 after 0 to 4 blocks. Produced by
/// this implementation after it passed SMHasher's verification value
/// (`public_murmur3_x64_128.rs`); they equal the first 65 lines of
/// `tests/vectors/murmur3-x64-128/reference-lengths.tsv`, generated with
/// Apache Commons Codec 1.17.1.
#[cfg(feature = "murmur3-x64-128")]
const MURMUR3_X64_128_ASCENDING: [&str; 65] = [
    "00000000000000000000000000000000",
    "b55cff6ee5ab10468335f878aa2d6251",
    "4c26ab8dc5f5b37c44e0c26e32013cf0",
    "bee653ef2fa172b8b696b352c25562fb",
    "10afdf0dae94c5e1e2fdc213bd05d6d3",
    "3640f9a6d48cee41f6230c635e15d0f8",
    "3c04f5a4bb3a9866a02c51160b24e057",
    "680d4bca87694cbd87c725bdd4dd3a61",
    "c82f8ed6bde1a747c7dc31ec02eee660",
    "322d816e0fcbb4fbb9ff00021d75de78",
    "63e4589ee825cacf7620ad72c4134325",
    "884f56c7474f7bc5b01b71208dea6569",
    "caa51292e6a75db34653f7ec46f17580",
    "c2415fc5f2d9524bfcd8a6af9e86ff84",
    "646d9035ee33a95fdfc90f387325780d",
    "e92549fd98152347e97dc688ee6d84cd",
    "303f9091b524494445e82f76566490ab",
    "0ec2e79f0ff4765c24a8da9e6b025fc1",
    "7bc4e9bad1e448165febb90b188426ce",
    "6301a36455a465a6dc1faebf60794f95",
    "4b9536577053d2a37a9c7b6c25061f5a",
    "0312d428a03dd1cdcbe7a22dfc0ec56b",
    "712ac127bff3f84562561e6073a33017",
    "db8135156f37a1b941492ab4931c4526",
    "dedfb27562844e73529efbbbab7e7094",
    "cb82e92eb57cbe3bfc9fefbe3354d3a2",
    "726f2202fedc15a5787dc4fcdc680c2e",
    "ed2e594d8802161119b51ddc48197428",
    "3c8105ee62ff14dc8bcb6745bb502066",
    "1acf1815b194e4aa76e1cf8cf7129e64",
    "e301a2380d0869f0196bd2e37f68f322",
    "94d02ca3e1d33d05905400b4ef9ae59e",
    "0f502fb622906dc65111c3346e0a051c",
    "1246bafa1b28417d0ba3d6a77380ac55",
    "c37dba8a273f51b0c2ea8703f617bed9",
    "cea7543bc072117910403edae512d8bc",
    "303656299a05332052bfd5bd6a3ec2d9",
    "20d802dd5ead7451b0cd03c799538480",
    "14cb167d5b641b681a1fa0bf98bf121e",
    "c0a0ad8bf4cc60196735a175955a2f1b",
    "64808c41d854a0c3ad124c9730ca01a0",
    "4a3fd94451243f9a43caace2963fdd58",
    "097fa343c1f43479f10bb0eac7d90747",
    "ab6ebc119308481c90874831f5a2474d",
    "6de08d6274a28b944f56c19a9c58e3c2",
    "4fb3c0d4f4b12e56b7abf2cc11e5be8a",
    "6492f9713c1bd060955e5a53f5872bfc",
    "82489b087c630f8a8c856ed941659776",
    "f427780c64bc724fb68004a283e1ea29",
    "1718d6854af8f3cbd96b24f5727022ed",
    "854d3e9b4941d5e0c1fea22a03bd9827",
    "51b58b4875fcdb4818bda421b7c2402f",
    "790f3f3292cc8536e97fdb44adef2ac4",
    "f6afcd4d98e5bad3acdf67d860bf7ab2",
    "389006177c26de075a4f127094c663b9",
    "d9370c9f6414d1bc3167463e97694b69",
    "94a3e130cd4d862d28dd2498c24686f0",
    "ae353e611680ace76510a83fffd9dba3",
    "cf20b0d667b9d0dbddcc0f893c128014",
    "66194f212d8c54e657c4b6e424df1fab",
    "3f928f4f776d999835e2f93bbbb5d716",
    "e0cc7063828430317916b12673141b42",
    "c55348616be11b15130b5047d22043ce",
    "94600734460da3996743c2d4a1c6a4ed",
    "0123818d2d52d5ffa18e3356eb3822a2",
];

#[cfg(feature = "murmur3-x64-128")]
fn murmur3_x64_128_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Murmur3X64_128, "{context}");
    assert_eq!(digest.as_bytes().len(), 16, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// MurmurHash3 x64_128 of `input` with `seed`, through `with_params`.
#[cfg(feature = "murmur3-x64-128")]
fn murmur3_x64_128_seeded(seed: u64, input: &[u8]) -> Digest {
    let params = hasher::Params::new().seed(seed);
    let mut state = Hasher::with_params(Algorithm::Murmur3X64_128, &params).unwrap();
    state.update(input).unwrap();
    state.finalize()
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_published_values_in_both_forms() {
    // Widely published values of `MurmurHash3_x64_128` with seed 0: for
    // `hello`, the two signed 64-bit halves Python's `mmh3.hash64` prints,
    // (-3758069500696749310, 6565844092913065241); for the fox sentence, the
    // hex Guava's `HashCode.toString()` prints. The digest is `h1` then
    // `h2`, each little-endian.
    let cases: &[(&[u8], i64, i64, &str)] = &[
        (b"", 0, 0, "00000000000000000000000000000000"),
        (
            b"hello",
            -3_758_069_500_696_749_310,
            6_565_844_092_913_065_241,
            "029bbd41b3a7d8cb191dae486a901e5b",
        ),
        (
            b"The quick brown fox jumps over the lazy dog",
            0xe34b_bc7b_bc07_1b6c_u64 as i64,
            0x7a43_3ca9_c49a_9347,
            "6c1b07bc7bbc4be347939ac4a93c437a",
        ),
    ];
    for &(input, h1, h2, hex) in cases {
        let context = format!("input {input:?}");
        let digest = hash_bytes(Algorithm::Murmur3X64_128, input).unwrap();
        let bytes = digest.as_bytes();
        assert_eq!(
            i64::from_le_bytes(bytes[..8].try_into().unwrap()),
            h1,
            "{context}"
        );
        assert_eq!(
            i64::from_le_bytes(bytes[8..].try_into().unwrap()),
            h2,
            "{context}"
        );
        murmur3_x64_128_check(digest, hex, &context);
    }
    murmur3_x64_128_check(
        Hasher::new(Algorithm::Murmur3X64_128).finalize(),
        "00000000000000000000000000000000",
        "no update",
    );
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in MURMUR3_X64_128_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        murmur3_x64_128_check(
            hash_bytes(Algorithm::Murmur3X64_128, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Murmur3X64_128);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            murmur3_x64_128_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Murmur3X64_128);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        murmur3_x64_128_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_large_input_splits_chunks_and_readers() {
    // Produced by this implementation after the verification value passed.
    let input = common::pattern(65_600);
    let expected = "cdfd5116fac4cf5fa75bf16e4b10af68";
    murmur3_x64_128_check(
        hash_bytes(Algorithm::Murmur3X64_128, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [
        1, 7, 8, 9, 15, 16, 17, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Murmur3X64_128);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        murmur3_x64_128_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [7, 9, 17, 37] {
        let mut state = Hasher::new(Algorithm::Murmur3X64_128);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur3_x64_128_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    murmur3_x64_128_check(
        hash_reader(Algorithm::Murmur3X64_128, reader).unwrap(),
        expected,
        "short reader",
    );
    murmur3_x64_128_check(
        Hasher::new(Algorithm::Murmur3X64_128)
            .digest_reader(&input[..])
            .unwrap(),
        expected,
        "digest_reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Murmur3X64_128.supports_parallel());
    murmur3_x64_128_check(
        Hasher::new(Algorithm::Murmur3X64_128)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_multi_megabyte_input() {
    // Of the first 4,194,319 bytes of the pattern input and of one million
    // `a` bytes, produced by this implementation after the verification
    // value passed.
    let input = common::pattern(4_194_319);
    let expected = "73d9259a7943dcc9419126e6e3562e3c";
    murmur3_x64_128_check(
        hash_bytes(Algorithm::Murmur3X64_128, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Murmur3X64_128);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur3_x64_128_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    murmur3_x64_128_check(
        hash_reader(Algorithm::Murmur3X64_128, &input[..]).unwrap(),
        expected,
        "hash_reader",
    );
    murmur3_x64_128_check(
        hash_bytes(Algorithm::Murmur3X64_128, &vec![b'a'; 1_000_000]).unwrap(),
        "2ea511ec04d5a6e089b4df9789c62eb7",
        "one million 'a'",
    );
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_seeds_1_and_max_cross_every_tail_length() {
    // Produced by this implementation after the verification value passed,
    // at the lengths of `SEED_CLASS_LENGTHS`. With seed 1 the one zero byte
    // hashes to 0, as in MurmurHash3 x86_32: the lane mix of 0 is 0, the
    // length 1 cancels the seed in both halves, and `fmix64` maps 0 to 0.
    // The largest seed is `0xffffffff` in both 64-bit halves.
    common::check_seed_classes(
        Algorithm::Murmur3X64_128,
        1,
        &[
            "b55cff6ee5ab10468335f878aa2d6251",
            "00000000000000000000000000000000",
            "9d779d60b952e53b63ae91ec563f68b1",
            "9360a0942f57993980fb7465e351fe25",
            "35f86a85fa62a84c9cbeff4f394438f1",
            "a2ae89ced0c7c2fe4a90b9a2e9ae8aed",
            "14a2bdebd36a15968a3c0331620ab1e2",
            "99734e8135ef11daaa4bad09bd880557",
            "e0c18015165332581f415ae76b0ae879",
            "eee7b92e050ea72f06bb5cb2abe2692c",
            "e7e36aae3a1e8bb7f84914a841c894cc",
            "6c84eda63e5bb9078ac878540a2697b4",
            "d45102a78e68c2551a7d84c059a87fe4",
            "14f35a0d9b8186873cd848091ee0c3c0",
            "1fe7f4ed8c68a9f77904f0570068e2d8",
        ],
    );
    common::check_seed_classes(
        Algorithm::Murmur3X64_128,
        u64::from(u32::MAX),
        &[
            "ecc93b9d4ddff16a6b44e61e12217485",
            "e650727c008cfa979700606114905669",
            "952815e9e6d5050316c5c9b0e13c5730",
            "b5919b4aac89dca0c9b4596d3c878d87",
            "a5e929a6efdbdc44a07375c68cfe0c95",
            "7ceae3c6a86922b038b731d471b9d364",
            "bf05c08a938e29751e3b1bedd63c8726",
            "6a3541d6b438d8c8103a9b10516add6e",
            "70f037a905539c1a0b46d0c8d0a1d161",
            "52516d8fff75b2533c9cfc6143ca66cf",
            "1be53d6f177f182fe571b57860384ca8",
            "84dacfe28ff678d06d281836a2fc510c",
            "04f4c5af7d35af3fd46a9c9df68b517d",
            "6fefd50a781614f048f9cf9b7f3e375d",
            "a6ea3bbbc54c891e79dfe76aa11b1172",
        ],
    );
    common::check_long_seeded(
        Algorithm::Murmur3X64_128,
        &[
            (1, 65_549, "71d56a105e90bd665345f53c0d56e4b3"),
            (1, 1_000_003, "322294d42ff25142f35d74fc793dbd02"),
            (0x9747_b28c, 65_549, "04bd455f6b3334bb760680574f74c69b"),
            (0x9747_b28c, 1_000_003, "603d1a488b5eadedb06e72cb9313e32b"),
            (0xFFFF_FFFF, 65_549, "b7999e8bdc06060b178e7cccf662d736"),
            (0xFFFF_FFFF, 1_000_003, "e4c7240cb6bee13332cbc6b802072f5e"),
        ],
    );
    assert_ne!(
        murmur3_x64_128_seeded(1, b"hello"),
        hash_bytes(Algorithm::Murmur3X64_128, b"hello").unwrap()
    );
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_seed_above_32_bits_is_rejected_not_truncated() {
    for seed in [u64::from(u32::MAX) + 1, 0x1_0000_0001, u64::MAX] {
        let params = hasher::Params::new().seed(seed);
        let error = Hasher::with_params(Algorithm::Murmur3X64_128, &params)
            .err()
            .unwrap_or_else(|| panic!("seed {seed:#x} was accepted"));
        assert_eq!(
            error,
            hasher::ParamError::InvalidSeed {
                algorithm: Algorithm::Murmur3X64_128,
                max: 4_294_967_295,
                actual: seed,
            }
        );
        assert_eq!(error.parameter(), hasher::Parameter::Seed);
        assert_eq!(
            error.to_string(),
            format!("murmur3-x64-128 takes a seed of at most 4294967295, not {seed}")
        );
        let execution = hasher::Execution::new().simd(true);
        assert_eq!(
            Hasher::with_execution(Algorithm::Murmur3X64_128, &params, &execution).err(),
            Some(error)
        );
    }
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_takes_only_the_seed_and_has_no_back_end() {
    assert_eq!(Algorithm::Murmur3X64_128.name(), "murmur3-x64-128");
    assert_eq!(
        Algorithm::Murmur3X64_128.parameters(),
        [hasher::Parameter::Seed]
    );
    assert!(!Algorithm::Murmur3X64_128.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(16),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Murmur3X64_128, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Murmur3X64_128);
    }
    // `simd` is accepted and changes nothing.
    let execution = hasher::Execution::new().simd(true);
    let mut state = Hasher::with_execution(
        Algorithm::Murmur3X64_128,
        &hasher::Params::new(),
        &execution,
    )
    .unwrap();
    state.update(b"hello").unwrap();
    murmur3_x64_128_check(
        state.finalize(),
        "029bbd41b3a7d8cb191dae486a901e5b",
        "with simd",
    );
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().seed(u64::from(u32::MAX)),
    ] {
        common::check_reader_boundaries(Algorithm::Murmur3X64_128, &params);
    }
}

#[cfg(feature = "murmur3-x64-128")]
#[test]
fn murmur3_x64_128_is_unrelated_to_x86_32() {
    // MurmurHash3 x86_32 of `hello`, `abc` and `123456789` (published
    // values, as digest bytes): no 4-byte window of the 128-bit digest
    // equals them.
    let cases: &[(&[u8], &str)] = &[
        (b"hello", "47fa8b24"),
        (b"abc", "fa93ddb3"),
        (b"123456789", "82f3feb4"),
    ];
    for (input, narrow) in cases {
        let wide = hash_bytes(Algorithm::Murmur3X64_128, input).unwrap();
        let narrow = decode_hex(narrow);
        assert!(
            !wide.as_bytes().windows(4).any(|window| window == narrow),
            "input {input:?}"
        );
    }
    #[cfg(feature = "murmur3-x86-32")]
    for len in 1..=64 {
        let input = common::pattern(len);
        let narrow = hash_bytes(Algorithm::Murmur3X86_32, &input).unwrap();
        let wide = hash_bytes(Algorithm::Murmur3X64_128, &input).unwrap();
        assert!(
            !wide
                .as_bytes()
                .windows(4)
                .any(|window| window == narrow.as_bytes()),
            "length {len}"
        );
    }
}

#[cfg(feature = "sm3")]
const SM3: Algorithm = Algorithm::Sm3;

#[cfg(feature = "sm3")]
fn sm3_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), SM3, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Checks `input` one-shot, split at every position (with an empty update in
/// between) and one byte at a time.
#[cfg(feature = "sm3")]
fn sm3_check_all_splits(input: &[u8], expected: &str, context: &str) {
    sm3_check(hash_bytes(SM3, input).unwrap(), expected, context);
    for split in 0..=input.len() {
        let mut state = Hasher::new(SM3);
        state.update(&input[..split]).unwrap();
        state.update(&[]).unwrap();
        state.update(&input[split..]).unwrap();
        sm3_check(
            state.finalize(),
            expected,
            &format!("{context}, split at {split}"),
        );
    }
    let mut state = Hasher::new(SM3);
    for byte in input.chunks(1) {
        state.update(byte).unwrap();
    }
    sm3_check(
        state.finalize(),
        expected,
        &format!("{context}, one-byte updates"),
    );
}

/// The two examples of GB/T 32905-2016 (Appendix A of
/// draft-sca-cfrg-sm3-02): "abc", one block, and "abcd" sixteen times, 64
/// bytes, which needs a second block for the padding. Both confirmed with
/// Python 3.14.8 hashlib.new("sm3") (OpenSSL 3.5.9) and OpenSSL 4.1.0
/// `dgst -sm3`, which also gave the other values here.
#[cfg(feature = "sm3")]
#[test]
fn sm3_standard_examples_and_short_messages() {
    let abcd16 = b"abcd".repeat(16);
    let cases: &[(&[u8], &str)] = &[
        (
            b"abc",
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        ),
        (
            &abcd16,
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        ),
        (
            b"",
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
        ),
        (
            b"a",
            "623476ac18f65a2909e43c7fec61b49c7e764a91a18ccb82f1917a29c86c5e88",
        ),
        (
            b"message digest",
            "c522a942e89bd80d97dd666e7a5531b36188c9817149e9b258dfe51ece98ed77",
        ),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "b80fe97a4da24afc277564f66a359ef440462ad28dcc6d63adb24d5c20a61595",
        ),
    ];
    for (input, expected) in cases {
        sm3_check_all_splits(input, expected, &format!("{input:?}"));
    }
}

/// Byte i = i % 251, on both sides of the 56-byte padding limit and the
/// 64-byte block, for one and two blocks. Values from
/// `tests/vectors/sm3/reference-lengths.tsv` (Python hashlib, cross-checked
/// with OpenSSL 4.1.0).
#[cfg(feature = "sm3")]
#[test]
fn sm3_padding_boundaries_and_splits() {
    let padding_vectors: &[(usize, &str)] = &[
        (
            55,
            "a79cf9dcee3404abf7f769698201647fd9d3ff61d629d0f58bb4b5579a427db8",
        ),
        (
            56,
            "62f7363b15f4de76dd925c493b9d6d00d4ba0ef2a1f334c1d0f13b293aeb40d1",
        ),
        (
            57,
            "441f67cc31781dd2986fc612b92dfade871d81357f2487f5c86d94a8c6778d82",
        ),
        (
            63,
            "6165e4cbb15cde01c6226e0015a47f710f8f8e1f2c296700033bb34d9212109c",
        ),
        (
            64,
            "93566f236d157aae078d1ddb5cebdbba1520b5142e22a8915564345ba2ae1d63",
        ),
        (
            65,
            "c886e6814be748285a10b28ae62ddacd85db830cd2cf3a2bfa2f729c15f63618",
        ),
        (
            119,
            "8f3ea392a89a7119982d6634660db1a95f35d68267a2235e3255998a857f4fbf",
        ),
        (
            120,
            "6babee35e6a1515af9d6255109c24f3c08897829422c6225d235fd4c8527e9ec",
        ),
        (
            121,
            "501bf851d9377e2f02e6dc2da58795b5a7337d94efbea64bcbaf0b3df11e240c",
        ),
        (
            127,
            "bca3436d828517a6a6893a9e309e06e7b7b29c6e3f78b4814b23efe149962980",
        ),
        (
            128,
            "a9e7985473ca09df1510d83b572f72375430756c4a661b00724afeb8b75dd0a5",
        ),
        (
            129,
            "2783a0e9b3767a694f90027806e392ae959d919baed7ceca40c7c8077711cb7b",
        ),
    ];
    for &(len, expected) in padding_vectors {
        sm3_check_all_splits(&common::pattern(len), expected, &format!("length {len}"));
    }
}

/// One million `a`, confirmed with Python 3.14.8 hashlib.new("sm3")
/// (OpenSSL 3.5.9) and OpenSSL 4.1.0 `dgst -sm3`.
#[cfg(feature = "sm3")]
#[test]
fn sm3_one_million_a() {
    let million = vec![b'a'; 1_000_000];
    let expected = "c8aaf89429554029e231941a2acc0ad61ff2a5acd8fadd25847a3a732b3b02c3";
    sm3_check(hash_bytes(SM3, &million).unwrap(), expected, "one update");
    let mut state = Hasher::new(SM3);
    for chunk in million.chunks(4093) {
        state.update(chunk).unwrap();
    }
    sm3_check(state.finalize(), expected, "4093-byte chunks");
    sm3_check(
        hash_reader(SM3, &million[..]).unwrap(),
        expected,
        "slice reader",
    );
}

#[cfg(feature = "sm3")]
#[test]
fn sm3_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    let expected = hash_bytes(SM3, &input).unwrap();
    for split in [
        1, 55, 56, 63, 64, 65, 119, 120, 128, 32767, 32768, 32769, 65535, 65536,
    ] {
        let mut state = Hasher::new(SM3);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(SM3);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        Hasher::new(SM3).digest_reader(reader).unwrap(),
        expected,
        "short reader"
    );
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(hash_reader(SM3, reader).unwrap(), expected, "hash_reader");
}

#[cfg(feature = "sm3")]
#[test]
fn sm3_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(SM3.name(), "sm3");
    assert_eq!(SM3.parameters(), &[]);
    assert!(!SM3.supports_parallel());
    assert!(!SM3.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(32),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(SM3, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: SM3,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        SM3,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    sm3_check(
        state.finalize(),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        "with simd",
    );
}

#[cfg(feature = "sm3")]
#[test]
fn sm3_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(SM3, &hasher::Params::new());
}

/// SM3 has the shape of SHA-256 (64-byte blocks, big-endian words, a 256-bit
/// digest) but none of its values.
#[cfg(all(feature = "sm3", feature = "sha256"))]
#[test]
fn sm3_differs_from_sha256() {
    for len in [0, 3, 55, 56, 64, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(SM3, &input).unwrap().as_bytes(),
            hash_bytes(SHA256, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

#[cfg(feature = "ripemd160")]
const RIPEMD160: Algorithm = Algorithm::Ripemd160;

#[cfg(feature = "ripemd160")]
fn ripemd160_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), RIPEMD160, "{context}");
    assert_eq!(digest.as_bytes().len(), 20, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Checks `input` one-shot, split at every position (with an empty update in
/// between) and one byte at a time.
#[cfg(feature = "ripemd160")]
fn ripemd160_check_all_splits(input: &[u8], expected: &str, context: &str) {
    ripemd160_check(hash_bytes(RIPEMD160, input).unwrap(), expected, context);
    for split in 0..=input.len() {
        let mut state = Hasher::new(RIPEMD160);
        state.update(&input[..split]).unwrap();
        state.update(&[]).unwrap();
        state.update(&input[split..]).unwrap();
        ripemd160_check(
            state.finalize(),
            expected,
            &format!("{context}, split at {split}"),
        );
    }
    let mut state = Hasher::new(RIPEMD160);
    for byte in input.chunks(1) {
        state.update(byte).unwrap();
    }
    ripemd160_check(
        state.finalize(),
        expected,
        &format!("{context}, one-byte updates"),
    );
}

/// The test values on the authors' RIPEMD-160 page (Bosselaers), each
/// confirmed with Python 3.14.8 hashlib.new("ripemd160") (OpenSSL 3.5.9) and
/// OpenSSL 4.1.0 `dgst -ripemd160`. One million `a` is in
/// `ripemd160_one_million_a`.
#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_published_test_values() {
    let eight = b"1234567890".repeat(8);
    let cases: &[(&[u8], &str)] = &[
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (
            b"message digest",
            "5d0689ef49d2fae572b881b123a85ffa21595f36",
        ),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "b0e20b6e3116640286ed3a87a5713079b21f5189",
        ),
        (&eight, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    ];
    for (input, expected) in cases {
        ripemd160_check_all_splits(input, expected, &format!("{input:?}"));
    }
}

/// Byte i = i % 251, on both sides of the 56-byte padding limit and the
/// 64-byte block, for one and two blocks. Values from
/// `tests/vectors/ripemd160/reference-lengths.tsv` (Python hashlib,
/// cross-checked with OpenSSL 4.1.0).
#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_padding_boundaries_and_splits() {
    let padding_vectors: &[(usize, &str)] = &[
        (55, "3c86963b3ff646a65ae42996e9664c747cc7e5e6"),
        (56, "ebdd79cfd4fd9949ef8089673d2620427f487cfb"),
        (57, "635b0d05be254d82503a9e1db7647dd1b5d5d6bf"),
        (63, "6d31d3d634b4a7aa15914c239576eb1956f2d9a4"),
        (64, "2581f5e9f957b44b0fa24d31996de47409dd1e0f"),
        (65, "109949b95341eeea7365e8ac4d0d3883d98f709a"),
        (119, "ad430b4283203a7b7f338b9d252dfdbf807402bf"),
        (120, "b89cdc109009f1982c8b34fca446953584d3f6c4"),
        (121, "8030cc5a4f55566958a5bfca97cb6f40b9c19279"),
        (127, "2be8e565e24a87171f0700ecafa3c2942c97023e"),
        (128, "7c4d36070c1e1176b2960a1b0dd2319d547cf8eb"),
        (129, "1f15f104f445db8ef02bb601a67e60c373377fa6"),
    ];
    for &(len, expected) in padding_vectors {
        ripemd160_check_all_splits(&common::pattern(len), expected, &format!("length {len}"));
    }
}

/// One million `a`, the last test value on the authors' page, confirmed with
/// Python 3.14.8 hashlib and OpenSSL 4.1.0 `dgst -ripemd160`.
#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_one_million_a() {
    let million = vec![b'a'; 1_000_000];
    let expected = "52783243c1697bdbe16d37f97f68f08325dc1528";
    ripemd160_check(
        hash_bytes(RIPEMD160, &million).unwrap(),
        expected,
        "one update",
    );
    let mut state = Hasher::new(RIPEMD160);
    for chunk in million.chunks(4093) {
        state.update(chunk).unwrap();
    }
    ripemd160_check(state.finalize(), expected, "4093-byte chunks");
    ripemd160_check(
        hash_reader(RIPEMD160, &million[..]).unwrap(),
        expected,
        "slice reader",
    );
}

#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    let expected = hash_bytes(RIPEMD160, &input).unwrap();
    for split in [
        1, 55, 56, 63, 64, 65, 119, 120, 128, 32767, 32768, 32769, 65535, 65536,
    ] {
        let mut state = Hasher::new(RIPEMD160);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(RIPEMD160);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        Hasher::new(RIPEMD160).digest_reader(reader).unwrap(),
        expected,
        "short reader"
    );
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(RIPEMD160, reader).unwrap(),
        expected,
        "hash_reader"
    );
}

#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(RIPEMD160.name(), "ripemd160");
    assert_eq!(RIPEMD160.parameters(), &[]);
    assert!(!RIPEMD160.supports_parallel());
    assert!(!RIPEMD160.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(20),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(RIPEMD160, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: RIPEMD160,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        RIPEMD160,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    ripemd160_check(
        state.finalize(),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
        "with simd",
    );
}

#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(RIPEMD160, &hasher::Params::new());
}

/// RIPEMD-160 and SHA-1 both give 160 bits from 64-byte blocks and share
/// four of their five initial words, but no digest.
#[cfg(feature = "ripemd160")]
#[test]
fn ripemd160_differs_from_sha1() {
    // SHA-1 of `abc` (FIPS 180-4).
    assert_ne!(
        hash_bytes(RIPEMD160, b"abc").unwrap().to_hex(),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    #[cfg(feature = "sha1")]
    for len in [0, 3, 55, 56, 64, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(RIPEMD160, &input).unwrap().as_bytes(),
            hash_bytes(SHA1, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

#[cfg(feature = "md4")]
const MD4: Algorithm = Algorithm::Md4;

#[cfg(feature = "md4")]
fn md4_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), MD4, "{context}");
    assert_eq!(digest.as_bytes().len(), 16, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Checks `input` one-shot, split at every position (with an empty update in
/// between) and one byte at a time.
#[cfg(feature = "md4")]
fn md4_check_all_splits(input: &[u8], expected: &str, context: &str) {
    md4_check(hash_bytes(MD4, input).unwrap(), expected, context);
    for split in 0..=input.len() {
        let mut state = Hasher::new(MD4);
        state.update(&input[..split]).unwrap();
        state.update(&[]).unwrap();
        state.update(&input[split..]).unwrap();
        md4_check(
            state.finalize(),
            expected,
            &format!("{context}, split at {split}"),
        );
    }
    let mut state = Hasher::new(MD4);
    for byte in input.chunks(1) {
        state.update(byte).unwrap();
    }
    md4_check(
        state.finalize(),
        expected,
        &format!("{context}, one-byte updates"),
    );
}

/// The RFC 1320 appendix A.5 test suite, each value confirmed with OpenSSL
/// 4.1.0 `dgst -md4 -provider legacy` and LibreSSL 3.3.6 `dgst -md4`.
#[cfg(feature = "md4")]
#[test]
fn md4_rfc_1320_test_suite() {
    let eight = b"1234567890".repeat(8);
    let cases: &[(&[u8], &str)] = &[
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "d79e1c308aa5bbcdeea8ed63df412da9",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "043f8582f241db351ce627e153e7f0e4",
        ),
        (&eight, "e33b4ddc9c38f2199c3e7b164fcc0536"),
    ];
    for (input, expected) in cases {
        md4_check_all_splits(input, expected, &format!("{input:?}"));
    }
}

/// Byte i = i % 251, on both sides of the 56-byte padding limit and the
/// 64-byte block, for one and two blocks. Values from
/// `tests/vectors/md4/reference-lengths.tsv` (OpenSSL 4.1.0, cross-checked
/// with LibreSSL 3.3.6).
#[cfg(feature = "md4")]
#[test]
fn md4_padding_boundaries_and_splits() {
    let padding_vectors: &[(usize, &str)] = &[
        (55, "cc8a7f2bd608e3eeecb7f121d13bea55"),
        (56, "b8e94b6408bbfa6ec9805bf21bc05cbd"),
        (57, "6aec85410412ff54078a9fc72a55ace5"),
        (63, "54ba4472fcd03e99cf28f90eed9f2ae0"),
        (64, "2de6578f0e7898fa17acd84b79685d3a"),
        (65, "3a4f2ca37eebdf6dc99a6155517b74fc"),
        (119, "9c1067170940ce8f8e4745d362675fab"),
        (120, "c5bb35660e3d0a286a96ea3aa4922b3c"),
        (121, "8f3b6351623a0e482b57525474dc703a"),
        (127, "2067886da4bde10a94b971cd740b0aab"),
        (128, "e1275970eb67d2d996e6e658270aa149"),
        (129, "86b10799b87d6daea389f034784e421e"),
    ];
    for &(len, expected) in padding_vectors {
        md4_check_all_splits(&common::pattern(len), expected, &format!("length {len}"));
    }
}

/// One million `a`, which the RFC does not list, from OpenSSL 4.1.0
/// `dgst -md4 -provider legacy`, confirmed with LibreSSL 3.3.6 `dgst -md4`.
#[cfg(feature = "md4")]
#[test]
fn md4_one_million_a() {
    let million = vec![b'a'; 1_000_000];
    let expected = "bbce80cc6bb65e5c6745e30d4eeca9a4";
    md4_check(hash_bytes(MD4, &million).unwrap(), expected, "one update");
    let mut state = Hasher::new(MD4);
    for chunk in million.chunks(4093) {
        state.update(chunk).unwrap();
    }
    md4_check(state.finalize(), expected, "4093-byte chunks");
    md4_check(
        hash_reader(MD4, &million[..]).unwrap(),
        expected,
        "slice reader",
    );
}

#[cfg(feature = "md4")]
#[test]
fn md4_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    let expected = hash_bytes(MD4, &input).unwrap();
    for split in [
        1, 55, 56, 63, 64, 65, 119, 120, 128, 32767, 32768, 32769, 65535, 65536,
    ] {
        let mut state = Hasher::new(MD4);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(MD4);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        Hasher::new(MD4).digest_reader(reader).unwrap(),
        expected,
        "short reader"
    );
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(hash_reader(MD4, reader).unwrap(), expected, "hash_reader");
}

#[cfg(feature = "md4")]
#[test]
fn md4_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(MD4.name(), "md4");
    assert_eq!(MD4.parameters(), &[]);
    assert!(!MD4.supports_parallel());
    assert!(!MD4.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(16),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(MD4, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: MD4,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        MD4,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    md4_check(
        state.finalize(),
        "a448017aaf21d8525fc10ae87aa6729d",
        "with simd",
    );
}

#[cfg(feature = "md4")]
#[test]
fn md4_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(MD4, &hasher::Params::new());
}

/// MD4 and MD5 share the block layout, the padding and the initial value,
/// but no digest.
#[cfg(feature = "md4")]
#[test]
fn md4_differs_from_md5() {
    // MD5 of `abc` (RFC 1321 appendix A.5).
    assert_ne!(
        hash_bytes(MD4, b"abc").unwrap().to_hex(),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    #[cfg(feature = "md5")]
    for len in [0, 3, 55, 56, 64, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(MD4, &input).unwrap().as_bytes(),
            hash_bytes(MD5, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

#[cfg(feature = "whirlpool")]
const WHIRLPOOL: Algorithm = Algorithm::Whirlpool;

#[cfg(feature = "whirlpool")]
fn whirlpool_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), WHIRLPOOL, "{context}");
    assert_eq!(digest.as_bytes().len(), 64, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// Checks `input` one-shot, split at every position (with an empty update in
/// between) and one byte at a time.
#[cfg(feature = "whirlpool")]
fn whirlpool_check_all_splits(input: &[u8], expected: &str, context: &str) {
    whirlpool_check(hash_bytes(WHIRLPOOL, input).unwrap(), expected, context);
    for split in 0..=input.len() {
        let mut state = Hasher::new(WHIRLPOOL);
        state.update(&input[..split]).unwrap();
        state.update(&[]).unwrap();
        state.update(&input[split..]).unwrap();
        whirlpool_check(
            state.finalize(),
            expected,
            &format!("{context}, split at {split}"),
        );
    }
    let mut state = Hasher::new(WHIRLPOOL);
    for byte in input.chunks(1) {
        state.update(byte).unwrap();
    }
    whirlpool_check(
        state.finalize(),
        expected,
        &format!("{context}, one-byte updates"),
    );
}

/// The first eight ISO/IEC 10118-3 examples of the reference package's
/// `iso-test-vectors.txt`, each confirmed with OpenSSL 4.1.0
/// `dgst -whirlpool -provider legacy` and LibreSSL 3.3.6 `dgst -whirlpool`.
#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_iso_10118_3_examples() {
    let eight = b"1234567890".repeat(8);
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3",
        ),
        (
            b"a",
            "8aca2602792aec6f11a67206531fb7d7f0dff59413145e6973c45001d0087b42d11bc645413aeff63a42391a39145a591a92200d560195e53b478584fdae231a",
        ),
        (
            b"abc",
            "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
        ),
        (
            b"message digest",
            "378c84a4126e2dc6e56dcc7458377aac838d00032230f53ce1f5700c0ffb4d3b8421557659ef55c106b4b52ac5a4aaa692ed920052838f3362e86dbd37a8903e",
        ),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "f1d754662636ffe92c82ebb9212a484a8d38631ead4238f5442ee13b8054e41b08bf2a9251c30b6a0b8aae86177ab4a6f68f673e7207865d5d9819a3dba4eb3b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "dc37e008cf9ee69bf11f00ed9aba26901dd7c28cdec066cc6af42e40f82f3a1e08eba26629129d8fb7cb57211b9281a65517cc879d7b962142c65f5a7af01467",
        ),
        (
            &eight,
            "466ef18babb0154d25b9d38a6414f5c08784372bccb204d6549c4afadb6014294d5bd8df2a6c44e538cd047b2681a51a2c60481e88c5a20b2c2a80cf3a9a083b",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijk",
            "2a987ea40f917061f5d6f0a0e4644f488a7a5a52deee656207c562f988e95c6916bdc8031bc5be1b7b947639fe050b56939baaa0adff9ae6745b7b181c3be3fd",
        ),
    ];
    for (input, expected) in cases {
        whirlpool_check_all_splits(input, expected, &format!("{input:?}"));
    }
}

/// Byte i = i % 251, on both sides of the 32-byte padding limit (the
/// 256-bit length field leaves 32 bytes of a block) and the 64-byte block,
/// for one and two blocks. Values from
/// `tests/vectors/whirlpool/reference-lengths.tsv` (OpenSSL 4.1.0,
/// cross-checked with LibreSSL 3.3.6).
#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_padding_boundaries_and_splits() {
    let padding_vectors: &[(usize, &str)] = &[
        (
            31,
            "58bee92be003ccc34f9ce8c0b323c6baf1297460baab4998cb3b52d2bbaa24d1b06cb597eb2e609a008572ff93710e3a7f42ac53e3ff09d4733757eaca41e20c",
        ),
        (
            32,
            "888aeb1be2becb28598556a128afea037d0689c8d13d9894f1416b2c48b2551cb2fda321a26cc4d7e1c87332d7a3c18ffb455c92c0e7aaf829fa40b8a28bb656",
        ),
        (
            33,
            "19099b4e8abf225dc7bd1c1dc6d52f54e8fb7e4eae0ab19293c686e6fd2828221a1153bba4c143795d1a718585d9255b6dc911c0eda5e0042a10565aa5d6d8e7",
        ),
        (
            63,
            "37bf321f66ace827b66ecaa651ccfcad30ab627e717aa4fe441279c4fa48555cb7784b0af25a73b86375be71a1e3fddec661e0eb8115e0bb2b9a7ff81dc75df9",
        ),
        (
            64,
            "5c3c6f524c8ae1e7a4f76b84977b1560e78eb568e2fd8d72699ad79186481bd42b53ab39a0b741d9c098a4ecb01f3eccf3844cf1b73a9355ee5d496a2a1fb5b3",
        ),
        (
            65,
            "85a19923268414de6a10a2cdef7917d7aa01e68df9d028cbab5c5236faefced836bde9cf90d8a214013056202a1bae5cb73606078c5572d8fe85c36002c92d70",
        ),
        (
            95,
            "c70f19baea7420a7482c9c54cbb689a9ab93e4f8538edc2371a1edb3a103dfb7176e04df170ff71ef46dfdac1e8f9cd6ff96115be1efc271a56bdcfb67d29e67",
        ),
        (
            96,
            "8bbccfc8815786add9f108f4381a2b084179002ae940add4c42aa2550c353cd0351c2f7f1bd544d8f268fa332b0e803838318a39079e9d93269a01eaf9cac967",
        ),
        (
            97,
            "5266fa966a04b8a2450ecf3826c9e1516fedc33ee81d4911a601351564d27c8bd4a11bf00e0de237e50d75421cbe475e38967f28e6a1c5d311a2c95b84898d1e",
        ),
        (
            127,
            "3c9a7f387b7104df19cf264b0b5821b2e46e44adc79262546e98ffa113eb3d45799eac78cca4643c937fcc3c1d249a212facb34c63d45eec81069095d7cdce7b",
        ),
        (
            128,
            "803a3b37c89e84fbbec75bee3d00dd728ffc4246b5a5e989dc8dc2cd0f7937966ab78c79e1d4648ee6eb40f3d70491cb46b8ab42e155672e2ab8374fcf70dd79",
        ),
        (
            129,
            "ea11a0a9d78ab1936093723f1e3cdcc603f78694fad7db415b75d942dbba47b7ed22deff520ed7bf9df5fccf4706985f30fadd897ec4adf8df7d74a11fdac708",
        ),
    ];
    for &(len, expected) in padding_vectors {
        whirlpool_check_all_splits(&common::pattern(len), expected, &format!("length {len}"));
    }
}

/// One million `a`, the ninth ISO/IEC 10118-3 example.
#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_one_million_a() {
    let million = vec![b'a'; 1_000_000];
    let expected = "0c99005beb57eff50a7cf005560ddf5d29057fd86b20bfd62deca0f1ccea4af51fc15490eddc47af32bb2b66c34ff9ad8c6008ad677f77126953b226e4ed8b01";
    whirlpool_check(
        hash_bytes(WHIRLPOOL, &million).unwrap(),
        expected,
        "one update",
    );
    let mut state = Hasher::new(WHIRLPOOL);
    for chunk in million.chunks(4093) {
        state.update(chunk).unwrap();
    }
    whirlpool_check(state.finalize(), expected, "4093-byte chunks");
    whirlpool_check(
        hash_reader(WHIRLPOOL, &million[..]).unwrap(),
        expected,
        "slice reader",
    );
}

#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    let expected = hash_bytes(WHIRLPOOL, &input).unwrap();
    for split in [
        1, 31, 32, 63, 64, 65, 95, 96, 128, 32767, 32768, 32769, 65535, 65536,
    ] {
        let mut state = Hasher::new(WHIRLPOOL);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    let mut state = Hasher::new(WHIRLPOOL);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    assert_eq!(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        Hasher::new(WHIRLPOOL).digest_reader(reader).unwrap(),
        expected,
        "short reader"
    );
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(WHIRLPOOL, reader).unwrap(),
        expected,
        "hash_reader"
    );
}

#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(WHIRLPOOL.name(), "whirlpool");
    assert_eq!(WHIRLPOOL.parameters(), &[]);
    assert!(!WHIRLPOOL.supports_parallel());
    assert!(!WHIRLPOOL.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(64),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(WHIRLPOOL, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: WHIRLPOOL,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        WHIRLPOOL,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    whirlpool_check(
        state.finalize(),
        "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
        "with simd",
    );
}

#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(WHIRLPOOL, &hasher::Params::new());
}

/// Whirlpool and SHA-512 both give 512 bits, but no digest in common.
#[cfg(feature = "whirlpool")]
#[test]
fn whirlpool_differs_from_sha512() {
    // SHA-512 of `abc` (FIPS 180-4 example).
    assert_ne!(
        hash_bytes(WHIRLPOOL, b"abc").unwrap().to_hex(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    #[cfg(feature = "sha512")]
    for len in [0, 3, 31, 32, 64, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(WHIRLPOOL, &input).unwrap().as_bytes(),
            hash_bytes(Algorithm::Sha512, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

/// BLAKE2b-512 of "abc", from RFC 7693 Appendix A.
#[cfg(feature = "blake2b-512")]
const BLAKE2B512_ABC: &str = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";

/// BLAKE2b-512 of one million 'a' bytes. Expected values here and below are from
/// Python 3.14.8 hashlib.blake2b (CPython built-in _blake2 module), cross-checked
/// with openssl dgst -blake2b512 (OpenSSL 4.1.0).
#[cfg(feature = "blake2b-512")]
const BLAKE2B512_MILLION_A: &str = "98fb3efb7206fd19ebf69b6f312cf7b64e3b94dbe1a17107913975a793f177e1d077609d7fba363cbba00d05f7aa4e4fa8715d6428104c0a75643b0ff3fd3eaf";

/// BLAKE2b-512 of the input where byte i = i % 251, at lengths around the 128-byte block.
#[cfg(feature = "blake2b-512")]
const BLAKE2B512_BOUNDARIES: [(usize, &str); 8] = [
    (
        0,
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
    ),
    (
        1,
        "2fa3f686df876995167e7c2e5d74c4c7b6e48f8068fe0e44208344d480f7904c36963e44115fe3eb2a3ac8694c28bcb4f5a0f3276f2e79487d8219057a506e4b",
    ),
    (
        127,
        "b6292669ccd38d5f01caae96ba272c76a879a45743afa0725d83b9ebb26665b731f1848c52f11972b6644f554c064fa90780dbbbf3a89d4fc31f67df3e5857ef",
    ),
    (
        128,
        "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115",
    ),
    (
        129,
        "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f",
    ),
    (
        255,
        "fe2c02da499516b0e9fb2dd70c49eb3629039f632e20a880946fb7bc97a7ab09deb7d48774d7f0648141c9d9ede19ae6e0dbf07863a128cf4b00195f0f179f74",
    ),
    (
        256,
        "93463ac058b6163eb43be3f5bb32b28541498f4e3366f1effe253ad44e1e076e41c3616046027c82a7124f8f4746668ad10b12e8e25a95ac8f3151df01cd5a93",
    ),
    (
        257,
        "9ca40e2ddee9436dbbd08efc65dbaf4870059f5eb3d76efd20241ae5bf13c60f250b882ea5c564838257a3fc95c496819ace2c6490b55b268535208dfc31822c",
    ),
];

#[cfg(feature = "blake2b-512")]
fn blake2b512_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Blake2b512, "{context}");
    assert_eq!(digest.as_bytes().len(), 64, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: "abc" and the block-boundary lengths of the pattern input.
#[cfg(feature = "blake2b-512")]
fn blake2b512_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![(b"abc".to_vec(), BLAKE2B512_ABC)];
    for (len, expected) in BLAKE2B512_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "blake2b-512")]
#[test]
fn blake2b512_reference_vectors_one_shot() {
    for (input, expected) in blake2b512_short_messages() {
        blake2b512_check(
            hash_bytes(Algorithm::Blake2b512, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    blake2b512_check(
        hash_bytes(Algorithm::Blake2b512, &million).unwrap(),
        BLAKE2B512_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "blake2b-512")]
#[test]
fn blake2b512_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in blake2b512_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Blake2b512);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            blake2b512_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Blake2b512);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        blake2b512_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "blake2b-512")]
#[test]
fn blake2b512_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `BLAKE2B512_MILLION_A`.
    let expected = "95110fffc31234dd5ad1b19a19427580b8185fa9838c5a144b7d44647a3f1e5ce4c7f0756dbfa8e489994457fd89147c2531eee696961df3c711aa04400a350d";
    blake2b512_check(
        hash_bytes(Algorithm::Blake2b512, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with, and a multiple of the block size.
    for split in [
        1, 127, 128, 129, 255, 256, 257, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Blake2b512);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        blake2b512_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Blake2b512);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    blake2b512_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    blake2b512_check(
        hash_reader(Algorithm::Blake2b512, reader).unwrap(),
        expected,
        "short reader",
    );
    blake2b512_check(
        hash_reader(Algorithm::Blake2b512, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    // Exactly one `hash_reader` stack buffer: the full last block must wait for EOF to be finalized.
    blake2b512_check(
        hash_reader(Algorithm::Blake2b512, &input[..32768]).unwrap(),
        "bf80ca0e9d050640b3e17c28e2ed63bdfe7c357f4aee2e956544762e1f8deeb1fb370ee41324ac4b254771f214b3b96bb86be1de1835447673eebecf797c3cda",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    blake2b512_check(
        hash_reader(Algorithm::Blake2b512, reader).unwrap(),
        BLAKE2B512_MILLION_A,
        "one million 'a', short reader",
    );
}

/// BLAKE2s-256 of "abc", from RFC 7693 Appendix B.
#[cfg(feature = "blake2s-256")]
const BLAKE2S256_ABC: &str = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";

/// BLAKE2s-256 of one million 'a' bytes. Expected values here and below are from
/// Python 3.14.8 hashlib.blake2s (CPython built-in _blake2 module), cross-checked
/// with openssl dgst -blake2s256 (OpenSSL 4.1.0).
#[cfg(feature = "blake2s-256")]
const BLAKE2S256_MILLION_A: &str =
    "bec0c0e6cde5b67acb73b81f79a67a4079ae1c60dac9d2661af18e9f8b50dfa5";

/// BLAKE2s-256 of the input where byte i = i % 251, at lengths around the one-
/// and two-block (64- and 128-byte) boundaries.
#[cfg(feature = "blake2s-256")]
const BLAKE2S256_BOUNDARIES: [(usize, &str); 8] = [
    (
        0,
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
    ),
    (
        1,
        "e34d74dbaf4ff4c6abd871cc220451d2ea2648846c7757fbaac82fe51ad64bea",
    ),
    (
        63,
        "e57cb79487dd57902432b250733813bd96a84efce59f650fac26e6696aefafc3",
    ),
    (
        64,
        "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e",
    ),
    (
        65,
        "1b53ee94aaf34e4b159d48de352c7f0661d0a40edff95a0b1639b4090e974472",
    ),
    (
        127,
        "f18417b39d617ab1c18fdf91ebd0fc6d5516bb34cf39364037bce81fa04cecb1",
    ),
    (
        128,
        "1fa877de67259d19863a2a34bcc6962a2b25fcbf5cbecd7ede8f1fa36688a796",
    ),
    (
        129,
        "5bd169e67c82c2c2e98ef7008bdf261f2ddf30b1c00f9e7f275bb3e8a28dc9a2",
    ),
];

#[cfg(feature = "blake2s-256")]
fn blake2s256_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Blake2s256, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: "abc" and the block-boundary lengths of the pattern input.
#[cfg(feature = "blake2s-256")]
fn blake2s256_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![(b"abc".to_vec(), BLAKE2S256_ABC)];
    for (len, expected) in BLAKE2S256_BOUNDARIES {
        messages.push((common::pattern(len), expected));
    }
    messages
}

#[cfg(feature = "blake2s-256")]
#[test]
fn blake2s256_reference_vectors_one_shot() {
    for (input, expected) in blake2s256_short_messages() {
        blake2s256_check(
            hash_bytes(Algorithm::Blake2s256, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    blake2s256_check(
        hash_bytes(Algorithm::Blake2s256, &million).unwrap(),
        BLAKE2S256_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "blake2s-256")]
#[test]
fn blake2s256_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in blake2s256_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Blake2s256);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            blake2s256_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Blake2s256);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        blake2s256_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

/// An input of exactly one or two blocks is one or two compressions, the last
/// with the final flag: feeding it block by block, and then an empty update,
/// must not compress the last block early.
#[cfg(feature = "blake2s-256")]
#[test]
fn blake2s256_exact_blocks_are_finalized_once() {
    for (len, expected) in BLAKE2S256_BOUNDARIES {
        if len != 64 && len != 128 {
            continue;
        }
        let input = common::pattern(len);
        let mut state = Hasher::new(Algorithm::Blake2s256);
        for block in input.chunks(64) {
            state.update(block).unwrap();
            state.update(&[]).unwrap();
        }
        blake2s256_check(
            state.finalize(),
            expected,
            &format!("{len} bytes in blocks"),
        );
    }
}

#[cfg(feature = "blake2s-256")]
#[test]
fn blake2s256_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    // Same generators as `BLAKE2S256_MILLION_A`.
    let expected = "2cd44b7675733b5d11fd1638af852194d494a8ba9846e026be6eb8dd16a80db5";
    blake2s256_check(
        hash_bytes(Algorithm::Blake2s256, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with, and a multiple of the block size.
    for split in [
        1, 63, 64, 65, 127, 128, 129, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Blake2s256);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        blake2s256_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Blake2s256);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    blake2s256_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    blake2s256_check(
        hash_reader(Algorithm::Blake2s256, reader).unwrap(),
        expected,
        "short reader",
    );
    blake2s256_check(
        hash_reader(Algorithm::Blake2s256, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    // Exactly one `hash_reader` stack buffer: the full last block must wait for EOF to be finalized.
    blake2s256_check(
        hash_reader(Algorithm::Blake2s256, &input[..32768]).unwrap(),
        "f6412b05e7fb1077797c5f65effd232df1be3d585e92923cfa9981a09e4b14d8",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    blake2s256_check(
        hash_reader(Algorithm::Blake2s256, reader).unwrap(),
        BLAKE2S256_MILLION_A,
        "one million 'a', short reader",
    );
}

/// BLAKE2s-256 is not BLAKE2b-512 cut to 32 bytes: the parameter word, word size,
/// rounds and rotations all differ.
#[cfg(all(feature = "blake2s-256", feature = "blake2b-512"))]
#[test]
fn blake2s256_differs_from_truncated_blake2b512() {
    for len in [0, 3, 64, 128, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(Algorithm::Blake2s256, &input)
                .unwrap()
                .as_bytes(),
            &hash_bytes(Algorithm::Blake2b512, &input)
                .unwrap()
                .as_bytes()[..32],
            "length {len}"
        );
    }
}

/// BLAKE2s-256 shares its IV with SHA-256 and BLAKE3 and nothing else.
#[cfg(all(feature = "blake2s-256", feature = "sha256"))]
#[test]
fn blake2s256_differs_from_sha256() {
    for len in [0, 3, 64, 128, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(Algorithm::Blake2s256, &input)
                .unwrap()
                .as_bytes(),
            hash_bytes(Algorithm::Sha256, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

#[cfg(all(feature = "blake2s-256", feature = "blake3"))]
#[test]
fn blake2s256_differs_from_blake3() {
    for len in [0, 3, 64, 128, 200] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(Algorithm::Blake2s256, &input)
                .unwrap()
                .as_bytes(),
            hash_bytes(Algorithm::Blake3, &input).unwrap().as_bytes(),
            "length {len}"
        );
    }
}

/// BLAKE2sp-256 of `abc` and of one million `a`, from the project-written
/// composition `tests/vectors/blake2sp-256/blake2sp-reference.py` over Python
/// 3.14.8 hashlib.blake2s; the empty digest is also case 0 of the unkeyed
/// `blake2sp` records of blake2-kat.json.
#[cfg(feature = "blake2sp-256")]
const BLAKE2SP256_EMPTY: &str = "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f";
#[cfg(feature = "blake2sp-256")]
const BLAKE2SP256_ABC: &str = "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5";
#[cfg(feature = "blake2sp-256")]
const BLAKE2SP256_MILLION_A: &str =
    "106cd96590d84eede13f09f3940b8e1a7c728988f9b771f811a2f21fd768cc92";

/// The pattern input around one block (64), four blocks (256, where the
/// fifth leaf first receives input), eight blocks (512, one block per leaf)
/// and sixteen blocks (1,024, two per leaf), from the same composition.
#[cfg(feature = "blake2sp-256")]
const BLAKE2SP256_BOUNDARIES: [(usize, &str); 12] = [
    (
        63,
        "1024c940be7341449b5010522b509f65bbdc1287b455c2bb7f72b2c92fd0d189",
    ),
    (
        64,
        "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5",
    ),
    (
        65,
        "fff24d3cc729d395daf978b0157306cb495797e6c8dca1731d2f6f81b849baae",
    ),
    (
        255,
        "3aafcdc0f0ec17f0d35db5dae359b9fa2045f4ed5af4e708bd3b8817e1722d21",
    ),
    (
        256,
        "d1b35d04c0849d6dc758990229c9539784b9e9a8592aa5db63b7cb424ac7105c",
    ),
    (
        257,
        "a586eb4bc7371902cdf3de3f848d04cf951ede83e66f36af689779ffe1b3e8b0",
    ),
    (
        511,
        "8e1e8ee1ffa0a01028fff3bff0ae9df2565a82e55a04e9541bb78b9c4778336f",
    ),
    (
        512,
        "8d9e357863298dd8364b7caf4234317f8a49f180d788b7abffb521925f1e1ff1",
    ),
    (
        513,
        "8a4bc3330497e681f15daf24fc496044a1c32bf0a837a210399e1ae4af7e92be",
    ),
    (
        1023,
        "0db3cb64828effe5b2aa6be5e865121f03226cca6423b8841b1019cfad09ac09",
    ),
    (
        1024,
        "48467549502e2d3f422870bfb1d09bce71a065735763bf654582cf46a5112793",
    ),
    (
        1025,
        "04e03e65b8f19a5f46288802b2a515bab73363262caa300ae75c0eb29c016e5a",
    ),
];

#[cfg(feature = "blake2sp-256")]
fn blake2sp256_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Blake2sp256, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc" and the boundary lengths.
#[cfg(feature = "blake2sp-256")]
fn blake2sp256_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), BLAKE2SP256_EMPTY),
        (b"abc".to_vec(), BLAKE2SP256_ABC),
    ];
    for (len, expected) in BLAKE2SP256_BOUNDARIES {
        messages.push((common::pattern(len), expected));
    }
    messages
}

#[cfg(feature = "blake2sp-256")]
#[test]
fn blake2sp256_reference_vectors_one_shot() {
    for (input, expected) in blake2sp256_short_messages() {
        blake2sp256_check(
            hash_bytes(Algorithm::Blake2sp256, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    blake2sp256_check(
        hash_bytes(Algorithm::Blake2sp256, &million).unwrap(),
        BLAKE2SP256_MILLION_A,
        "one million 'a'",
    );
    assert_eq!(Algorithm::Blake2sp256.name(), "blake2sp-256");
    assert_eq!(Algorithm::Blake2sp256.parameters(), &[]);
    assert!(!Algorithm::Blake2sp256.supports_parallel());
    assert!(!Algorithm::Blake2sp256.accelerated());
}

#[cfg(feature = "blake2sp-256")]
#[test]
fn blake2sp256_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in blake2sp256_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Blake2sp256);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            blake2sp256_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Blake2sp256);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        blake2sp256_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

/// Inputs of whole blocks, fed one block at a time with empty updates in
/// between: no leaf may compress its last block before `finalize`.
#[cfg(feature = "blake2sp-256")]
#[test]
fn blake2sp256_exact_blocks_are_finalized_once() {
    for (len, expected) in BLAKE2SP256_BOUNDARIES {
        if !len.is_multiple_of(64) {
            continue;
        }
        let input = common::pattern(len);
        let mut state = Hasher::new(Algorithm::Blake2sp256);
        for block in input.chunks(64) {
            state.update(block).unwrap();
            state.update(&[]).unwrap();
        }
        blake2sp256_check(
            state.finalize(),
            expected,
            &format!("{len} bytes in blocks"),
        );
    }
}

#[cfg(feature = "blake2sp-256")]
#[test]
fn blake2sp256_large_input_splits_chunks_and_readers() {
    let input = common::pattern(65_600);
    let expected = hash_bytes(Algorithm::Blake2sp256, &input).unwrap();
    for split in [
        1, 63, 64, 65, 511, 512, 513, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Blake2sp256);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
    for size in [37, 64, 448, 513] {
        let mut state = Hasher::new(Algorithm::Blake2sp256);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        assert_eq!(state.finalize(), expected, "{size}-byte chunks");
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    assert_eq!(
        hash_reader(Algorithm::Blake2sp256, reader).unwrap(),
        expected,
        "short reader"
    );
    assert_eq!(
        hash_reader(Algorithm::Blake2sp256, &input[..]).unwrap(),
        expected,
        "slice reader"
    );
    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    blake2sp256_check(
        hash_reader(Algorithm::Blake2sp256, reader).unwrap(),
        BLAKE2SP256_MILLION_A,
        "one million 'a', short reader",
    );
    // `digest_reader_parallel` is `digest_reader` for it.
    for threads in [0, 1, 2, 9] {
        let digest = Hasher::new(Algorithm::Blake2sp256)
            .digest_reader_parallel(&input[..], threads)
            .unwrap();
        assert_eq!(digest, expected, "{threads} threads");
    }
}

/// BLAKE2sp-256 is not BLAKE2s-256: the parameter blocks differ even for one
/// leaf, and the root hashes leaf digests, not the message.
#[cfg(all(feature = "blake2sp-256", feature = "blake2s-256"))]
#[test]
fn blake2sp256_differs_from_blake2s256() {
    for len in [0, 3, 64, 512, 1000] {
        let input = common::pattern(len);
        assert_ne!(
            hash_bytes(Algorithm::Blake2sp256, &input)
                .unwrap()
                .as_bytes(),
            hash_bytes(Algorithm::Blake2s256, &input)
                .unwrap()
                .as_bytes(),
            "length {len}"
        );
    }
}

/// SHA3-256 of the empty message and of "abc". Expected values here and below are
/// from Python 3.14.8 hashlib.sha3_256 (CPython built-in _sha3 module),
/// cross-checked with openssl dgst -sha3-256 (OpenSSL 4.1.0). The empty digest
/// also equals the `Len = 0` case of the NIST CAVP file SHA3_256ShortMsg.rsp.
#[cfg(feature = "sha3-256")]
const SHA3_256_EMPTY: &str = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
#[cfg(feature = "sha3-256")]
const SHA3_256_ABC: &str = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

/// Keccak-256 of the empty message, the original Keccak submission's padding
/// (suffix 0x01) that Ethereum uses. From openssl dgst -keccak-256 (OpenSSL 4.1.0).
#[cfg(feature = "sha3-256")]
const KECCAK_256_EMPTY: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";

#[cfg(feature = "sha3-256")]
const SHA3_256_MILLION_A: &str = "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1";

/// SHA3-256 of the input where byte i = i % 251, at lengths around the 136-byte
/// rate and twice the rate.
#[cfg(feature = "sha3-256")]
const SHA3_256_BOUNDARIES: [(usize, &str); 9] = [
    (
        0,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    ),
    (
        1,
        "5d53469f20fef4f8eab52b88044ede69c77a6a68a60728609fc4a65ff531e7d0",
    ),
    (
        134,
        "644e15224f5597351aef5c4bdd22b27ca0c19db2244431534c2a4a0bebfdf39c",
    ),
    (
        135,
        "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2",
    ),
    (
        136,
        "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5",
    ),
    (
        137,
        "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca",
    ),
    (
        271,
        "0153fcdb6825d836b10835ccb3999dc1d8b68492f77e7e38afa31f8e244bd7af",
    ),
    (
        272,
        "b7ccd55b6c2c3fa144c9e0624059294975a348b02f321abe289701d3012f7794",
    ),
    (
        273,
        "4827800416bd25b01f53360454943ef688112eaee40422929a59af596a2c0be7",
    ),
];

#[cfg(feature = "sha3-256")]
fn sha3_256_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Sha3_256, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc" and the rate-boundary lengths
/// of the pattern input.
#[cfg(feature = "sha3-256")]
fn sha3_256_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), SHA3_256_EMPTY),
        (b"abc".to_vec(), SHA3_256_ABC),
    ];
    for (len, expected) in SHA3_256_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "sha3-256")]
#[test]
fn sha3_256_empty_input_is_not_keccak_256() {
    let digest = hash_bytes(Algorithm::Sha3_256, b"").unwrap();
    sha3_256_check(digest.clone(), SHA3_256_EMPTY, "empty input");
    // The SHA-3 suffix 0x06 is what separates SHA3-256 from the original Keccak-256.
    assert_ne!(digest.to_hex(), KECCAK_256_EMPTY);
}

#[cfg(feature = "sha3-256")]
#[test]
fn sha3_256_reference_vectors_one_shot() {
    for (input, expected) in sha3_256_short_messages() {
        sha3_256_check(
            hash_bytes(Algorithm::Sha3_256, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    sha3_256_check(
        hash_bytes(Algorithm::Sha3_256, &million).unwrap(),
        SHA3_256_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "sha3-256")]
#[test]
fn sha3_256_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in sha3_256_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Sha3_256);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            sha3_256_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Sha3_256);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        sha3_256_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "sha3-256")]
#[test]
fn sha3_256_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `SHA3_256_EMPTY`.
    let expected = "ea214dd2f2e5276e235ea5d4cba6a8686b56f88b9d805620f52829fd554ba3ae";
    sha3_256_check(
        hash_bytes(Algorithm::Sha3_256, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with; it is not a multiple of the rate.
    for split in [
        1, 135, 136, 137, 271, 272, 273, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Sha3_256);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        sha3_256_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Sha3_256);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    sha3_256_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    sha3_256_check(
        hash_reader(Algorithm::Sha3_256, reader).unwrap(),
        expected,
        "short reader",
    );
    sha3_256_check(
        hash_reader(Algorithm::Sha3_256, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    sha3_256_check(
        hash_reader(Algorithm::Sha3_256, &input[..32768]).unwrap(),
        "04a281a872f79da38cb892b39a427a5960f73c87f2bd0a7a5c4a74abf49308bd",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    sha3_256_check(
        hash_reader(Algorithm::Sha3_256, reader).unwrap(),
        SHA3_256_MILLION_A,
        "one million 'a', short reader",
    );
}

/// SHA3-512 of the empty message and of "abc". Expected values here and below are
/// from Python 3.14.8 hashlib.sha3_512 (CPython built-in _sha3 module),
/// cross-checked with openssl dgst -sha3-512 (OpenSSL 4.1.0). The empty digest
/// also equals the `Len = 0` case of the NIST CAVP file SHA3_512ShortMsg.rsp.
#[cfg(feature = "sha3-512")]
const SHA3_512_EMPTY: &str = "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
                              15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26";
#[cfg(feature = "sha3-512")]
const SHA3_512_ABC: &str = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
                            10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";

#[cfg(feature = "sha3-512")]
const SHA3_512_MILLION_A: &str = "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859\
                                  ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87";

/// SHA3-512 of the input where byte i = i % 251, at lengths around the 72-byte
/// rate, twice the rate and three times the rate.
#[cfg(feature = "sha3-512")]
const SHA3_512_BOUNDARIES: [(usize, &str); 12] = [
    (
        0,
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
         15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    ),
    (
        1,
        "7127aab211f82a18d06cf7578ff49d5089017944139aa60d8bee057811a15fb5\
         5a53887600a3eceba004de51105139f32506fe5b53e1913bfa6b32e716fe97da",
    ),
    (
        70,
        "351164e46da292fd3d75132545401498d8983be9d143732de2df21fbf975a5e2\
         c81584d90a773d34d7895d4cece328637ad2ffa973e21d4b6d03f39141cf44c8",
    ),
    (
        71,
        "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104\
         d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c",
    ),
    (
        72,
        "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e\
         18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07",
    ),
    (
        73,
        "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465a\
         e55ec527257d5d5e1cfdbf5d6799bea1004b6186f5108c74e3b92fe924166558",
    ),
    (
        143,
        "eb9748309c6b70ffe82820052ad26ea99f43968d2af359adc804b2a76741a62e\
         a8d710f018ea113c2259d0bd6687e3838602ae6c1dff727ae985f059141c7217",
    ),
    (
        144,
        "e1951b8bcb58ca75a34af80a7a2b765cad4257fe383a79b55bf21f180b75f6e5\
         b08f09598851eeea7d13486387618d6c6bf88cf23c0088a3f783f59a06d60493",
    ),
    (
        145,
        "1abec62dce93a6775cd2ec0098d7264676a21e644c7c1b80580c305cfde31b7d\
         5848c63af4d0e7cfeda2e5076a32dbd632665fbb1e7f06651b2ed4d7341ac844",
    ),
    (
        215,
        "5c68edcec7f61f64470c42086f2d6107fab421bfee6eb17ffb6339f9e02c4a0e\
         eb0d39ffd0e5a3cd35456d61de22bb64c2ba87cac564ae49472d541558662e3f",
    ),
    (
        216,
        "84b0d25e746127686fb471b0f42ce1da910292114757cafb8d3f820804d2dfee\
         9222ae807844405b72ed167bbeea667c8818be96b4a9d78f65f1771ed31cee24",
    ),
    (
        217,
        "de1dcf3cc8444e9c5f67c26599565f91cc1bd8c0c33b42eda2b6f99aa0960c8a\
         447c5fdb5009ae89228b32ad7654d99934b768beef4019590aff0af2b7f5fc66",
    ),
];

#[cfg(feature = "sha3-512")]
fn sha3_512_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Sha3_512, "{context}");
    assert_eq!(digest.as_bytes().len(), 64, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc" and the rate-boundary lengths
/// of the pattern input.
#[cfg(feature = "sha3-512")]
fn sha3_512_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), SHA3_512_EMPTY),
        (b"abc".to_vec(), SHA3_512_ABC),
    ];
    for (len, expected) in SHA3_512_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_reference_vectors_one_shot() {
    for (input, expected) in sha3_512_short_messages() {
        sha3_512_check(
            hash_bytes(Algorithm::Sha3_512, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    sha3_512_check(
        hash_bytes(Algorithm::Sha3_512, &million).unwrap(),
        SHA3_512_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in sha3_512_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Sha3_512);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            sha3_512_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Sha3_512);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        sha3_512_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `SHA3_512_EMPTY`.
    let expected = "c236b90ba7589166b0d2e2f9c5069c9570b196945aac828367b42d0c176367c9\
                    8516574d2f34a30c4d85b0dd59019bfdc4cf82f1e0147179e3397e25d85ce15d";
    sha3_512_check(
        hash_bytes(Algorithm::Sha3_512, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with; it is not a multiple of the rate.
    for split in [
        1, 71, 72, 73, 143, 144, 145, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Sha3_512);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        sha3_512_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Sha3_512);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    sha3_512_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    sha3_512_check(
        hash_reader(Algorithm::Sha3_512, reader).unwrap(),
        expected,
        "short reader",
    );
    sha3_512_check(
        hash_reader(Algorithm::Sha3_512, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    sha3_512_check(
        hash_reader(Algorithm::Sha3_512, &input[..32768]).unwrap(),
        "e328076882e1472e8da0d8ff65bcf78820e42a18160c631ecc03df1f99b06771\
         75174894907e164bafd7a7950c61f73e86d2f617ef4824a40dd85ca03047807f",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    sha3_512_check(
        hash_reader(Algorithm::Sha3_512, reader).unwrap(),
        SHA3_512_MILLION_A,
        "one million 'a', short reader",
    );
}

/// The two widths share the sponge but differ in rate, so the 64-byte digest
/// is not an extension of the 32-byte one.
#[cfg(all(feature = "sha3-256", feature = "sha3-512"))]
#[test]
fn sha3_512_is_not_an_extension_of_sha3_256() {
    let short = hash_bytes(Algorithm::Sha3_256, b"abc").unwrap();
    let long = hash_bytes(Algorithm::Sha3_512, b"abc").unwrap();
    sha3_512_check(long.clone(), SHA3_512_ABC, "abc");
    assert_eq!(short.to_hex(), SHA3_256_ABC);
    assert_ne!(&long.as_bytes()[..32], short.as_bytes());
}

/// SHA3-384 of the empty message and of "abc". Expected values here and below are
/// from Python 3.14.8 hashlib.sha3_384 (CPython built-in _sha3 module),
/// cross-checked with openssl dgst -sha3-384 (OpenSSL 4.1.0). The empty digest
/// also equals the `Len = 0` case of the NIST CAVP file SHA3_384ShortMsg.rsp.
#[cfg(feature = "sha3-384")]
const SHA3_384_EMPTY: &str = "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
                              c3713831264adb47fb6bd1e058d5f004";
#[cfg(feature = "sha3-384")]
const SHA3_384_ABC: &str = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
                            98d88cea927ac7f539f1edf228376d25";

#[cfg(feature = "sha3-384")]
const SHA3_384_MILLION_A: &str = "eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e7684\
                                  7aa0774ddb90a842190d2c558b4b8340";

/// SHA3-384 of the input where byte i = i % 251, at lengths around the 104-byte
/// rate, twice the rate and three times the rate.
#[cfg(feature = "sha3-384")]
const SHA3_384_BOUNDARIES: [(usize, &str); 12] = [
    (
        0,
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
         c3713831264adb47fb6bd1e058d5f004",
    ),
    (
        1,
        "127677f8b66725bbcb7c3eae9698351ca41e0eb6d66c784bd28dcdb3b5fb12d0\
         c8e840342db03ad1ae180b92e3504933",
    ),
    (
        102,
        "ee8a6c983daaec5976cb0ed4446494d348d0d571eb4c77fd8cf7eebdaa0733f9\
         6de2bdd8cdd0c70f5fa4391a336107b9",
    ),
    (
        103,
        "1f91ee551ad18f268876d1fc262f137fe196580216c5193819a95ec5222537d2\
         a658dd129c3d8080e65ec7460f1f4704",
    ),
    (
        104,
        "5b8d0d5cf8b41be507be8fcbfcbdbac3a28eb368d430fed6780aaa78a93a8da4\
         a6c50485949ca344f228be91a96005a3",
    ),
    (
        105,
        "4a2f0a8f2f1f4cc4605cc2537e0be28cf8b465c30f0a54b494a7128ec54ee4e8\
         5706b5e47a5697344d15cbf85680cd40",
    ),
    (
        207,
        "05c54ebcce483360359d63bf0aafd97e2b15b00ea40c6152b3bbac80285711cd\
         0b00fc234cdc214251e0aa13e38a0008",
    ),
    (
        208,
        "13a929eb9e4ac18a07de84b17e79bb420a86924b9dc4cd80038dd61f17770fc4\
         2460f2a0a717dd26fb6b6b4de357ae02",
    ),
    (
        209,
        "4a40dd56c8a2efb2e3de6f05fc8fe00df8af8869a66aff4fe734f9a6cb0db930\
         d547fc0f3f213f6b8a172db13b15ec5c",
    ),
    (
        311,
        "538fadc0e16ebefb862492ba1c63fd83ed5c5cd185e2db1d76c87a5965b12896\
         b25ba7a7eb0a9b8d79ae59431ac9c6c8",
    ),
    (
        312,
        "0d2566619c80908f105d7ffc016b11328327cdb85c03b77fd92875eb680ef8a4\
         a2487ba9a0d36a4488ea41eed0bb78d5",
    ),
    (
        313,
        "133d03357524795bb1cd29d0485a1c37d7408e0210eb3587800a7d61a934b906\
         b29c2231ccc68a67e460370660b5fe00",
    ),
];

#[cfg(feature = "sha3-384")]
fn sha3_384_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Sha3_384, "{context}");
    assert_eq!(digest.as_bytes().len(), 48, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc" and the rate-boundary lengths
/// of the pattern input.
#[cfg(feature = "sha3-384")]
fn sha3_384_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), SHA3_384_EMPTY),
        (b"abc".to_vec(), SHA3_384_ABC),
    ];
    for (len, expected) in SHA3_384_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_reference_vectors_one_shot() {
    for (input, expected) in sha3_384_short_messages() {
        sha3_384_check(
            hash_bytes(Algorithm::Sha3_384, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    sha3_384_check(
        hash_bytes(Algorithm::Sha3_384, &million).unwrap(),
        SHA3_384_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in sha3_384_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Sha3_384);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            sha3_384_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Sha3_384);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        sha3_384_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `SHA3_384_EMPTY`.
    let expected = "2ab2d9e458652b838c03fe2e168b23af950183070f7d3b3bd5e932321e5a283a\
                    b94974acc6d8d695a3ed637c5c3b8c55";
    sha3_384_check(
        hash_bytes(Algorithm::Sha3_384, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with; it is not a multiple of the rate.
    for split in [
        1, 103, 104, 105, 207, 208, 209, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Sha3_384);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        sha3_384_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Sha3_384);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    sha3_384_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    sha3_384_check(
        hash_reader(Algorithm::Sha3_384, reader).unwrap(),
        expected,
        "short reader",
    );
    sha3_384_check(
        hash_reader(Algorithm::Sha3_384, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    sha3_384_check(
        hash_reader(Algorithm::Sha3_384, &input[..32768]).unwrap(),
        "da27d78589209efb0475de3a664870780f773ae32fd439c0bd16bc23f55164bf\
         b841e4cc75d60cda3c8ad0a406e7dc8e",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    sha3_384_check(
        hash_reader(Algorithm::Sha3_384, reader).unwrap(),
        SHA3_384_MILLION_A,
        "one million 'a', short reader",
    );
}

/// SHA3-384 and SHA3-512 share the sponge and the suffix but differ in rate,
/// so the 48-byte digest is not SHA3-512 cut to 48 bytes.
#[cfg(all(feature = "sha3-384", feature = "sha3-512"))]
#[test]
fn sha3_384_is_not_truncated_sha3_512() {
    let long = hash_bytes(Algorithm::Sha3_512, b"abc").unwrap();
    let short = hash_bytes(Algorithm::Sha3_384, b"abc").unwrap();
    sha3_384_check(short.clone(), SHA3_384_ABC, "abc");
    assert_eq!(long.to_hex(), SHA3_512_ABC);
    assert_ne!(&long.as_bytes()[..48], short.as_bytes());
}

/// SHA3-224 of the empty message and of "abc". Expected values here and below are
/// from Python 3.14.8 hashlib.sha3_224 (CPython built-in _sha3 module),
/// cross-checked with openssl dgst -sha3-224 (OpenSSL 4.1.0). The empty digest
/// also equals the `Len = 0` case of the NIST CAVP file SHA3_224ShortMsg.rsp.
#[cfg(feature = "sha3-224")]
const SHA3_224_EMPTY: &str = "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7";
#[cfg(feature = "sha3-224")]
const SHA3_224_ABC: &str = "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf";

#[cfg(feature = "sha3-224")]
const SHA3_224_MILLION_A: &str = "d69335b93325192e516a912e6d19a15cb51c6ed5c15243e7a7fd653c";

/// SHA3-224 of the input where byte i = i % 251, at lengths around the 144-byte
/// rate, twice the rate and three times the rate.
#[cfg(feature = "sha3-224")]
const SHA3_224_BOUNDARIES: [(usize, &str); 12] = [
    (
        0,
        "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
    ),
    (
        1,
        "bdd5167212d2dc69665f5a8875ab87f23d5ce7849132f56371a19096",
    ),
    (
        142,
        "4353e7ed38eb9cc41abbf0709c6ab707de70d759e5d6eedf09043fd0",
    ),
    (
        143,
        "64d0e8a1be3cf30ef6727b30a6e428f7f068d44634c943d277ad8e7f",
    ),
    (
        144,
        "5be75e6a08f19913a1d8036c056cc4556b98dc90aeca3f2a0664dedc",
    ),
    (
        145,
        "90b861ac1b1598459ad8337afa9933ce2f1a6f972c57daf8fc2737e4",
    ),
    (
        287,
        "15a2f08845143cf999c3235ed78c568278a3469f9f27d6e8eed61589",
    ),
    (
        288,
        "c31edb82e0debcac85099028f8dda66900e716217b7f30e003d611bc",
    ),
    (
        289,
        "94030cc380f90034f5bf5d2e10c7e9d939152a9e5eecf5534af22948",
    ),
    (
        431,
        "e05c6e8fac8c7915d57bd7f480c95314f1f048e99e5c0da607795ead",
    ),
    (
        432,
        "8ba0332ca37c19b73cd0600133507e63121154a13b1a87a3ff6d9131",
    ),
    (
        433,
        "a12d94f233763c58edf27f84c2472d8ff7b768c2e8d6b4dd5798176d",
    ),
];

#[cfg(feature = "sha3-224")]
fn sha3_224_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Sha3_224, "{context}");
    assert_eq!(digest.as_bytes().len(), 28, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc" and the rate-boundary lengths
/// of the pattern input.
#[cfg(feature = "sha3-224")]
fn sha3_224_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), SHA3_224_EMPTY),
        (b"abc".to_vec(), SHA3_224_ABC),
    ];
    for (len, expected) in SHA3_224_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "sha3-224")]
#[test]
fn sha3_224_reference_vectors_one_shot() {
    for (input, expected) in sha3_224_short_messages() {
        sha3_224_check(
            hash_bytes(Algorithm::Sha3_224, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    sha3_224_check(
        hash_bytes(Algorithm::Sha3_224, &million).unwrap(),
        SHA3_224_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "sha3-224")]
#[test]
fn sha3_224_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in sha3_224_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Sha3_224);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            sha3_224_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Sha3_224);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        sha3_224_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "sha3-224")]
#[test]
fn sha3_224_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `SHA3_224_EMPTY`.
    let expected = "e8ae6f5028f9df36c0a803fc13d27dafb60895504b887fa984d88a3c";
    sha3_224_check(
        hash_bytes(Algorithm::Sha3_224, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with; it is not a multiple of the rate.
    for split in [
        1, 143, 144, 145, 287, 288, 289, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Sha3_224);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        sha3_224_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Sha3_224);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    sha3_224_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    sha3_224_check(
        hash_reader(Algorithm::Sha3_224, reader).unwrap(),
        expected,
        "short reader",
    );
    sha3_224_check(
        hash_reader(Algorithm::Sha3_224, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    sha3_224_check(
        hash_reader(Algorithm::Sha3_224, &input[..32768]).unwrap(),
        "cda7a6dba7f9ae60383a770050faefec373e5f485a626d195505d584",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    sha3_224_check(
        hash_reader(Algorithm::Sha3_224, reader).unwrap(),
        SHA3_224_MILLION_A,
        "one million 'a', short reader",
    );
}

/// SHA3-224 and SHA3-256 share the sponge and the suffix but differ in rate,
/// so the 28-byte digest is not SHA3-256 cut to 28 bytes.
#[cfg(all(feature = "sha3-224", feature = "sha3-256"))]
#[test]
fn sha3_224_is_not_truncated_sha3_256() {
    let long = hash_bytes(Algorithm::Sha3_256, b"abc").unwrap();
    let short = hash_bytes(Algorithm::Sha3_224, b"abc").unwrap();
    sha3_224_check(short.clone(), SHA3_224_ABC, "abc");
    assert_eq!(long.to_hex(), SHA3_256_ABC);
    assert_ne!(&long.as_bytes()[..28], short.as_bytes());
}

/// SHA3-224 is not SHA-224: the two share only the digest length.
#[cfg(all(feature = "sha3-224", feature = "sha224"))]
#[test]
fn sha3_224_differs_from_sha224() {
    for input in [&b""[..], b"abc"] {
        assert_ne!(
            hash_bytes(Algorithm::Sha3_224, input).unwrap().as_bytes(),
            hash_bytes(Algorithm::Sha224, input).unwrap().as_bytes(),
        );
    }
}

/// Keccak-256 of the empty message, of "abc" and of the Solidity function
/// signature "transfer(address,uint256)", whose first four digest bytes are the
/// ERC-20 `transfer` selector a9059cbb. Expected values here and below are from
/// openssl dgst -keccak-256 (OpenSSL 4.1.0). The empty digest also equals the
/// `Len = 0` record of the Keccak team's ShortMsgKAT_256.txt.
#[cfg(feature = "keccak-256")]
const KECCAK256_EMPTY: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
#[cfg(feature = "keccak-256")]
const KECCAK256_ABC: &str = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45";
#[cfg(feature = "keccak-256")]
const KECCAK256_TRANSFER: &str = "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b";

#[cfg(feature = "keccak-256")]
const KECCAK256_MILLION_A: &str =
    "fadae6b49f129bbb812be8407b7b2894f34aecf6dbd1f9b0f0c7e9853098fc96";

/// Keccak-256 of the input where byte i = i % 251, at lengths around the
/// 136-byte rate and twice the rate.
#[cfg(feature = "keccak-256")]
const KECCAK256_BOUNDARIES: [(usize, &str); 9] = [
    (
        0,
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    ),
    (
        1,
        "bc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a",
    ),
    (
        134,
        "861e165162f806cd361c4421a48f205820ddf4deb02db9f041f48e179ddada97",
    ),
    (
        135,
        "cbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62",
    ),
    (
        136,
        "7ce759f1ab7f9ce437719970c26b0a66ff11fe3e38e17df89cf5d29c7d7f807e",
    ),
    (
        137,
        "ac73d4fae68b8453f764007c1a20ce95994187861f0c3227a3a8e99a73a3b1db",
    ),
    (
        271,
        "27eceb59ebc3dc8a04a5b135be641591a7278540e4556a2ba9f408194e666ec3",
    ),
    (
        272,
        "8e2476e65823b24d96ebe239f2c1534cdf763e689e2410c3b1cb0c74e6177bfc",
    ),
    (
        273,
        "3f02f134370e4debb95140ef49ddd3aed8c65ff1ed83a43f1b269421f179c5f9",
    ),
];

#[cfg(feature = "keccak-256")]
fn keccak256_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Keccak256, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The short messages: the empty message, "abc", the function signature and
/// the rate-boundary lengths of the pattern input.
#[cfg(feature = "keccak-256")]
fn keccak256_short_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), KECCAK256_EMPTY),
        (b"abc".to_vec(), KECCAK256_ABC),
        (b"transfer(address,uint256)".to_vec(), KECCAK256_TRANSFER),
    ];
    for (len, expected) in KECCAK256_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "keccak-256")]
#[test]
fn keccak256_reference_vectors_one_shot() {
    for (input, expected) in keccak256_short_messages() {
        keccak256_check(
            hash_bytes(Algorithm::Keccak256, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    keccak256_check(
        hash_bytes(Algorithm::Keccak256, &million).unwrap(),
        KECCAK256_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "keccak-256")]
#[test]
fn keccak256_function_selector_is_the_first_four_digest_bytes() {
    let digest = hash_bytes(Algorithm::Keccak256, b"transfer(address,uint256)").unwrap();
    assert_eq!(digest.as_bytes()[..4], [0xa9, 0x05, 0x9c, 0xbb]);
}

#[cfg(feature = "keccak-256")]
#[test]
fn keccak256_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in keccak256_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Keccak256);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            keccak256_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Keccak256);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        keccak256_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "keccak-256")]
#[test]
fn keccak256_large_input_splits_chunks_and_readers() {
    let input = (0..65_600).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same reference tool as `KECCAK256_EMPTY`.
    let expected = "e83a9e9b34e360206f2c974d7a4b4e47178e32f6d3348b4d9c386d2f8bb2c21c";
    keccak256_check(
        hash_bytes(Algorithm::Keccak256, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with; it is not a multiple of the rate.
    for split in [
        1, 135, 136, 137, 271, 272, 273, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::Keccak256);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        keccak256_check(state.finalize(), expected, &format!("split {split}"));
    }
    let mut state = Hasher::new(Algorithm::Keccak256);
    for chunk in input.chunks(37) {
        state.update(chunk).unwrap();
    }
    keccak256_check(state.finalize(), expected, "37-byte chunks");
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    keccak256_check(
        hash_reader(Algorithm::Keccak256, reader).unwrap(),
        expected,
        "short reader",
    );
    keccak256_check(
        hash_reader(Algorithm::Keccak256, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    keccak256_check(
        hash_reader(Algorithm::Keccak256, &input[..32768]).unwrap(),
        "30a08f604929df0d3c6e643da49652a65516d811a9acdab8e7838127a17a004e",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    keccak256_check(
        hash_reader(Algorithm::Keccak256, reader).unwrap(),
        KECCAK256_MILLION_A,
        "one million 'a', short reader",
    );
}

/// Keccak-256 and SHA3-256 share the sponge, the rate and the output length
/// and differ only in the first padding byte (0x01 against 0x06), so their
/// digests differ, including the 135-byte case where that byte is 0x81 against
/// 0x86.
#[cfg(all(feature = "keccak-256", feature = "sha3-256"))]
#[test]
fn keccak256_differs_from_sha3_256() {
    let short_pad = (0..135).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for (input, expected) in [
        (&b""[..], KECCAK256_EMPTY),
        (&b"abc"[..], KECCAK256_ABC),
        (&short_pad[..], KECCAK256_BOUNDARIES[3].1),
    ] {
        let context = format!("{}-byte input", input.len());
        let keccak = hash_bytes(Algorithm::Keccak256, input).unwrap();
        let sha3 = hash_bytes(Algorithm::Sha3_256, input).unwrap();
        keccak256_check(keccak.clone(), expected, &context);
        assert_eq!(sha3.as_bytes().len(), 32, "{context}");
        assert_ne!(keccak.as_bytes(), sha3.as_bytes(), "{context}");
    }
    assert_eq!(
        hash_bytes(Algorithm::Sha3_256, b"").unwrap().to_hex(),
        SHA3_256_EMPTY
    );
    assert_eq!(
        hash_bytes(Algorithm::Sha3_256, b"abc").unwrap().to_hex(),
        SHA3_256_ABC
    );
}

/// BLAKE3 of the empty message and of "abc". Expected values here and below are
/// from the official BLAKE3 C implementation (portable back end) at commit
/// 657284b1fa4c4378aa7422b4450dcb5c2c9052fc, cross-checked with
/// reference_impl/reference_impl.rs from the same commit. The empty digest also
/// equals the first 32 bytes of the `input_len` 0 case of test_vectors.json.
#[cfg(feature = "blake3")]
const BLAKE3_EMPTY: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
#[cfg(feature = "blake3")]
const BLAKE3_ABC: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

#[cfg(feature = "blake3")]
const BLAKE3_MILLION_A: &str = "616f575a1b58d4c9797d4217b9730ae5e6eb319d76edef6549b46f4efe31ff8b";

/// BLAKE3 of the input where byte i = i % 251, at lengths around the 64-byte block
/// and the 1024-byte chunk, with odd and even chunk counts and several tree shapes.
#[cfg(feature = "blake3")]
const BLAKE3_BOUNDARIES: [(usize, &str); 19] = [
    (
        0,
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    ),
    (
        1,
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    ),
    (
        63,
        "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
    ),
    (
        64,
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    ),
    (
        65,
        "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
    ),
    (
        1023,
        "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
    ),
    (
        1024,
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
    ),
    (
        1025,
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    ),
    (
        2047,
        "58830fbf51a4423c573b164471690570e544cfe793bead46225664796b4b1467",
    ),
    (
        2048,
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
    ),
    (
        2049,
        "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
    ),
    (
        3072,
        "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
    ),
    (
        3073,
        "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
    ),
    (
        4096,
        "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
    ),
    (
        4097,
        "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995",
    ),
    (
        5120,
        "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833",
    ),
    (
        7168,
        "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a",
    ),
    (
        8192,
        "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
    ),
    (
        8193,
        "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
    ),
];

#[cfg(feature = "blake3")]
fn blake3_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Blake3, "{context}");
    assert_eq!(digest.as_bytes().len(), 32, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The named messages: the empty message, "abc" and the block- and
/// chunk-boundary lengths of the pattern input.
#[cfg(feature = "blake3")]
fn blake3_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![(Vec::new(), BLAKE3_EMPTY), (b"abc".to_vec(), BLAKE3_ABC)];
    for (len, expected) in BLAKE3_BOUNDARIES {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), expected));
    }
    messages
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_reference_vectors_one_shot() {
    for (input, expected) in blake3_messages() {
        blake3_check(
            hash_bytes(Algorithm::Blake3, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    blake3_check(
        hash_bytes(Algorithm::Blake3, &million).unwrap(),
        BLAKE3_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in blake3_messages() {
        let len = input.len();
        // Every split of the messages up to 130 bytes (two blocks and change).
        if len <= 130 {
            for split in 0..=len {
                let mut state = Hasher::new(Algorithm::Blake3);
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                blake3_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, split {split}"),
                );
            }
        }
        let mut state = Hasher::new(Algorithm::Blake3);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        blake3_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_large_input_splits_chunks_and_readers() {
    // 70,000 bytes: 68 full chunks and a partial 69th, so several subtrees merge.
    let input = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same generators as `BLAKE3_EMPTY`.
    let expected = "5a8ef06db0fc4e6c27f6e4a44e333916934b860d747d8d65f56df4597f0421bf";
    blake3_check(
        hash_bytes(Algorithm::Blake3, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with, a multiple of the chunk size.
    for split in [
        1, 63, 64, 65, 1023, 1024, 1025, 2047, 2048, 2049, 32767, 32768, 32769, 65536, 69999,
    ] {
        let mut state = Hasher::new(Algorithm::Blake3);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        blake3_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [37, 1024] {
        let mut state = Hasher::new(Algorithm::Blake3);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        blake3_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    blake3_check(
        hash_reader(Algorithm::Blake3, reader).unwrap(),
        expected,
        "short reader",
    );
    blake3_check(
        hash_reader(Algorithm::Blake3, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    // Exactly one `hash_reader` stack buffer, 32 chunks: the last chunk must wait for EOF so
    // that the root is the top parent node.
    blake3_check(
        hash_reader(Algorithm::Blake3, &input[..32768]).unwrap(),
        "162183d1f9184474f5a5c9e6224e66720cdb6523f822e52d9b1efa30893f48f9",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    blake3_check(
        hash_reader(Algorithm::Blake3, reader).unwrap(),
        BLAKE3_MILLION_A,
        "one million 'a', short reader",
    );
}

/// The BLAKE3 references above through every execution (`common::executions`),
/// so the NEON back end, where it is usable, is held to the same values: one
/// update, pieces that do and do not fill four-chunk groups, and the reader.
#[cfg(feature = "blake3")]
#[test]
fn blake3_reference_vectors_through_every_execution() {
    let large = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut messages = blake3_messages();
    messages.push((
        large,
        "5a8ef06db0fc4e6c27f6e4a44e333916934b860d747d8d65f56df4597f0421bf",
    ));
    messages.push((vec![b'a'; 1_000_000], BLAKE3_MILLION_A));
    for execution in common::executions(Algorithm::Blake3) {
        for (input, expected) in &messages {
            let context = format!("{}-byte input, {execution:?}", input.len());
            let mut state = common::hasher_with(Algorithm::Blake3, &execution);
            state.update(input).unwrap();
            blake3_check(
                state.finalize(),
                expected,
                &format!("{context}, one update"),
            );
            for size in [37, 1024, 4096, 4097, 65_536] {
                let mut state = common::hasher_with(Algorithm::Blake3, &execution);
                for piece in input.chunks(size) {
                    state.update(piece).unwrap();
                }
                blake3_check(state.finalize(), expected, &format!("{context}, {size}"));
            }
            let digest = common::hasher_with(Algorithm::Blake3, &execution)
                .digest_reader(&input[..])
                .unwrap();
            blake3_check(digest, expected, &format!("{context}, digest_reader"));
        }
    }
}

#[cfg(feature = "xxh3-64")]
const XXH3_64_EMPTY: &str = "2d06800538d394c2";
#[cfg(feature = "xxh3-64")]
const XXH3_64_ABC: &str = "78af5f94892f3950";
#[cfg(feature = "xxh3-64")]
const XXH3_64_MILLION_A: &str = "b1fd6fae5285c4eb";

/// XXH3-64 (seed 0, default secret) of the input where byte i = i % 251, for
/// every length 0..=260, which crosses each size-class boundary (0, 3/4, 8/9,
/// 16/17, 128/129, 240/241). Expected values from the official xxHash reference
/// implementation, xxhash.h 0.8.5 (Cyan4973/xxHash commit
/// 2ec67caeb18ec15ae60c0853174331089acddfc0), compiled with cc and printed in
/// canonical (big-endian) form with XXH64_canonicalFromHash(XXH3_64bits(...)).
#[cfg(feature = "xxh3-64")]
const XXH3_64_ASCENDING: [&str; 261] = [
    "2d06800538d394c2",
    "c44bdff4074eecdb",
    "d6645fc3051a9457",
    "5f4299fc161c9cbb",
    "60dab036a58211f2",
    "b075753a84ca0fbe",
    "a6584d1d9a6ae704",
    "0cd2084a62406b69",
    "3a1c2d7c85af88f8",
    "e9612598145bb9dc",
    "ab69a08ef83d8f77",
    "1cf396aa4de6198d",
    "5ace6a511c10894b",
    "b7a5d8a8309a2cb9",
    "4cf45c944a9a2237",
    "55ecedc2b87bb042",
    "8355e3a6f61770db",
    "9ef341a99de37328",
    "f6912490d4c0eed5",
    "60e726143cf50312",
    "287caa944e605ead",
    "a3da40c070cbef9b",
    "df37f23c184ca69d",
    "4249dc231e848632",
    "eb173b2aa3b5397a",
    "db40d95e77fd686a",
    "d607e6ba3e470052",
    "a1d275b820e82645",
    "006a1c5aa6886dd8",
    "be00abd554eacb30",
    "6186a5fc585cd212",
    "4f36db8e4df378fd",
    "3523581fe96e4c05",
    "e68c56ba88991e58",
    "d84fded708f1f347",
    "f4977302ca30ce8d",
    "55a876acbbb0eb1e",
    "29abb110fd909861",
    "21e651be7c77ebea",
    "0ba471800a776ea5",
    "cdb099831361923c",
    "d52d2efa62abeaa5",
    "85568948a15f6877",
    "020c7b9dd4addaed",
    "88837c359af56b89",
    "2305fa2165467df5",
    "559b2ccce201bb60",
    "f054c7464a5aebb2",
    "57433c648f7d24c9",
    "62b06cd1a1b4e538",
    "1e3a60ad83a45a8e",
    "2e912235f3934eec",
    "6f00b59e877b63dd",
    "cd3da0c3061979cf",
    "a2e88646c865b4b6",
    "530dd3a74f500b7a",
    "bc77d05ff952f606",
    "ca52f3b2efc5503c",
    "4588e6254a88f676",
    "a7ba95e91d33b630",
    "0c5e8ca8a3b5c850",
    "0c5eec0aea652be0",
    "bf3e472f55758d52",
    "aaa5f0fb98a36ae8",
    "6187eb9089b0ed55",
    "6928c76ce90422d0",
    "d79dee0c87147d00",
    "119f9655f899a742",
    "ee013f389c00e3b3",
    "5f7c05fb62454853",
    "b86c2dd507f146ae",
    "dee7613f0f139cb9",
    "62c7252a413f57bb",
    "7514f2bf038223a1",
    "87762ce6b87924ca",
    "e2de703af12b5d92",
    "6c0898d4da074929",
    "089b4cf3acbda816",
    "6d4ab01996fdd3de",
    "890b555fdb68b963",
    "abb472edd4e038cf",
    "454678581ae93218",
    "63ae166031e5a077",
    "5cfe3178323238ed",
    "224d31bb03de0dfb",
    "4def7be0e0dff0f1",
    "0181f655a152edbd",
    "31baa7acafe4f000",
    "41e421a697010658",
    "533e25b683362bee",
    "8dd108db13da3c18",
    "93904007bc6d47ae",
    "a4922046e2bb27b3",
    "a0c3226627545fe7",
    "4685cee4471fd978",
    "12733e48f5599bf8",
    "278a3e12ea046dfb",
    "e7220282dc4e14f4",
    "3c20a6d10a33cee8",
    "3a0328431f88bc99",
    "004e4f921a64bd1c",
    "da940fa6f79c4954",
    "3e2be9536af8df45",
    "6b1ba218b1e061ab",
    "5a1fbc92cb2298f7",
    "fd4308f21448de17",
    "c2fdf1755f4689dd",
    "0405b11ba28f5180",
    "ec76832a1457ac62",
    "7084830a78c48665",
    "f730fd5e70876df2",
    "b0d786133f3dd93f",
    "153e9963db232fec",
    "0a11622f52b007e0",
    "850404d780bc625e",
    "25283eaf44fda94e",
    "2c7a66dbb84a0709",
    "b654dfc4f18dff5d",
    "c8773fecb3cb9ee1",
    "c437313d1e7fa38e",
    "956b583a7f1546d6",
    "0c679252506b55df",
    "3855e79b7aacc2c8",
    "19693d4dc9791d1d",
    "d9aa8dfd7cc56cce",
    "595d6751cffed7c7",
    "6c2a9eb7459cdc61",
    "120b9787f8425f2f",
    "85c6174c7ff4c46b",
    "ec7642b431ba3e5a",
    "4d3224b100908a87",
    "e57f7ea6741fe3a0",
    "d657142dc1f1a099",
    "8dc9d5cb41405ef6",
    "e1ab85dfd80df962",
    "796545fcfd3cf3b5",
    "2ed9e11968e28542",
    "876fa7031dee0220",
    "67be05f22fea7cb5",
    "0f224daa62c3f747",
    "906cf01a9db8c24e",
    "145153a0384c7e8a",
    "3cf680ca987c8288",
    "8222e885f060341d",
    "028e1e35ff4c0a01",
    "2a4ed9deff68c7a1",
    "74069fb7c4f7dd6f",
    "3a89964f563bcbfb",
    "e476219536ec5d8f",
    "2e9dee3086ed4d70",
    "6ce36f04dce72352",
    "7524a6a1a31a832a",
    "abcacd6329c49b0f",
    "9cabf6206b86d3ef",
    "e3f13a01bd125b95",
    "1e448f73005630be",
    "f871baa358d29367",
    "61f07042c74f698a",
    "3c8da3c8da4e3a5d",
    "03ff9a757547fbc8",
    "5bea9075ec9401b8",
    "ed4fa53926907f3b",
    "5ce2b5693cf23a70",
    "af23aa983bb0b162",
    "cf9bddec56a794ba",
    "b3ca854f13cbd2fe",
    "96ee19ea3b11223a",
    "ba0d6be58aae49d2",
    "2dde78de8f1dc876",
    "bbc3f9090ae859e4",
    "349fd38213d72f8b",
    "fe4c23279c750c9d",
    "bc8f9a68c73f8631",
    "9de08ca91202f62f",
    "f3f2e7a7f535ec71",
    "74d6cfe06fc7b4a8",
    "5e602e3c1b03d445",
    "404cf07874724e14",
    "e8f0e39ee2aaf638",
    "fb5c2d00f2cc5819",
    "84dd6b341473d22f",
    "fa51369ca7515cce",
    "55ea96c0068071d9",
    "edf285fbff6d9ce4",
    "d0e044fc0743c6b4",
    "8a20e410f226745d",
    "a41c4a525fb963b2",
    "1b6472e62da7a754",
    "8422818bc79f5e68",
    "dad564b073a99435",
    "c55ba5098d9e9372",
    "9b49b643c8fc32d5",
    "981eb7df4a4911d7",
    "2165be17461aed39",
    "0cdc139ba4a64ee9",
    "40437244a90b7535",
    "6cf6fdd303608382",
    "fea27097e0b9f2b8",
    "0fda57f2f08564bb",
    "67910415e17846a3",
    "f42a8864feaf0703",
    "1485411ca6c9c142",
    "a57f566ce9559b3c",
    "12adb2de004a2684",
    "d150edca77d1f751",
    "c188ee396e9da695",
    "e6411760845af960",
    "83b163134fed06fa",
    "b3ae1ea0378c9a7a",
    "5eb1d46288df0860",
    "8c2136b1f27542f9",
    "f4f35c71de882299",
    "2a9cc9635d09694a",
    "9b8f17c60345d312",
    "eba21f24caaaca75",
    "6f4f209b2511bba9",
    "5ae515e814d22011",
    "72b3e86eae9cfa89",
    "2912cfc4940f3fc6",
    "304a18861b62f2df",
    "e6e4ff0fdcf55dc6",
    "ab14f6747d8a02f3",
    "cc9ac65fb9712d24",
    "49c23dc521f5e4bd",
    "d12a5973497df13c",
    "ac717d1281303880",
    "e2dc64fb83c89fd4",
    "4e1b39e049a013ca",
    "c7fcb94f21bd90f9",
    "91c9c4d3a7035245",
    "98259ee6beae57c2",
    "f60007e0ce760833",
    "2dfdce69f3caf81a",
    "b410dbdf6a6b1f1f",
    "7b5821fb6ea7ae61",
    "918574fff63edf52",
    "f55dadb2566c55b2",
    "c83d89221fb82425",
    "30449a0b4899dee9",
    "972b14e3c46f214b",
    "375a384d957fe865",
    "02e8cd95421c6d02",
    "ddcb33c494051832",
    "8835f9529193e3dc",
    "bc17c91ec3cf8d7f",
    "212bed2b977684df",
    "8ccdd068e3e80d1c",
    "cebcaa2e80a9e510",
    "5a67f1d02ee50e0c",
    "9aab4770f79297a9",
    "3a07e271a5dab0a3",
    "564104333ca5ceda",
    "8f6ed8ff498a72a1",
    "ad3270994185ac40",
    "c37ac750a80d3957",
    "074191baf9c49567",
    "44f5d90dacde463a",
    "88fc3f7934a6c9be",
    "b94f5a54f8478f1a",
    "6a928d5cc8e45395",
    "6f7e515a33dc36bb",
];

#[cfg(feature = "xxh3-64")]
fn xxh3_64_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Xxh3_64, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The named messages: the empty message, "abc" and every length 0..=260 of the
/// pattern input.
#[cfg(feature = "xxh3-64")]
fn xxh3_64_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![(Vec::new(), XXH3_64_EMPTY), (b"abc".to_vec(), XXH3_64_ABC)];
    for (len, expected) in XXH3_64_ASCENDING.iter().enumerate() {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), *expected));
    }
    messages
}

#[cfg(feature = "xxh3-64")]
#[test]
fn xxh3_64_reference_vectors_one_shot() {
    assert_eq!(XXH3_64_ASCENDING[0], XXH3_64_EMPTY);
    for (input, expected) in xxh3_64_messages() {
        xxh3_64_check(
            hash_bytes(Algorithm::Xxh3_64, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    xxh3_64_check(
        hash_bytes(Algorithm::Xxh3_64, &million).unwrap(),
        XXH3_64_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "xxh3-64")]
#[test]
fn xxh3_64_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in xxh3_64_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Xxh3_64);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            xxh3_64_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Xxh3_64);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        xxh3_64_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "xxh3-64")]
#[test]
fn xxh3_64_million_a_splits_and_byte_updates() {
    let million = vec![b'a'; 1_000_000];
    // Every split would be 10^6 hashes of 10^6 bytes; take the stripe, buffer
    // and block boundaries near both ends and the middle instead.
    let mut splits = Vec::new();
    for base in [0, 1024, 500_000, 1_000_000 - 1024] {
        for offset in [1, 63, 64, 65, 239, 240, 241, 255, 256, 257, 1023, 1024] {
            splits.push(base + offset);
        }
    }
    splits.push(999_999);
    for split in splits {
        let mut state = Hasher::new(Algorithm::Xxh3_64);
        state.update(&million[..split]).unwrap();
        state.update(&million[split..]).unwrap();
        xxh3_64_check(
            state.finalize(),
            XXH3_64_MILLION_A,
            &format!("split {split}"),
        );
    }
    let mut state = Hasher::new(Algorithm::Xxh3_64);
    for byte in million.chunks(1) {
        state.update(byte).unwrap();
    }
    xxh3_64_check(state.finalize(), XXH3_64_MILLION_A, "one-byte updates");
}

#[cfg(feature = "xxh3-64")]
#[test]
fn xxh3_64_large_input_splits_chunks_and_readers() {
    // 70,000 bytes: 68 full 1024-byte blocks and a partial 69th.
    let input = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same reference implementation as `XXH3_64_ASCENDING`.
    let expected = "c30ebc4be7b94cbb";
    xxh3_64_check(
        hash_bytes(Algorithm::Xxh3_64, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with, a multiple of the block size.
    for split in [
        1, 63, 64, 65, 239, 240, 241, 255, 256, 257, 1023, 1024, 1025, 2047, 2048, 2049, 32767,
        32768, 32769, 65536, 69936, 69999,
    ] {
        let mut state = Hasher::new(Algorithm::Xxh3_64);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        xxh3_64_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [37, 1024] {
        let mut state = Hasher::new(Algorithm::Xxh3_64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        xxh3_64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    xxh3_64_check(
        hash_reader(Algorithm::Xxh3_64, reader).unwrap(),
        expected,
        "short reader",
    );
    xxh3_64_check(
        hash_reader(Algorithm::Xxh3_64, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    // Exactly one `hash_reader` stack buffer, 32 blocks: the last stripe must wait for EOF.
    xxh3_64_check(
        hash_reader(Algorithm::Xxh3_64, &input[..32768]).unwrap(),
        "e39cdfc79c863d7c",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    xxh3_64_check(
        hash_reader(Algorithm::Xxh3_64, reader).unwrap(),
        XXH3_64_MILLION_A,
        "one million 'a', short reader",
    );
}

#[cfg(feature = "xxh3-128")]
const XXH3_128_EMPTY: &str = "99aa06d3014798d86001c324468d497f";
#[cfg(feature = "xxh3-128")]
const XXH3_128_ABC: &str = "06b05ab6733a618578af5f94892f3950";
#[cfg(feature = "xxh3-128")]
const XXH3_128_MILLION_A: &str = "a545df8e384a9579b1fd6fae5285c4eb";

/// XXH3-128 (seed 0, default secret) of the input where byte i = i % 251, for
/// every length 0..=260, which crosses each size-class boundary (0, 3/4, 8/9,
/// 16/17, 128/129, 240/241). Expected values from the official xxHash reference
/// implementation, xxhash.h 0.8.5 (Cyan4973/xxHash commit
/// 2ec67caeb18ec15ae60c0853174331089acddfc0), compiled with cc and printed in
/// canonical form (high 64 bits, then low 64 bits, each big-endian) with
/// XXH128_canonicalFromHash(XXH3_128bits(...)).
#[cfg(feature = "xxh3-128")]
const XXH3_128_ASCENDING: [&str; 261] = [
    "99aa06d3014798d86001c324468d497f",
    "a6cd5e9392000f6ac44bdff4074eecdb",
    "6a4a5274c1b0d3add6645fc3051a9457",
    "e3b55f57945a17cf5f4299fc161c9cbb",
    "eb70bf5fc779e9e6a6111d53e80a3db5",
    "9434532106a7c141c920d2347a85929b",
    "545f093d32b168fea6b52f4dea3896a3",
    "61ce291bc3a4357ddbb207821e6d5efe",
    "e1e4432a62217fe4cfd50c61c8bb98c1",
    "16c769d83e4aebce907931979dca3746",
    "bd930669a87b4b37e67bf1ad8dcf73a8",
    "acad80718f47d4947d67cfc1730f22a3",
    "38f92247a7f73cc57780eb31198f13ca",
    "ae92e123e9472408bd795526190266c0",
    "5f91e6bf7418cfaa55d65715e2a57c31",
    "301a9f754e8f569a0017ea4be19bc787",
    "72950631827607e2842812cc870dcae2",
    "685bc458b37d057fc06e233df7729217",
    "87ce996bb5576d8de3a3c96bb0af2c23",
    "7619bcef2e311cd8c47ddc58873793df",
    "21773a7052c02d6ccd7648afa6f388d9",
    "8a4041b35671eb13a164ba24f6f79875",
    "0e6de6e1703db8ed8c8390c8c8802fd4",
    "20ca26dac2caca2e3119add26bd200ee",
    "bcb7bbf24fcbfc6148f9b79ee9ca6dac",
    "a1fe1691f0fe1cfca7b4a36c58242f29",
    "6ea5062088fef1de3c85cae7df42b2f1",
    "745befe2488c7a09f11035e10b18b955",
    "be16c1776a1f5eadc4e059e72278b162",
    "620ce6a5759b55a06aef903c8e23515f",
    "3aff095d8101ed257acbb0a0182c3b1a",
    "4ed3946d393b687bb54de3993874ed20",
    "25e7c9b3424ceed2457d9566b6fcd697",
    "02175c3aabb00637e08d84951339de86",
    "e363674931966b9f4e78bcb8c1d6bdb0",
    "b4cbb700779860e3e4df1d7cd96a31df",
    "20479b7c1480c287a05eff1f186545bf",
    "cc6e83c764fa520307489954a096ebe6",
    "7a9949cc5cfec18af04351de7f25c53c",
    "a2a43ecf2261c99bbc795b44f3ee3cd6",
    "ac0d2e5529ce03e1adf48697ba2c0f24",
    "3e09ac52b883e0cea880f2d1fbb60860",
    "7b03df05f549212e275c34445d6b2cc6",
    "cc2fe663ff3cc3432b0dcc14ebef9bcb",
    "393ab528c01492214c78179897d83c46",
    "3ec3cdb409b184218b3814e7c007970b",
    "1e9c9189bd3ead2f4c96abe6af850d9d",
    "18068ea934834d62c22a4974857b1d97",
    "d750a7889a2e7adaf6b46e1097bd1836",
    "caa11bd56e7cba52b121a685a8175285",
    "57541372b7a3c10a5cb67f7a0fc0161d",
    "53525c82aa148157bfb6f062febd84e5",
    "bd3d41a1e678114344073b72173aac0f",
    "f77ba1f98f87e4b2bc6f2e1b61188829",
    "95cb97e7a116693d89593235cf4dda13",
    "d7420506a37184c24d27405399d46ba6",
    "9e4390d2170659904a1730efd65eb655",
    "5e64d4208dfd0a7e1ad1f990261ef778",
    "595f26cc150f3a2a05c6485e9206cacc",
    "e034ff6727fd2c73617ac031dc829a51",
    "5790df47b169825b0e80e1344ad84e9f",
    "1ea3d87e06be8cde534edbbb6ab8efb1",
    "1da276e0d03b922b89a330ba1c3f2600",
    "bb8d4c458fac1f120302a39b74a9cf52",
    "9c6e140a465545e590c1971ddb04ce74",
    "ebedf05eeadc28f11aee64a1615de88f",
    "87e3630416459615222165733cf02dee",
    "c96719bac85fcb19937d7d65618ef767",
    "e485f1f2602691e90e78f39e1d59da22",
    "bfb367efef0d1e05922044e1ee05dd6b",
    "a8a2a53fdaab5ca894dbf8feed9edae6",
    "5a26748777416708c64ca9688eb87f29",
    "eb99a32e511d0d546b14834d00dc498d",
    "0c7c21b40a9c9e303a38782dd45c86a7",
    "a5285d6d1418e90b485ff851d141e086",
    "9e4816ccaf74458a69b414e5486d795a",
    "847c26cc179bd36183d5d9fb03be9b05",
    "1fcdb9cb5c7bec442432f75a73a695a9",
    "f4c769d85856e64c28b16e9105615965",
    "a2596820979ca97fad1db6916f3a18ba",
    "7de95cdb06ac1f15ba4b0991a200273d",
    "80ac743f75e45bdce57c13e2f6a55bd1",
    "6f8b138f6201d1df6f58515d4a7ef1f0",
    "bc9c2c35a4b5da772ee8c08004c0a6c3",
    "16e8cc811c98914a7d71bd108adb8567",
    "12b26675dd2059dbe0798d4d3c4c3f86",
    "ce1f52025da733d9bd1b68f247f57397",
    "4ab58e99a6e050cdbb2abc79fef8535e",
    "09620feff983dfb86132f43645656ee4",
    "9349dfdab548b8630bed855ee0e24c33",
    "88de5a8331e6886d7e5352860451f6e2",
    "4e5f1f9e9475157ac60e2e3d218f4c22",
    "abf6ca97b62c53ab90db9aa7d858ff9f",
    "2930ea608f62c51001816861e4bb29d8",
    "750dd8a5239188d882f14a7ab786e0f3",
    "de19f6fe4a2bb296c86d45f8d4a2b90b",
    "c57556e9ccb97efa6e53ab55b4f5558b",
    "9b09227e063da5a25b3284a61f91e97d",
    "9f95b9d4c728cff0369612a17d6e204f",
    "21f112173afab5b768800f5398c7a7e5",
    "da95ef16fd9566f329b20ba5f03ec01e",
    "ba82934b07328df1a1145e3e92013897",
    "7a0a8417f7ee67b4e2a473b707774475",
    "f1939e85429151d6ab091eefc2b2bb6b",
    "b49b871ff1b93f8ab3000bfd18f86029",
    "7ddba6da36bc34572b6a115e7938a270",
    "12797a915e9b8bb2880c24cf4920c5d1",
    "35667f573cca71a67a52bcc92d7f0320",
    "7b853a4da9ea7e17bd8f05e148588720",
    "81f527b6c801c8df9977c31513916258",
    "23f3d2cfc0282f0a01d33f76bba6afe4",
    "d91ad0a1d3da0d7fa839f92954ccd2d1",
    "fb1602dc7a000b4987f6c5c881b9ea74",
    "4a3e8953a065cc66b8c6c9731e559133",
    "940dd930be96a782ec7c0e3f694fafd3",
    "51f3be37070c775aed3e0036bd596175",
    "ec654cbe5ede5b13414612e4066f482a",
    "036cbf6ca63ff9b8fe01f6d3f706246c",
    "a173874f693bf79041a31c7333dbb875",
    "f6ad53e8a5f2ea320fde4c623ea759bc",
    "b206d87e474ec25d397dbb83bafbaf32",
    "d23187630ffdddaafaa34859b0216f8f",
    "9051aef41d53be02f290e7090252942f",
    "ec963f8a85b42ce16720ee10e667b9a2",
    "95e7762a839e12a58af09402f452db36",
    "3d33ea7cfd1b9b4e43c222ca9676d938",
    "0abc206287ce2afe51810be293232106",
    "d5add870c9c9e00f060c2e3ddf0f2fb9",
    "14792fc3af88dc6c05321a0b64d67b41",
    "dd5e74ac6b45f54ebc30b63382b09a3b",
    "6cd2e56a10f1e7073ec5f135d0a7d28f",
    "6da792f1702d44945609cfc79dba18fd",
    "28c4df967c4744053bbadc814231dbf2",
    "a61773403e44b0240b4e997c4916c5ca",
    "8aa6c17cb0d73302b0e3f378660f522a",
    "850c6436f603336afa573c44d9011600",
    "fde3026aa4be9f80af6dd0d03c1ee0b9",
    "c97a574a30b443cc162def0637002dd3",
    "3518e9b6cdf2a0fd9fc2f33418efa613",
    "448ee3e0ee9b86701e54d25e24488cfa",
    "c99c78a5b21f01dcda667c8cd6bbb5bd",
    "5447f9943b2a4dcdd10dfc586d58c18f",
    "91e2ffeeab54903c293e1719034deee3",
    "556944ebbc570dcba79e39c3a16e84d5",
    "2615894ae020ac91582a8a72e9d47a4d",
    "fd1b00537889a95ed7f26da1552f44a8",
    "c9b20fb3e02077e2e975cb4e6a96994d",
    "a7150ac882d50a586595eea24051e7c0",
    "32c018c91439a7d7936276e0e2c6da29",
    "75a8f71a2c626d592a151a2252f4e6cd",
    "20e3b41786ed625b5c16378865dca469",
    "2710a8417bb1a97894b6f0e8f6188c71",
    "b1e9bfc8b119f97cd26e845be7a7d736",
    "e988acc7a6f48fd1420219a38fd582b7",
    "0f8c5f62f3d1fbaff2c0e24bff9b290f",
    "3eebfe9a754ac3d9dad8ef292ea136af",
    "3a714373dd71dfeda5d0cbd481acda6b",
    "ee141cbea4d1a00a33664bc5bb5a8798",
    "fe731585005d8b5c747257ad769dcd71",
    "e34482de7831e5f6aea9455053a8845b",
    "4e95c1cd6dc7bb85c67fcd13c31b09f4",
    "90805aa22c17b7a036ade0cea58f8377",
    "489f61e8da8d4b23676097f306badb1a",
    "da0a1a8f5a6536044153bed5a1bed56b",
    "85d9d76f9d088c7aa605026e67a410dd",
    "a2a060c94c925ef0052b458ff523ecf6",
    "5e92bef417f0311605d99c73a09245f1",
    "245d4b6bfda96ad7d74cc667453d8c40",
    "2c3a1e26671bee7170f109f47a449ef9",
    "fbe5f3fa1f84c3c58ad3d8d72c070f88",
    "0dde80f47644e71ccfa34b684e2a6214",
    "b6e986913d436346caea484f4b1dc846",
    "87418caf2ef59095ab2726cb5630518d",
    "39d1998d9fc69871b755d56a9df39f99",
    "26187d6dad96aa309549b2e2b0d95322",
    "9c11d395414dd589accffc421d279060",
    "0098b78395337cbbf1d92f3ee82136db",
    "7584dca2984447426e8603ee65f1dda3",
    "fea9a600c54e4de33c61c32d58147c38",
    "7192103c6fe56cdb2ed5dcde289bceb3",
    "e3f5dcebae7b3973fdf2fa9ed53e525f",
    "1ce33f18ad534d13703df7008dd91486",
    "807a6af0e4c2678532bef9b4e1b74d98",
    "321280cd3d0b1d423c66d2cd779c6b4e",
    "428b1ff3d46f7e46b42ecd3211292db7",
    "d6d534a2d448b274af184bafd2605e18",
    "b019e982ab1f8a82a99c77f3f9b92f67",
    "3fe09ce8a200272bfdbefe5491dbb87f",
    "0a138fc06a3a074cfba7ab232da3e9d9",
    "54560ecce0a448b5dec47a64206c87f4",
    "fca0d8839e56646c62f09021e56a7f7a",
    "f8a8b7d9aad39ee4b224afe71ffd14d8",
    "10c987dc285c756b050f429c4f52b688",
    "3d8208b09828c15a6bd5421f8667fbce",
    "ce764aa2025fcc43b55b3df7380062bd",
    "bbe1ce24753e04dfc51387350cd999f0",
    "8619e7ec5c724e91c638e97d57b2ecd1",
    "c8777b53916d5811866b70ad8c2e6556",
    "630f7d0ec8b0019b34e547c7ca4017db",
    "bf096359330ee47e7396194134df15d7",
    "cb0395310643ba0edd97e9af3609d9f5",
    "963afad0f23c2227dc67fefc6de39686",
    "ed31f1b50787e6a7dc9ebef0fa5ec6fb",
    "663cdcaa9f1b670e8ac2d8b92a58cc1f",
    "52538a97b2b5f4709bc02fee7246f360",
    "ec5a3c7e1d1a9180c07228807fc35eae",
    "5ef52bfc1f1efe4e41c775ceaeae8c1c",
    "4b618915375812447998e00996ab6b7b",
    "a272ac2bce9287e7571891d42a3d88ef",
    "986ca82715c283d7b2ed244647a2756c",
    "6267f75ec96ab367b4245e9dd547049b",
    "089cd896f43027c846964c892efa04eb",
    "dce7bd252b70588388e261e51a729221",
    "6cbaa69493781d6670ebb433b2a15bd8",
    "df37d5c46836ece6a93f8c0a85128720",
    "f9a70aa9d4e5f0f89e71e3862b6db4aa",
    "d0762927bb27c8f53767c1c9aad31406",
    "2819a05fcf923a988402947b649355ad",
    "7963f29bd30e489b1e213fe356b70e06",
    "b76870aae826af948f0dee77345728b5",
    "005b401041221130161d59f6c9ec6689",
    "d5e42ca70c11d90bfba4edbf8382a1d6",
    "9c00d4b9da167a92d2ab5116d64556db",
    "1634d1625a498f461357556c8fbf7594",
    "21787738bcf2a96cb0e6e8978fa2bfb4",
    "324d96c48b476ea93291285d6a3097fa",
    "de5879b70c3a0b5a027f0584b1281d69",
    "0dfea6a9c3525648ef4f60e2e1adf633",
    "a558c1c894acc504010f2ccbec024023",
    "af9995ac45eafe7a6c760d6fa93bd62c",
    "43eb978279462daedc97d83d2d79df77",
    "fe666ad5b13319536d9ac32b67083076",
    "cf202d5a6b6e613a5e1fdf562b366fe7",
    "1636d7f77a9bf48e20d61004b010bd5c",
    "818b02b847ff628724b9a7a76ebc6095",
    "91dde99bdaf412edb06b7ca84a171bdd",
    "59f5db9375fc582602dbd3ac6193e1ee",
    "cd442c9fc3c392dbc700bda737fe31bd",
    "73a9e8f7bd3283c82a9bddd0e5c4014c",
    "9843ab31a06be0dffe21374628fcc539",
    "65b5be86da5540e7c92b68e16f83bbb6",
    "1da1cb61bcb8a2a102e8cd95421c6d02",
    "162384cb44d1d806ddcb33c494051832",
    "bd2e9fcf378c35e98835f9529193e3dc",
    "3ff493d7a8137ab6bc17c91ec3cf8d7f",
    "dd3c2b0a5bf4798d212bed2b977684df",
    "c7367d0daef22ff68ccdd068e3e80d1c",
    "416337aa7c95c9a4cebcaa2e80a9e510",
    "0e57725d264a87cf5a67f1d02ee50e0c",
    "18ca1230d936d41d9aab4770f79297a9",
    "1a326c285024485c3a07e271a5dab0a3",
    "46e256a4fef0f775564104333ca5ceda",
    "b450717115eda97a8f6ed8ff498a72a1",
    "03894292335f78fbad3270994185ac40",
    "faa032ba61418e39c37ac750a80d3957",
    "65652759c081c563074191baf9c49567",
    "96c36c85d00e5bc544f5d90dacde463a",
    "8c650dc0594ae28188fc3f7934a6c9be",
    "77e5a8df985a5382b94f5a54f8478f1a",
    "5ee2ee377daeda856a928d5cc8e45395",
    "1278ab18ab5720ee6f7e515a33dc36bb",
];

#[cfg(feature = "xxh3-128")]
fn xxh3_128_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Xxh3_128, "{context}");
    assert_eq!(digest.as_bytes().len(), 16, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// The named messages: the empty message, "abc" and every length 0..=260 of the
/// pattern input.
#[cfg(feature = "xxh3-128")]
fn xxh3_128_messages() -> Vec<(Vec<u8>, &'static str)> {
    let mut messages = vec![
        (Vec::new(), XXH3_128_EMPTY),
        (b"abc".to_vec(), XXH3_128_ABC),
    ];
    for (len, expected) in XXH3_128_ASCENDING.iter().enumerate() {
        messages.push(((0..len).map(|i| (i % 251) as u8).collect(), *expected));
    }
    messages
}

#[cfg(feature = "xxh3-128")]
#[test]
fn xxh3_128_reference_vectors_one_shot() {
    assert_eq!(XXH3_128_ASCENDING[0], XXH3_128_EMPTY);
    for (input, expected) in xxh3_128_messages() {
        xxh3_128_check(
            hash_bytes(Algorithm::Xxh3_128, &input).unwrap(),
            expected,
            &format!("{}-byte input, one-shot", input.len()),
        );
    }
    let million = vec![b'a'; 1_000_000];
    xxh3_128_check(
        hash_bytes(Algorithm::Xxh3_128, &million).unwrap(),
        XXH3_128_MILLION_A,
        "one million 'a'",
    );
}

#[cfg(feature = "xxh3-128")]
#[test]
fn xxh3_128_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (input, expected) in xxh3_128_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Xxh3_128);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            xxh3_128_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Xxh3_128);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        xxh3_128_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "xxh3-128")]
#[test]
fn xxh3_128_million_a_splits_and_byte_updates() {
    let million = vec![b'a'; 1_000_000];
    // Every split would be 10^6 hashes of 10^6 bytes; take the stripe, buffer
    // and block boundaries near both ends and the middle instead.
    let mut splits = Vec::new();
    for base in [0, 1024, 500_000, 1_000_000 - 1024] {
        for offset in [1, 63, 64, 65, 239, 240, 241, 255, 256, 257, 1023, 1024] {
            splits.push(base + offset);
        }
    }
    splits.push(999_999);
    for split in splits {
        let mut state = Hasher::new(Algorithm::Xxh3_128);
        state.update(&million[..split]).unwrap();
        state.update(&million[split..]).unwrap();
        xxh3_128_check(
            state.finalize(),
            XXH3_128_MILLION_A,
            &format!("split {split}"),
        );
    }
    let mut state = Hasher::new(Algorithm::Xxh3_128);
    for byte in million.chunks(1) {
        state.update(byte).unwrap();
    }
    xxh3_128_check(state.finalize(), XXH3_128_MILLION_A, "one-byte updates");
}

#[cfg(feature = "xxh3-128")]
#[test]
fn xxh3_128_large_input_splits_chunks_and_readers() {
    // 70,000 bytes: 68 full 1024-byte blocks and a partial 69th.
    let input = (0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    // Same reference implementation as `XXH3_128_ASCENDING`.
    let expected = "b9ee647138722296c30ebc4be7b94cbb";
    xxh3_128_check(
        hash_bytes(Algorithm::Xxh3_128, &input).unwrap(),
        expected,
        "one-shot",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with, a multiple of the block size.
    for split in [
        1, 63, 64, 65, 239, 240, 241, 255, 256, 257, 1023, 1024, 1025, 2047, 2048, 2049, 32767,
        32768, 32769, 65536, 69936, 69999,
    ] {
        let mut state = Hasher::new(Algorithm::Xxh3_128);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        xxh3_128_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [37, 1024] {
        let mut state = Hasher::new(Algorithm::Xxh3_128);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        xxh3_128_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    xxh3_128_check(
        hash_reader(Algorithm::Xxh3_128, reader).unwrap(),
        expected,
        "short reader",
    );
    xxh3_128_check(
        hash_reader(Algorithm::Xxh3_128, &input[..]).unwrap(),
        expected,
        "slice reader",
    );
    // Exactly one `hash_reader` stack buffer, 32 blocks: the last stripe must wait for EOF.
    xxh3_128_check(
        hash_reader(Algorithm::Xxh3_128, &input[..32768]).unwrap(),
        "d2c5641125a310a8e39cdfc79c863d7c",
        "one stack buffer",
    );

    let million = vec![b'a'; 1_000_000];
    let reader = ShortReader {
        remaining: &million,
        interrupts: 1,
    };
    xxh3_128_check(
        hash_reader(Algorithm::Xxh3_128, reader).unwrap(),
        XXH3_128_MILLION_A,
        "one million 'a', short reader",
    );
}

/// The XXH3-64 result is the low half of the XXH3-128 result only for 1 to 3
/// bytes and above 240 bytes (xxHash specification); elsewhere a low half
/// equal to the 64-bit digest means the 64-bit path was reused by mistake.
#[cfg(all(feature = "xxh3-64", feature = "xxh3-128"))]
#[test]
fn xxh3_128_low_half_is_the_64_bit_digest_only_where_specified() {
    for len in (0..=260).chain([1024, 4096, 70_000]) {
        let input = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let wide = hash_bytes(Algorithm::Xxh3_128, &input).unwrap();
        let narrow = hash_bytes(Algorithm::Xxh3_64, &input).unwrap();
        let shared = (1..=3).contains(&len) || len > 240;
        assert_eq!(
            &wide.as_bytes()[8..] == narrow.as_bytes(),
            shared,
            "length {len}"
        );
    }
}

// SipHash-2-4. Expected values are from the reference implementation's
// `vectors.h` (vectors_sip64, key 00..0f, message 00 01 ... of each length)
// and from OpenSSL 4.1.0 (`openssl mac -macopt hexkey:<key> -macopt size:8
// SIPHASH`), which agrees with all 64 reference vectors; see
// `tests/vectors/siphash-2-4/cases.tsv`. Digests are the 8 result bytes in
// little-endian order.

#[cfg(feature = "siphash-2-4")]
const SIPHASH24: Algorithm = Algorithm::SipHash24;

/// The key of the reference vectors, 00 01 ... 0f.
#[cfg(feature = "siphash-2-4")]
const SIPHASH24_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The reference key reversed, ff ee ... 00, so k0 and k1 differ from both
/// the reference key and the zero key in every byte.
#[cfg(feature = "siphash-2-4")]
const SIPHASH24_OTHER_KEY: [u8; 16] = [
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
];

/// `vectors_sip64` of the reference implementation for lengths 0 to 63, then
/// OpenSSL for length 64; the message of length n is bytes 00 01 ... (n - 1).
#[cfg(feature = "siphash-2-4")]
const SIPHASH24_SEQUENTIAL: [&str; 65] = [
    "310e0edd47db6f72",
    "fd67dc93c539f874",
    "5a4fa9d909806c0d",
    "2d7efbd796666785",
    "b7877127e09427cf",
    "8da699cd64557618",
    "cee3fe586e46c9cb",
    "37d1018bf50002ab",
    "6224939a79f5f593",
    "b0e4a90bdf82009e",
    "f3b9dd94c5bb5d7a",
    "a7ad6b22462fb3f4",
    "fbe50e86bc8f1e75",
    "903d84c02756ea14",
    "eef27a8e90ca23f7",
    "e545be4961ca29a1",
    "db9bc2577fcc2a3f",
    "9447be2cf5e99a69",
    "9cd38d96f0b3c14b",
    "bd6179a71dc96dbb",
    "98eea21af25cd6be",
    "c7673b2eb0cbf2d0",
    "883ea3e395675393",
    "c8ce5ccd8c030ca8",
    "94af49f6c650adb8",
    "eab8858ade92e1bc",
    "f315bb5bb835d817",
    "adcf6b0763612e2f",
    "a5c91da7acaa4dde",
    "716595876650a2a6",
    "28ef495c53a387ad",
    "42c341d8fa92d832",
    "ce7cf2722f512771",
    "e37859f94623f3a7",
    "381205bb1ab0e012",
    "ae97a10fd434e015",
    "b4a31508beff4d31",
    "81396229f0907902",
    "4d0cf49ee5d4dcca",
    "5c73336a76d8bf9a",
    "d0a704536ba93e0e",
    "925958fcd6420cad",
    "a915c29bc8067318",
    "952b79f3bc0aa6d4",
    "f21df2e41d4535f9",
    "87577519048f53a9",
    "10a56cf5dfcd9adb",
    "eb75095ccd986cd0",
    "51a9cb9ecba312e6",
    "96afadfc2ce666c7",
    "72fe52975a4364ee",
    "5a1645b276d592a1",
    "b274cb8ebf87870a",
    "6f9bb4203de7b381",
    "eaecb2a30b22a87f",
    "9924a43cc1315724",
    "bd838d3aafbf8db7",
    "0b1a2a3265d51aea",
    "135079a3231ce660",
    "932b2846e4d70666",
    "e1915f5cb1eca46c",
    "f325965ca16d629f",
    "575ff28e60381be5",
    "724506eb4c328a95",
    "d8ca02850bc4d2ac",
];

#[cfg(feature = "siphash-2-4")]
fn siphash24_check(digest: hasher::Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), SIPHASH24, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), common::decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "siphash-2-4")]
fn siphash24_hasher(key: Option<&[u8]>) -> Hasher {
    let params = match key {
        Some(key) => hasher::Params::new().key(key),
        None => hasher::Params::new(),
    };
    Hasher::with_params(SIPHASH24, &params).unwrap()
}

/// A key (`None` for no key), a message and its digest.
#[cfg(feature = "siphash-2-4")]
type SipHash24Case = (Option<&'static [u8]>, Vec<u8>, &'static str);

/// `(key, message, digest)`: no key, the zero key, the reference key and the
/// reversed key, over short messages.
#[cfg(feature = "siphash-2-4")]
fn siphash24_short_messages() -> Vec<SipHash24Case> {
    let mut messages: Vec<SipHash24Case> = vec![
        (None, Vec::new(), "d70077739d4b921e"),
        (Some(&[0; 16]), Vec::new(), "d70077739d4b921e"),
        (None, b"abc".to_vec(), "deee70479684c83f"),
        (Some(&SIPHASH24_KEY), b"abc".to_vec(), "a50720aa53fabc5d"),
        (
            Some(&SIPHASH24_OTHER_KEY),
            b"abc".to_vec(),
            "0042357fb4137366",
        ),
        (Some(&SIPHASH24_OTHER_KEY), Vec::new(), "e93c6eeaf4f3166d"),
    ];
    for (len, expected) in SIPHASH24_SEQUENTIAL.iter().enumerate() {
        messages.push((Some(&SIPHASH24_KEY), (0..len as u8).collect(), expected));
    }
    messages
}

/// The paper's Appendix A example: key 00..0f and the 15-byte message
/// 00..0e give the 64-bit result 0xa129ca6149be45e5, whose digest bytes are
/// written least significant first.
#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_paper_example_is_little_endian() {
    let mut state = siphash24_hasher(Some(&SIPHASH24_KEY));
    state.update(&(0..15).collect::<Vec<u8>>()).unwrap();
    let digest = state.finalize();
    siphash24_check(digest.clone(), "e545be4961ca29a1", "Appendix A");
    let value = u64::from_le_bytes(digest.as_bytes().try_into().unwrap());
    assert_eq!(value, 0xa129_ca61_49be_45e5);
}

#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_reference_vectors_one_shot() {
    for (key, input, expected) in siphash24_short_messages() {
        let mut state = siphash24_hasher(key);
        state.update(&input).unwrap();
        siphash24_check(
            state.finalize(),
            expected,
            &format!("{}-byte input, key {key:?}", input.len()),
        );
    }
}

#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (key, input, expected) in siphash24_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = siphash24_hasher(key);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            siphash24_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = siphash24_hasher(key);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        siphash24_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

/// No key, `Hasher::new`, `hash_bytes` and the explicit zero key give the
/// same digest, and the reference key gives a different one.
#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_no_key_is_the_zero_key() {
    for len in (0..=64).chain([255, 256, 257, 1000]) {
        let input = common::pattern(len);
        let default = hash_bytes(SIPHASH24, &input).unwrap();
        let mut state = Hasher::new(SIPHASH24);
        state.update(&input).unwrap();
        assert_eq!(state.finalize(), default, "Hasher::new, length {len}");
        for key in [None, Some(&[0u8; 16][..])] {
            let mut state = siphash24_hasher(key);
            state.update(&input).unwrap();
            assert_eq!(state.finalize(), default, "{key:?}, length {len}");
        }
        let mut state = siphash24_hasher(Some(&SIPHASH24_KEY));
        state.update(&input).unwrap();
        assert_ne!(state.finalize(), default, "reference key, length {len}");
    }
}

/// Every byte of the key matters: flipping any one bit changes the digest.
#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_every_key_byte_changes_the_digest() {
    let input = common::pattern(20);
    let mut state = siphash24_hasher(Some(&SIPHASH24_KEY));
    state.update(&input).unwrap();
    let reference = state.finalize();
    for index in 0..16 {
        for bit in [0x01, 0x80] {
            let mut key = SIPHASH24_KEY;
            key[index] ^= bit;
            let mut state = siphash24_hasher(Some(&key));
            state.update(&input).unwrap();
            assert_ne!(state.finalize(), reference, "byte {index}, bit {bit:#x}");
        }
    }
}

/// The length enters only modulo 256 through the final word, so lengths
/// across 256 and other multiples of 8 are checked against OpenSSL.
#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_large_input_splits_chunks_and_readers() {
    for (key, len, expected) in [
        (None, 65_600, "07891dd27d62b02f"),
        (Some(&SIPHASH24_KEY[..]), 65_600, "ae223010e001c45b"),
        (None, 1_000_003, "38810e9889e7a899"),
        (Some(&SIPHASH24_KEY[..]), 1_000_003, "6ce0a22686b7be44"),
    ] {
        let input = common::pattern(len);
        let context = format!("{len} bytes, key {key:?}");
        let mut state = siphash24_hasher(key);
        state.update(&input).unwrap();
        siphash24_check(
            state.finalize(),
            expected,
            &format!("{context}, one update"),
        );
        for split in [1, 7, 8, 9, 255, 256, 257, 32767, 32768, 32769, 65535, 65599] {
            let mut state = siphash24_hasher(key);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            siphash24_check(
                state.finalize(),
                expected,
                &format!("{context}, split {split}"),
            );
        }
        for size in [3, 8, 37, 4099] {
            let mut state = siphash24_hasher(key);
            for chunk in input.chunks(size) {
                state.update(chunk).unwrap();
            }
            siphash24_check(
                state.finalize(),
                expected,
                &format!("{context}, {size}-byte chunks"),
            );
        }
        siphash24_check(
            siphash24_hasher(key).digest_reader(&input[..]).unwrap(),
            expected,
            &format!("{context}, slice reader"),
        );
        let reader = common::LimitedReader::new(&input, 13, 1000);
        siphash24_check(
            siphash24_hasher(key).digest_reader(reader).unwrap(),
            expected,
            &format!("{context}, short reader"),
        );
    }
    for (key, expected) in [
        (None, "4ade05fc0bdd2af8"),
        (Some(&SIPHASH24_KEY[..]), "fd36d9944e629d02"),
        (Some(&SIPHASH24_OTHER_KEY[..]), "1208997d2873d683"),
    ] {
        let million = vec![b'a'; 1_000_000];
        let mut state = siphash24_hasher(key);
        state.update(&million).unwrap();
        siphash24_check(
            state.finalize(),
            expected,
            &format!("one million 'a', key {key:?}"),
        );
    }
}

/// SipHash has no length limit: `update` never fails, so a hasher fed many
/// updates, including empty ones, keeps working.
#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_update_never_fails() {
    let mut state = Hasher::new(SIPHASH24);
    let block = [0xa5; 4096];
    for _ in 0..1024 {
        state.update(&block).unwrap();
        state.update(&[]).unwrap();
    }
    let mut reference = Hasher::new(SIPHASH24);
    reference.update(&vec![0xa5; 4096 * 1024]).unwrap();
    assert_eq!(state.finalize(), reference.finalize());
}

#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_accepts_exactly_the_key() {
    assert_eq!(SIPHASH24.parameters(), [hasher::Parameter::Key]);
    assert_eq!(SIPHASH24.name(), "siphash-2-4");
    assert!(!SIPHASH24.supports_parallel());
    assert!(!SIPHASH24.accelerated());
    let error = Hasher::with_params(SIPHASH24, &hasher::Params::new().seed(0))
        .err()
        .unwrap();
    assert_eq!(
        error,
        hasher::ParamError::Unsupported {
            algorithm: SIPHASH24,
            parameter: hasher::Parameter::Seed
        }
    );
    assert_eq!(
        error.to_string(),
        "siphash-2-4 does not support the seed parameter"
    );
}

#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_rejects_keys_of_any_other_length() {
    for len in [0, 1, 8, 15, 17, 32, 64] {
        let params = hasher::Params::new().key(&vec![0; len]);
        let error = Hasher::with_params(SIPHASH24, &params)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte key was accepted"));
        assert_eq!(error.algorithm(), SIPHASH24);
        assert_eq!(error.parameter(), hasher::Parameter::Key);
        assert_eq!(
            error,
            hasher::ParamError::InvalidKeyLength {
                algorithm: SIPHASH24,
                min: 16,
                max: 16,
                actual: len
            }
        );
        assert_eq!(
            error.to_string(),
            format!("siphash-2-4 takes a key of exactly 16 bytes, not {len}")
        );
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert!(boxed.to_string().starts_with("siphash-2-4 takes a key"));
        // The seed check comes first: a seed is unsupported whatever the key.
        let both = params.seed(1);
        assert_eq!(
            Hasher::with_params(SIPHASH24, &both)
                .err()
                .unwrap()
                .parameter(),
            hasher::Parameter::Seed
        );
    }
}

#[cfg(feature = "siphash-2-4")]
#[test]
fn siphash_2_4_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().key(&SIPHASH24_KEY),
    ] {
        common::check_reader_boundaries(SIPHASH24, &params);
    }
}

// SipHash-1-3. No public vectors exist; expected values are from OpenSSL
// 4.1.0 (`openssl mac -macopt hexkey:<key> -macopt size:8 -macopt c-rounds:1
// -macopt d-rounds:3 SIPHASH`), and the zero-key values also equal Rust
// 1.99.0's `DefaultHasher` and CPython 3.14.8's `hash(bytes)` with
// `PYTHONHASHSEED=0`; see `tests/vectors/siphash-1-3/README.md` and
// `cases.tsv`. Digests are the 8 result bytes in little-endian order.

#[cfg(feature = "siphash-1-3")]
const SIPHASH13: Algorithm = Algorithm::SipHash13;

/// The key of the reference implementation's vector layout, 00 01 ... 0f.
#[cfg(feature = "siphash-1-3")]
const SIPHASH13_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The key 00..0f reversed, ff ee ... 00.
#[cfg(feature = "siphash-1-3")]
const SIPHASH13_OTHER_KEY: [u8; 16] = [
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
];

/// Key 00..0f and the message 00 01 ... (n - 1) for n = 0 to 64, the layout
/// of the reference implementation's `vectors.h`, from OpenSSL.
#[cfg(feature = "siphash-1-3")]
const SIPHASH13_SEQUENTIAL: [&str; 65] = [
    "dcc40f055801acab",
    "93ca577df39bf4c9",
    "4dd4c74d029bcb82",
    "fbf7dde7b80af88b",
    "2883d388605775cf",
    "673b53492fd5f9de",
    "a7229fc5502b0dc5",
    "4011b19b987d92d3",
    "8e9a298d11959036",
    "e43d066cb38ea425",
    "7f09ff92ee85de79",
    "52c34df9c118c170",
    "a2d9b457b184a378",
    "a7ff29120c766f30",
    "345df9c011a15a60",
    "5699512a6dd820d3",
    "668b907d1add4fcc",
    "0cd8db639068f29c",
    "3ee673b49c38fc8f",
    "1c7d298de59d1ff2",
    "40e0cca6462fdcc0",
    "44f8452bfeab92b9",
    "2e8720a39b7bfe7f",
    "23c1e6da7f0e5a52",
    "8c9c3467b2ae64f4",
    "79095b702859cd45",
    "a51399cae3353e3a",
    "353bde4a4ec71da9",
    "0dd06cef02ed0bfb",
    "f4e1b14ab43cd988",
    "63e6c543d6110f54",
    "bcd1218c1fdd7023",
    "0db6a7166c7b1581",
    "bff98f7ae5b9544d",
    "3e752a1f78129f75",
    "916b18bfbea3a1ce",
    "0662a2add308f52c",
    "5730c3a32d1c10b6",
    "a1363aae9674f4b3",
    "9283107b54576b62",
    "3115e4993236d2c1",
    "44d91a3f92c17c66",
    "258813c8fe4f7065",
    "a64989c2d180f224",
    "6b87f8faed1ccac2",
    "9621049ffc4b16c2",
    "23d6b168939c6ea1",
    "fd14518b9c16fb49",
    "464c07dff843319f",
    "b386cc1224affdc6",
    "8f09520ad149af7e",
    "9a2f299d5513f31c",
    "121ff4a2dd304ac4",
    "d01ea74389e9fa36",
    "e6bcf0734cb38f31",
    "80e9a77036bf7aa2",
    "756d3c24dbc0bcb4",
    "1315b7fd52d8f823",
    "088a7da64d5f038f",
    "48f1e8b7e5d09cd8",
    "ee44a6f7bce6f4f6",
    "f237180fd89ac5ae",
    "e094664b15f6b2c3",
    "a8b3bbb76290199d",
    "65604a4bec9779f1",
];

#[cfg(feature = "siphash-1-3")]
fn siphash13_check(digest: hasher::Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), SIPHASH13, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), common::decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "siphash-1-3")]
fn siphash13_hasher(key: Option<&[u8]>) -> Hasher {
    let params = match key {
        Some(key) => hasher::Params::new().key(key),
        None => hasher::Params::new(),
    };
    Hasher::with_params(SIPHASH13, &params).unwrap()
}

/// A key (`None` for no key), a message and its digest.
#[cfg(feature = "siphash-1-3")]
type SipHash13Case = (Option<&'static [u8]>, Vec<u8>, &'static str);

/// `(key, message, digest)`: no key, the zero key, the key 00..0f and the
/// reversed key, over short messages.
#[cfg(feature = "siphash-1-3")]
fn siphash13_short_messages() -> Vec<SipHash13Case> {
    let mut messages: Vec<SipHash13Case> = vec![
        (None, Vec::new(), "2c530c1562a7fbd1"),
        (Some(&[0; 16]), Vec::new(), "2c530c1562a7fbd1"),
        (None, b"abc".to_vec(), "f2302604a0c33bc0"),
        (Some(&SIPHASH13_KEY), b"abc".to_vec(), "eb4681afe824ce6f"),
        (
            Some(&SIPHASH13_OTHER_KEY),
            b"abc".to_vec(),
            "8d462d06e5391678",
        ),
        (Some(&SIPHASH13_OTHER_KEY), Vec::new(), "b93164aadaede038"),
    ];
    for (len, expected) in SIPHASH13_SEQUENTIAL.iter().enumerate() {
        messages.push((Some(&SIPHASH13_KEY), (0..len as u8).collect(), expected));
    }
    messages
}

/// The digest is the 64-bit result least significant byte first.
#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_digest_is_little_endian() {
    let mut state = siphash13_hasher(Some(&SIPHASH13_KEY));
    state.update(&(0..15).collect::<Vec<u8>>()).unwrap();
    let digest = state.finalize();
    siphash13_check(digest.clone(), "5699512a6dd820d3", "Appendix A message");
    let value = u64::from_le_bytes(digest.as_bytes().try_into().unwrap());
    assert_eq!(value, 0xd320_d86d_2a51_9956);
}

#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_reference_vectors_one_shot() {
    for (key, input, expected) in siphash13_short_messages() {
        let mut state = siphash13_hasher(key);
        state.update(&input).unwrap();
        siphash13_check(
            state.finalize(),
            expected,
            &format!("{}-byte input, key {key:?}", input.len()),
        );
    }
}

#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (key, input, expected) in siphash13_short_messages() {
        let len = input.len();
        for split in 0..=len {
            let mut state = siphash13_hasher(key);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            siphash13_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = siphash13_hasher(key);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        siphash13_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

/// No key, `Hasher::new`, `hash_bytes` and the explicit zero key give the
/// same digest, and the key 00..0f gives a different one.
#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_no_key_is_the_zero_key() {
    for len in (0..=64).chain([255, 256, 257, 1000]) {
        let input = common::pattern(len);
        let default = hash_bytes(SIPHASH13, &input).unwrap();
        let mut state = Hasher::new(SIPHASH13);
        state.update(&input).unwrap();
        assert_eq!(state.finalize(), default, "Hasher::new, length {len}");
        for key in [None, Some(&[0u8; 16][..])] {
            let mut state = siphash13_hasher(key);
            state.update(&input).unwrap();
            assert_eq!(state.finalize(), default, "{key:?}, length {len}");
        }
        let mut state = siphash13_hasher(Some(&SIPHASH13_KEY));
        state.update(&input).unwrap();
        assert_ne!(state.finalize(), default, "key 00..0f, length {len}");
    }
}

/// Every byte of the key matters: flipping any one bit changes the digest.
#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_every_key_byte_changes_the_digest() {
    let input = common::pattern(20);
    let mut state = siphash13_hasher(Some(&SIPHASH13_KEY));
    state.update(&input).unwrap();
    let reference = state.finalize();
    for index in 0..16 {
        for bit in [0x01, 0x80] {
            let mut key = SIPHASH13_KEY;
            key[index] ^= bit;
            let mut state = siphash13_hasher(Some(&key));
            state.update(&input).unwrap();
            assert_ne!(state.finalize(), reference, "byte {index}, bit {bit:#x}");
        }
    }
}

/// The length enters only modulo 256 through the final word, so lengths
/// across 256 and other multiples of 8 are checked against OpenSSL.
#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_large_input_splits_chunks_and_readers() {
    for (key, len, expected) in [
        (None, 65_600, "8ee23393d70aad97"),
        (Some(&SIPHASH13_KEY[..]), 65_600, "76549cdc88608840"),
        (Some(&SIPHASH13_OTHER_KEY[..]), 65_600, "c47e265e1cd3fd7f"),
        (None, 1_000_003, "e52335ba56eb179e"),
        (Some(&SIPHASH13_KEY[..]), 1_000_003, "1e67b73bd23ff08d"),
        (None, 1 << 20, "73085f282de8ff71"),
        (Some(&SIPHASH13_KEY[..]), 1 << 20, "f0efc577cbaa3b89"),
        (Some(&SIPHASH13_OTHER_KEY[..]), 1 << 20, "36db55f0d8f08324"),
    ] {
        let input = common::pattern(len);
        let context = format!("{len} bytes, key {key:?}");
        let mut state = siphash13_hasher(key);
        state.update(&input).unwrap();
        siphash13_check(
            state.finalize(),
            expected,
            &format!("{context}, one update"),
        );
        for split in [1, 7, 8, 9, 255, 256, 257, 32767, 32768, 32769, 65535, 65599] {
            let mut state = siphash13_hasher(key);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            siphash13_check(
                state.finalize(),
                expected,
                &format!("{context}, split {split}"),
            );
        }
        for size in [3, 8, 37, 4099] {
            let mut state = siphash13_hasher(key);
            for chunk in input.chunks(size) {
                state.update(chunk).unwrap();
            }
            siphash13_check(
                state.finalize(),
                expected,
                &format!("{context}, {size}-byte chunks"),
            );
        }
        siphash13_check(
            siphash13_hasher(key).digest_reader(&input[..]).unwrap(),
            expected,
            &format!("{context}, slice reader"),
        );
        let reader = common::LimitedReader::new(&input, 13, 1000);
        siphash13_check(
            siphash13_hasher(key).digest_reader(reader).unwrap(),
            expected,
            &format!("{context}, short reader"),
        );
    }
    for (key, expected) in [
        (None, "094cd05cb53a207c"),
        (Some(&SIPHASH13_KEY[..]), "d647b1af59f430c5"),
        (Some(&SIPHASH13_OTHER_KEY[..]), "2d415cb2c62d6606"),
    ] {
        let million = vec![b'a'; 1_000_000];
        let mut state = siphash13_hasher(key);
        state.update(&million).unwrap();
        siphash13_check(
            state.finalize(),
            expected,
            &format!("one million 'a', key {key:?}"),
        );
    }
}

/// SipHash has no length limit: `update` never fails, so a hasher fed many
/// updates, including empty ones, keeps working.
#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_update_never_fails() {
    let mut state = Hasher::new(SIPHASH13);
    let block = [0xa5; 4096];
    for _ in 0..1024 {
        state.update(&block).unwrap();
        state.update(&[]).unwrap();
    }
    let mut reference = Hasher::new(SIPHASH13);
    reference.update(&vec![0xa5; 4096 * 1024]).unwrap();
    assert_eq!(state.finalize(), reference.finalize());
}

#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_accepts_exactly_the_key() {
    assert_eq!(SIPHASH13.parameters(), [hasher::Parameter::Key]);
    assert_eq!(SIPHASH13.name(), "siphash-1-3");
    assert!(!SIPHASH13.supports_parallel());
    assert!(!SIPHASH13.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().output_length(8),
    ] {
        let error = Hasher::with_params(SIPHASH13, &params).err().unwrap();
        assert_eq!(error.algorithm(), SIPHASH13);
        assert_eq!(
            error,
            hasher::ParamError::Unsupported {
                algorithm: SIPHASH13,
                parameter: error.parameter()
            }
        );
    }
    let error = Hasher::with_params(SIPHASH13, &hasher::Params::new().seed(0))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "siphash-1-3 does not support the seed parameter"
    );
}

#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_rejects_keys_of_any_other_length() {
    for len in [0, 1, 8, 15, 17, 32, 64] {
        let params = hasher::Params::new().key(&vec![0; len]);
        let error = Hasher::with_params(SIPHASH13, &params)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte key was accepted"));
        assert_eq!(error.algorithm(), SIPHASH13);
        assert_eq!(error.parameter(), hasher::Parameter::Key);
        assert_eq!(
            error,
            hasher::ParamError::InvalidKeyLength {
                algorithm: SIPHASH13,
                min: 16,
                max: 16,
                actual: len
            }
        );
        assert_eq!(
            error.to_string(),
            format!("siphash-1-3 takes a key of exactly 16 bytes, not {len}")
        );
        // The seed check comes first: a seed is unsupported whatever the key.
        let both = params.seed(1);
        assert_eq!(
            Hasher::with_params(SIPHASH13, &both)
                .err()
                .unwrap()
                .parameter(),
            hasher::Parameter::Seed
        );
    }
}

#[cfg(feature = "siphash-1-3")]
#[test]
fn siphash_1_3_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().key(&SIPHASH13_KEY),
    ] {
        common::check_reader_boundaries(SIPHASH13, &params);
    }
}

/// SipHash-1-3 and SipHash-2-4 share the code but not the round counts: the
/// same key and message give different digests, from different algorithms.
#[cfg(all(feature = "siphash-1-3", feature = "siphash-2-4"))]
#[test]
fn siphash_1_3_differs_from_siphash_2_4() {
    for len in [0, 1, 7, 8, 9, 15, 64, 256, 1000] {
        let input = common::pattern(len);
        for key in [None, Some(&SIPHASH13_KEY[..])] {
            let mut one_three = siphash13_hasher(key);
            one_three.update(&input).unwrap();
            let one_three = one_three.finalize();
            let mut two_four = siphash24_hasher(key);
            two_four.update(&input).unwrap();
            let two_four = two_four.finalize();
            assert_eq!(one_three.algorithm(), SIPHASH13);
            assert_eq!(two_four.algorithm(), SIPHASH24);
            assert_ne!(
                one_three.as_bytes(),
                two_four.as_bytes(),
                "length {len}, key {key:?}"
            );
        }
    }
}

// SHAKE256 (FIPS 202 section 6.2). Expected values are from Python 3.14.8
// `hashlib.shake_256(data).hexdigest(n)`, each cross-checked with
// `openssl dgst -shake256 -xoflen <n>` (OpenSSL 4.1.0); the empty message at
// 32 bytes is also NIST CAVP SHAKE256ShortMsg.rsp `Len = 0`. See
// `tests/vectors/shake256/cases.tsv`.

#[cfg(feature = "shake256")]
const SHAKE256: Algorithm = Algorithm::Shake256;

/// The first 272 bytes (two 136-byte rate blocks) of SHAKE256 of the empty message.
#[cfg(feature = "shake256")]
const SHAKE256_EMPTY_272: &str = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
    d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be\
    141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853\
    349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86\
    f3d122109e3b1fdd943b6aec468a2d621a7c06c6a957c62b54dafc3be87567d6\
    77231395f6147293b68ceab7a9e0c58d864e8efde4e1b9a46cbe854713672f5c\
    aaae314ed9083dab4b099f8e300f01b8650f1f4b1d8fcf3f3cb53fb8e9eb2ea2\
    03bdc970f50ae55428a91f7f53ac266b28419c3778a15fd248d339ede785fb7f\
    5a1aaa96d313eacc890936c173cdcd0f";

/// The last 32 bytes of SHAKE256 of the empty message at 1,000 and 65,536 bytes.
#[cfg(feature = "shake256")]
const SHAKE256_EMPTY_TAILS: [(usize, &str); 2] = [
    (
        1000,
        "ad4be10c744ac33d9e92a23bdee6e14d470ee7dc142fe4eff4182a49beeec8e4",
    ),
    (
        65_536,
        "b1dac95f6a1884f510143abca3db2a8e91a25ab21b8bfb78acc1ae13be481568",
    ),
];

/// SHAKE256 at the default 64 bytes of pattern inputs around one and two
/// rate blocks, and of `abc` and one million `a` bytes.
#[cfg(feature = "shake256")]
const SHAKE256_DEFAULT_LENGTH: [(&str, &str); 8] = [
    (
        "abc",
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
         d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
    ),
    (
        "pattern-135",
        "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade0\
         7f4056bf081a1098101cea8132188c422136feb4687d1e2209f3fd28bedfb8f4",
    ),
    (
        "pattern-136",
        "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a\
         757e8dbf043dac48d2154e46d59c0b9e8bc36ba035153691fbe83b9eff5dae4a",
    ),
    (
        "pattern-137",
        "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcb\
         e42130c36f3540250ab11796980e773683f28d07f0f838606fb9c45e452bd38f",
    ),
    (
        "pattern-271",
        "946985982420b82481721a498ef0c8668d553177fd0da17bc67db9d2034d12ea\
         378e76e66dfe75ecc699c2a8685223d013e2f2cf8b3772ee5a73f7b161cba6d7",
    ),
    (
        "pattern-272",
        "e3299fa992163e7ffc875aff708dac93d2157e9b4ccaa2a13ba1ca4ef0b40f29\
         a8922462cee9739430c22a70d36a91fdf654d7457d79b942d7e1ad573b139bd7",
    ),
    (
        "pattern-273",
        "3bf949e3523de3b5a8cb9e105ae817050987d0f31655722fa601e460d60c5dda\
         489a05902b8fc332436edd5458881e56244c1fd8604e5f1e92ccd781b972b9f1",
    ),
    (
        "million-a",
        "3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a\
         3fd124d4df76c0a539ee7dd2f6e1ec346124c815d9410e145eb561bcd97b18ab",
    ),
];

/// The input a `SHAKE256_DEFAULT_LENGTH` name stands for.
#[cfg(feature = "shake256")]
fn shake256_input(name: &str) -> Vec<u8> {
    match name {
        "abc" => b"abc".to_vec(),
        "million-a" => vec![b'a'; 1_000_000],
        pattern => common::pattern(pattern["pattern-".len()..].parse().unwrap()),
    }
}

#[cfg(feature = "shake256")]
fn shake256_hasher(output_length: usize) -> Hasher {
    Hasher::with_params(
        SHAKE256,
        &hasher::Params::new().output_length(output_length),
    )
    .unwrap()
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_empty_input_at_many_output_lengths() {
    let first = common::decode_hex(SHAKE256_EMPTY_272);
    for length in [1, 32, 64, 135, 136, 137, 271, 272] {
        let digest = shake256_hasher(length).finalize();
        common::check_digest(
            digest,
            SHAKE256,
            &first[..length],
            &format!("{length} bytes"),
        );
    }
    assert_eq!(
        shake256_hasher(32).finalize().to_hex(),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
    for (length, tail) in SHAKE256_EMPTY_TAILS {
        let digest = shake256_hasher(length).finalize();
        let bytes = digest.as_bytes();
        assert_eq!(bytes.len(), length);
        assert_eq!(&bytes[..272], &first[..], "{length} bytes, first blocks");
        assert_eq!(
            bytes[length - 32..],
            common::decode_hex(tail)[..],
            "{length} bytes, last 32"
        );
    }
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_default_length_is_64_bytes() {
    let first = common::decode_hex(SHAKE256_EMPTY_272);
    for digest in [
        Hasher::new(SHAKE256).finalize(),
        Hasher::with_params(SHAKE256, &hasher::Params::new())
            .unwrap()
            .finalize(),
        hash_bytes(SHAKE256, b"").unwrap(),
        hasher::hash_reader(SHAKE256, std::io::empty()).unwrap(),
    ] {
        common::check_digest(digest, SHAKE256, &first[..64], "default length");
    }
    // Setting the default explicitly gives the same digest.
    assert_eq!(
        shake256_hasher(64).finalize(),
        Hasher::new(SHAKE256).finalize()
    );
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_reference_vectors_with_splits_and_byte_updates() {
    for (name, expected) in SHAKE256_DEFAULT_LENGTH {
        let input = shake256_input(name);
        let expected = common::decode_hex(expected);
        let chunks: &[usize] = if input.len() > 10_000 {
            &[136, 4096]
        } else {
            &[1, 135, 136, 137]
        };
        common::check_message(SHAKE256, &input, &expected, chunks, name);
        if input.len() <= 273 {
            // Every two-way split.
            for split in 0..=input.len() {
                let mut state = Hasher::new(SHAKE256);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(
                    state.finalize().as_bytes(),
                    expected,
                    "{name}, split {split}"
                );
            }
        }
    }
}

/// For the same input, every output is a prefix of every longer one.
#[cfg(feature = "shake256")]
#[test]
fn shake256_shorter_output_is_a_prefix_of_a_longer_one() {
    for input in [
        &b""[..],
        b"abc",
        &common::pattern(136),
        &common::pattern(300),
    ] {
        let mut longest = shake256_hasher(2000);
        longest.update(input).unwrap();
        let longest = longest.finalize();
        for length in (1..=600).chain([815, 816, 817, 1999]) {
            let mut state = shake256_hasher(length);
            for chunk in input.chunks(7) {
                state.update(chunk).unwrap();
            }
            assert_eq!(
                state.finalize().as_bytes(),
                &longest.as_bytes()[..length],
                "input of {} bytes, {length} bytes",
                input.len()
            );
        }
    }
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_accepts_exactly_the_output_length() {
    assert_eq!(SHAKE256.parameters(), [hasher::Parameter::OutputLength]);
    assert_eq!(SHAKE256.name(), "shake256");
    assert!(!SHAKE256.supports_parallel());
    assert!(!SHAKE256.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
    ] {
        let error = Hasher::with_params(SHAKE256, &params).err().unwrap();
        assert_eq!(error.algorithm(), SHAKE256);
        let parameter = error.parameter();
        assert_eq!(
            error,
            hasher::ParamError::Unsupported {
                algorithm: SHAKE256,
                parameter
            }
        );
        assert_eq!(
            error.to_string(),
            format!(
                "shake256 does not support the {} parameter",
                parameter.name()
            )
        );
    }
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_rejects_output_lengths_out_of_range() {
    for length in [0, 65_537, 1 << 20, usize::MAX] {
        let params = hasher::Params::new().output_length(length);
        let error = Hasher::with_params(SHAKE256, &params)
            .err()
            .unwrap_or_else(|| panic!("an output length of {length} was accepted"));
        assert_eq!(error.algorithm(), SHAKE256);
        assert_eq!(error.parameter(), hasher::Parameter::OutputLength);
        assert_eq!(
            error,
            hasher::ParamError::InvalidOutputLength {
                algorithm: SHAKE256,
                min: 1,
                max: 65_536,
                actual: length
            }
        );
        assert_eq!(
            error.to_string(),
            format!("shake256 takes an output length of 1 to 65536 bytes, not {length}")
        );
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert!(
            boxed
                .to_string()
                .starts_with("shake256 takes an output length")
        );
        // The unsupported-parameter check comes first.
        assert_eq!(
            Hasher::with_params(SHAKE256, &params.seed(1))
                .err()
                .unwrap()
                .parameter(),
            hasher::Parameter::Seed
        );
    }
    for length in [1, 2, 65_535, 65_536] {
        let digest = shake256_hasher(length).finalize();
        assert_eq!(digest.as_bytes().len(), length);
    }
}

#[cfg(all(feature = "shake256", feature = "sha3-256"))]
#[test]
fn shake256_differs_from_sha3_256() {
    for input in [&b""[..], b"abc", &common::pattern(136)] {
        let mut shake = shake256_hasher(32);
        shake.update(input).unwrap();
        assert_ne!(
            shake.finalize().as_bytes(),
            hash_bytes(Algorithm::Sha3_256, input).unwrap().as_bytes()
        );
    }
}

#[cfg(all(feature = "shake256", feature = "keccak-256"))]
#[test]
fn shake256_differs_from_keccak_256() {
    for input in [&b""[..], b"abc", &common::pattern(136)] {
        let mut shake = shake256_hasher(32);
        shake.update(input).unwrap();
        assert_ne!(
            shake.finalize().as_bytes(),
            hash_bytes(Algorithm::Keccak256, input).unwrap().as_bytes()
        );
    }
}

/// The sponge has no length limit: `update` never fails.
#[cfg(feature = "shake256")]
#[test]
fn shake256_update_never_fails() {
    let mut state = Hasher::new(SHAKE256);
    let block = [0xa5; 4096];
    for _ in 0..256 {
        state.update(&block).unwrap();
        state.update(&[]).unwrap();
    }
    let mut reference = Hasher::new(SHAKE256);
    reference.update(&vec![0xa5; 4096 * 256]).unwrap();
    assert_eq!(state.finalize(), reference.finalize());
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().output_length(1),
        hasher::Params::new().output_length(300),
    ] {
        common::check_reader_boundaries(SHAKE256, &params);
    }
}

// SHAKE128 (FIPS 202 section 6.2). Expected values are from Python 3.14.8
// `hashlib.shake_128(data).hexdigest(n)`, each cross-checked with
// `openssl dgst -shake128 -xoflen <n>` (OpenSSL 4.1.0); the empty message at
// 16 bytes is also NIST CAVP SHAKE128ShortMsg.rsp `Len = 0`. See
// `tests/vectors/shake128/cases.tsv`.

#[cfg(feature = "shake128")]
const SHAKE128: Algorithm = Algorithm::Shake128;

/// The first 336 bytes (two 168-byte rate blocks) of SHAKE128 of the empty message.
#[cfg(feature = "shake128")]
const SHAKE128_EMPTY_336: &str = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26\
    3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
    35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2\
    badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea\
    17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef\
    aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d\
    ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9\
    22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619\
    f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b\
    1de33fd75081f592305f2e4526edc09631b10958f464d889f31ba010250fda7f\
    1368ec2967fc84ef2ae9aff268e0b170";

/// The last 32 bytes of SHAKE128 of the empty message at 1,000 and 65,536 bytes.
#[cfg(feature = "shake128")]
const SHAKE128_EMPTY_TAILS: [(usize, &str); 2] = [
    (
        1000,
        "6bc9d29f799bbb2d76a0a5f138b8c73ba484d6588764e331d70c378c0641f2d9",
    ),
    (
        65_536,
        "878e5b70b8aea4f9d3fbc179ac77b2c3e60786294e6b2f80560371ea92d382cb",
    ),
];

/// SHAKE128 at the default 32 bytes of pattern inputs around one and two
/// rate blocks, and of `abc` and one million `a` bytes.
#[cfg(feature = "shake128")]
const SHAKE128_DEFAULT_LENGTH: [(&str, &str); 8] = [
    (
        "abc",
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
    ),
    (
        "pattern-167",
        "1e552791cc4e93a0d4a8dc47ae49228c2faa869e40e628f6ace477aec3f1ca7a",
    ),
    (
        "pattern-168",
        "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c",
    ),
    (
        "pattern-169",
        "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773",
    ),
    (
        "pattern-335",
        "b895bc4d15aaf7e4e95cc67e2ccc8b51c5d70e66726bfeffc7de83680d3a2543",
    ),
    (
        "pattern-336",
        "278918d9abddd4a3c154affd8fe4f85e8e890eb2bbf659f393ca09ec8f9254bb",
    ),
    (
        "pattern-337",
        "0c2700a9aae2f7a3886a7130bc9d90790e32b5094b86c273cc4551f3427e680e",
    ),
    (
        "million-a",
        "9d222c79c4ff9d092cf6ca86143aa411e369973808ef97093255826c5572ef58",
    ),
];

/// The input a `SHAKE128_DEFAULT_LENGTH` name stands for.
#[cfg(feature = "shake128")]
fn shake128_input(name: &str) -> Vec<u8> {
    match name {
        "abc" => b"abc".to_vec(),
        "million-a" => vec![b'a'; 1_000_000],
        pattern => common::pattern(pattern["pattern-".len()..].parse().unwrap()),
    }
}

#[cfg(feature = "shake128")]
fn shake128_hasher(output_length: usize) -> Hasher {
    Hasher::with_params(
        SHAKE128,
        &hasher::Params::new().output_length(output_length),
    )
    .unwrap()
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_empty_input_at_many_output_lengths() {
    let first = common::decode_hex(SHAKE128_EMPTY_336);
    for length in [1, 16, 32, 167, 168, 169, 335, 336] {
        let digest = shake128_hasher(length).finalize();
        common::check_digest(
            digest,
            SHAKE128,
            &first[..length],
            &format!("{length} bytes"),
        );
    }
    // FIPS 202 and NIST CAVP SHAKE128ShortMsg.rsp `Len = 0`, 128 bits.
    assert_eq!(
        shake128_hasher(16).finalize().to_hex(),
        "7f9c2ba4e88f827d616045507605853e"
    );
    assert_eq!(
        shake128_hasher(32).finalize().to_hex(),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    for (length, tail) in SHAKE128_EMPTY_TAILS {
        let digest = shake128_hasher(length).finalize();
        let bytes = digest.as_bytes();
        assert_eq!(bytes.len(), length);
        assert_eq!(&bytes[..336], &first[..], "{length} bytes, first blocks");
        assert_eq!(
            bytes[length - 32..],
            common::decode_hex(tail)[..],
            "{length} bytes, last 32"
        );
    }
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_default_length_is_32_bytes() {
    let first = common::decode_hex(SHAKE128_EMPTY_336);
    for digest in [
        Hasher::new(SHAKE128).finalize(),
        Hasher::with_params(SHAKE128, &hasher::Params::new())
            .unwrap()
            .finalize(),
        hash_bytes(SHAKE128, b"").unwrap(),
        hasher::hash_reader(SHAKE128, std::io::empty()).unwrap(),
    ] {
        common::check_digest(digest, SHAKE128, &first[..32], "default length");
    }
    // Setting the default explicitly gives the same digest.
    assert_eq!(
        shake128_hasher(32).finalize(),
        Hasher::new(SHAKE128).finalize()
    );
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_reference_vectors_with_splits_and_byte_updates() {
    for (name, expected) in SHAKE128_DEFAULT_LENGTH {
        let input = shake128_input(name);
        let expected = common::decode_hex(expected);
        let chunks: &[usize] = if input.len() > 10_000 {
            &[168, 4096]
        } else {
            &[1, 167, 168, 169]
        };
        common::check_message(SHAKE128, &input, &expected, chunks, name);
        if input.len() <= 337 {
            // Every two-way split.
            for split in 0..=input.len() {
                let mut state = Hasher::new(SHAKE128);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(
                    state.finalize().as_bytes(),
                    expected,
                    "{name}, split {split}"
                );
            }
        }
    }
}

/// For the same input, every output is a prefix of every longer one.
#[cfg(feature = "shake128")]
#[test]
fn shake128_shorter_output_is_a_prefix_of_a_longer_one() {
    for input in [
        &b""[..],
        b"abc",
        &common::pattern(168),
        &common::pattern(400),
    ] {
        let mut longest = shake128_hasher(2000);
        longest.update(input).unwrap();
        let longest = longest.finalize();
        for length in (1..=600).chain([1007, 1008, 1009, 1999]) {
            let mut state = shake128_hasher(length);
            for chunk in input.chunks(7) {
                state.update(chunk).unwrap();
            }
            assert_eq!(
                state.finalize().as_bytes(),
                &longest.as_bytes()[..length],
                "input of {} bytes, {length} bytes",
                input.len()
            );
        }
    }
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_accepts_exactly_the_output_length() {
    assert_eq!(SHAKE128.parameters(), [hasher::Parameter::OutputLength]);
    assert_eq!(SHAKE128.name(), "shake128");
    assert!(!SHAKE128.supports_parallel());
    assert!(!SHAKE128.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
    ] {
        let error = Hasher::with_params(SHAKE128, &params).err().unwrap();
        assert_eq!(error.algorithm(), SHAKE128);
        let parameter = error.parameter();
        assert_eq!(
            error,
            hasher::ParamError::Unsupported {
                algorithm: SHAKE128,
                parameter
            }
        );
        assert_eq!(
            error.to_string(),
            format!(
                "shake128 does not support the {} parameter",
                parameter.name()
            )
        );
    }
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_rejects_output_lengths_out_of_range() {
    for length in [0, 65_537, 1 << 20, usize::MAX] {
        let params = hasher::Params::new().output_length(length);
        let error = Hasher::with_params(SHAKE128, &params)
            .err()
            .unwrap_or_else(|| panic!("an output length of {length} was accepted"));
        assert_eq!(error.algorithm(), SHAKE128);
        assert_eq!(error.parameter(), hasher::Parameter::OutputLength);
        assert_eq!(
            error,
            hasher::ParamError::InvalidOutputLength {
                algorithm: SHAKE128,
                min: 1,
                max: 65_536,
                actual: length
            }
        );
        assert_eq!(
            error.to_string(),
            format!("shake128 takes an output length of 1 to 65536 bytes, not {length}")
        );
        // The unsupported-parameter check comes first.
        assert_eq!(
            Hasher::with_params(SHAKE128, &params.seed(1))
                .err()
                .unwrap()
                .parameter(),
            hasher::Parameter::Seed
        );
    }
    for length in [1, 2, 65_535, 65_536] {
        let digest = shake128_hasher(length).finalize();
        assert_eq!(digest.as_bytes().len(), length);
    }
}

/// The two SHAKE functions share the suffix and the sponge but not the rate,
/// so their outputs differ at every length, including the default of the
/// other.
#[cfg(all(feature = "shake128", feature = "shake256"))]
#[test]
fn shake128_differs_from_shake256() {
    for input in [
        &b""[..],
        b"abc",
        &common::pattern(136),
        &common::pattern(168),
    ] {
        for length in [1, 16, 32, 64, 200] {
            let mut shake128 = shake128_hasher(length);
            shake128.update(input).unwrap();
            let mut shake256 = shake256_hasher(length);
            shake256.update(input).unwrap();
            assert_ne!(
                shake128.finalize().as_bytes(),
                shake256.finalize().as_bytes(),
                "input of {} bytes, {length} bytes",
                input.len()
            );
        }
    }
}

#[cfg(all(feature = "shake128", feature = "sha3-256"))]
#[test]
fn shake128_differs_from_sha3_256() {
    for input in [&b""[..], b"abc", &common::pattern(168)] {
        assert_ne!(
            hash_bytes(SHAKE128, input).unwrap().as_bytes(),
            hash_bytes(Algorithm::Sha3_256, input).unwrap().as_bytes()
        );
    }
}

/// The sponge has no length limit: `update` never fails.
#[cfg(feature = "shake128")]
#[test]
fn shake128_update_never_fails() {
    let mut state = Hasher::new(SHAKE128);
    let block = [0xa5; 4096];
    for _ in 0..256 {
        state.update(&block).unwrap();
        state.update(&[]).unwrap();
    }
    let mut reference = Hasher::new(SHAKE128);
    reference.update(&vec![0xa5; 4096 * 256]).unwrap();
    assert_eq!(state.finalize(), reference.finalize());
}

#[cfg(feature = "shake128")]
#[test]
fn shake128_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().output_length(1),
        hasher::Params::new().output_length(400),
    ] {
        common::check_reader_boundaries(SHAKE128, &params);
    }
}

#[test]
fn parameters_are_the_seed_for_xxhash_the_key_for_siphash_and_the_length_for_shake() {
    for &algorithm in Algorithm::all() {
        let expected: &[hasher::Parameter] = if [
            "xxh32",
            "xxh64",
            "murmur3-x86-32",
            "murmur3-x64-128",
            "murmur2",
            "wyhash",
            "rapidhash-v3",
        ]
        .contains(&algorithm.name())
        {
            &[hasher::Parameter::Seed]
        } else if algorithm.name() == "cityhash64" {
            &[hasher::Parameter::Seed, hasher::Parameter::Seed0]
        } else if ["xxh3-64", "xxh3-128"].contains(&algorithm.name()) {
            &[hasher::Parameter::Seed, hasher::Parameter::Key]
        } else if ["siphash-2-4", "siphash-1-3"].contains(&algorithm.name()) {
            &[hasher::Parameter::Key]
        } else if ["shake256", "shake128", "kt128"].contains(&algorithm.name()) {
            &[hasher::Parameter::OutputLength]
        } else {
            &[]
        };
        assert_eq!(algorithm.parameters(), expected, "{}", algorithm.name());
    }
    assert_eq!(hasher::Parameter::Seed.name(), "seed");
    assert_eq!(hasher::Parameter::Key.name(), "key");
    assert_eq!(hasher::Parameter::OutputLength.name(), "output-length");
    assert_eq!(hasher::Parameter::Seed0.name(), "seed0");
}

#[test]
fn params_output_length_is_rejected_by_every_algorithm_without_one() {
    for &algorithm in Algorithm::all() {
        if algorithm
            .parameters()
            .contains(&hasher::Parameter::OutputLength)
        {
            continue;
        }
        // Any length, including the algorithm's own digest length.
        let own = hash_bytes(algorithm, b"").unwrap().as_bytes().len();
        for length in [0, 1, own, 64] {
            let params = hasher::Params::new().output_length(length);
            let error = Hasher::with_params(algorithm, &params)
                .err()
                .unwrap_or_else(|| panic!("{} accepted an output length", algorithm.name()));
            assert_eq!(error.algorithm(), algorithm);
            assert_eq!(error.parameter(), hasher::Parameter::OutputLength);
            assert_eq!(
                error,
                hasher::ParamError::Unsupported {
                    algorithm,
                    parameter: hasher::Parameter::OutputLength
                }
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "{} does not support the output-length parameter",
                    algorithm.name()
                )
            );
        }
    }
}

#[test]
fn params_key_is_rejected_by_every_algorithm_without_one() {
    for &algorithm in Algorithm::all() {
        if algorithm.parameters().contains(&hasher::Parameter::Key) {
            continue;
        }
        // Any length, including the zero key SipHash uses by default.
        for key in [&[][..], &[0; 16][..], &[1; 32][..]] {
            let params = hasher::Params::new().key(key);
            let error = Hasher::with_params(algorithm, &params)
                .err()
                .unwrap_or_else(|| panic!("{} accepted a key", algorithm.name()));
            assert_eq!(error.algorithm(), algorithm);
            assert_eq!(error.parameter(), hasher::Parameter::Key);
            assert_eq!(
                error.to_string(),
                format!("{} does not support the key parameter", algorithm.name())
            );
        }
    }
}

#[test]
fn params_start_empty_and_record_the_seed() {
    let params = hasher::Params::new();
    assert_eq!(params, hasher::Params::default());
    assert_eq!(params.get_seed(), None);
    assert_eq!(params.get_key(), None);
    assert_eq!(params.get_output_length(), None);
    let sized = params.clone().output_length(32);
    assert_eq!(sized.get_output_length(), Some(32));
    assert_eq!(sized.get_seed(), None);
    assert_ne!(params, sized);
    let keyed = params.clone().key(&[3; 16]);
    assert_eq!(keyed.get_key(), Some(&[3; 16][..]));
    assert_eq!(keyed.get_seed(), None);
    assert_ne!(params, keyed);
    let seeded = params.clone().seed(7);
    assert_eq!(seeded.get_seed(), Some(7));
    assert_eq!(seeded.seed(0).get_seed(), Some(0));
    assert_ne!(params, hasher::Params::new().seed(0));
}

#[test]
fn params_empty_set_is_accepted_by_every_algorithm() {
    for &algorithm in Algorithm::all() {
        let mut state = Hasher::with_params(algorithm, &hasher::Params::new()).unwrap();
        state.update(b"abc").unwrap();
        assert_eq!(
            state.finalize(),
            hash_bytes(algorithm, b"abc").unwrap(),
            "{}",
            algorithm.name()
        );
    }
}

#[test]
fn params_seed_is_rejected_by_every_algorithm_without_one() {
    for &algorithm in Algorithm::all() {
        if algorithm.parameters().contains(&hasher::Parameter::Seed) {
            continue;
        }
        // Seed 0 equals the default of the seeded algorithms, and is still an error here.
        for seed in [0, 1] {
            let params = hasher::Params::new().seed(seed);
            let error = Hasher::with_params(algorithm, &params)
                .err()
                .unwrap_or_else(|| panic!("{} accepted a seed", algorithm.name()));
            assert_eq!(error.algorithm(), algorithm);
            assert_eq!(error.parameter(), hasher::Parameter::Seed);
            assert_eq!(
                error.to_string(),
                format!("{} does not support the seed parameter", algorithm.name())
            );
        }
    }
}

#[cfg(feature = "sha256")]
#[test]
fn sha256_with_a_seed_is_an_unsupported_parameter() {
    let params = hasher::Params::new().seed(1);
    let error = Hasher::with_params(SHA256, &params).err().unwrap();
    assert_eq!(error.algorithm(), SHA256);
    assert_eq!(error.parameter(), hasher::Parameter::Seed);
    assert_eq!(
        error,
        hasher::ParamError::Unsupported {
            algorithm: SHA256,
            parameter: hasher::Parameter::Seed
        }
    );
    assert_eq!(
        error.to_string(),
        "sha256 does not support the seed parameter"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(error);
    assert_eq!(
        boxed.to_string(),
        "sha256 does not support the seed parameter"
    );
}

// Both edges of the two-stage `hash_reader` buffer (32 KiB on the stack, then
// 256 KiB on the heap), checked against one `update` of the same input. See
// `common::check_reader_boundaries` for the lengths and readers.

#[cfg(feature = "sha256")]
#[test]
fn sha256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha256, &hasher::Params::new());
}

#[cfg(feature = "sha512")]
#[test]
fn sha512_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha512, &hasher::Params::new());
}

#[cfg(feature = "md5")]
#[test]
fn md5_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Md5, &hasher::Params::new());
}

#[cfg(feature = "sha1")]
#[test]
fn sha1_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha1, &hasher::Params::new());
}

#[cfg(feature = "crc32")]
#[test]
fn crc32_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Crc32, &hasher::Params::new());
}

#[cfg(feature = "crc32c")]
#[test]
fn crc32c_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Crc32c, &hasher::Params::new());
}

#[cfg(feature = "sha384")]
#[test]
fn sha384_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha384, &hasher::Params::new());
}

#[cfg(feature = "sha512-256")]
#[test]
fn sha512_256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha512_256, &hasher::Params::new());
}

#[cfg(feature = "sha512-224")]
#[test]
fn sha512_224_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha512_224, &hasher::Params::new());
}

#[cfg(feature = "blake2sp-256")]
#[test]
fn blake2sp256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Blake2sp256, &hasher::Params::new());
}

#[cfg(feature = "xxh64")]
#[test]
fn xxh64_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Xxh64, &hasher::Params::new());
}

#[cfg(feature = "xxh32")]
#[test]
fn xxh32_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().seed(u64::from(u32::MAX)),
    ] {
        common::check_reader_boundaries(Algorithm::Xxh32, &params);
    }
}

#[cfg(feature = "blake2b-512")]
#[test]
fn blake2b512_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Blake2b512, &hasher::Params::new());
}

#[cfg(feature = "blake2s-256")]
#[test]
fn blake2s256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Blake2s256, &hasher::Params::new());
}

#[cfg(feature = "sha3-256")]
#[test]
fn sha3_256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha3_256, &hasher::Params::new());
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Blake3, &hasher::Params::new());
}

#[cfg(feature = "xxh3-64")]
#[test]
fn xxh3_64_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Xxh3_64, &hasher::Params::new());
}

#[cfg(feature = "xxh3-128")]
#[test]
fn xxh3_128_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Xxh3_128, &hasher::Params::new());
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Crc64Nvme, &hasher::Params::new());
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Adler32, &hasher::Params::new());
}

#[cfg(feature = "sha224")]
#[test]
fn sha224_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha224, &hasher::Params::new());
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha3_512, &hasher::Params::new());
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha3_384, &hasher::Params::new());
}

#[cfg(feature = "sha3-224")]
#[test]
fn sha3_224_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Sha3_224, &hasher::Params::new());
}

#[cfg(feature = "keccak-256")]
#[test]
fn keccak256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Keccak256, &hasher::Params::new());
}

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Crc32Cksum, &hasher::Params::new());
}

/// `digest_reader_parallel` gives the sequential digest of `algorithm` for
/// every thread count, below, at and above the 1 MiB threshold and over
/// several 256 KiB segments, through a slice and through a short, interrupted
/// reader.
#[cfg(any(
    feature = "blake3",
    feature = "crc32",
    feature = "crc32c",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "crc32-cksum",
    feature = "crc64-xz"
))]
fn check_digest_reader_parallel(algorithm: Algorithm) {
    const MIB: usize = 1024 * 1024;
    assert!(algorithm.supports_parallel(), "{}", algorithm.name());
    let input = common::pattern(3 * MIB + 1);
    for execution in common::executions(algorithm) {
        for len in [0, MIB - 1, MIB, MIB + 1, 3 * MIB + 1] {
            let message = &input[..len];
            let expected = hash_bytes(algorithm, message).unwrap();
            for threads in [1, 2, 4, 9] {
                let digest = common::hasher_with(algorithm, &execution)
                    .digest_reader_parallel(message, threads)
                    .unwrap();
                assert_eq!(
                    digest, expected,
                    "{len} bytes, {threads} threads, {execution:?}"
                );
            }
        }
        let reader = common::LimitedReader::new(&input, 100_000, 7);
        let digest = common::hasher_with(algorithm, &execution)
            .digest_reader_parallel(reader, 3)
            .unwrap();
        assert_eq!(
            digest,
            hash_bytes(algorithm, &input).unwrap(),
            "{execution:?}"
        );
    }
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Blake3);
}

#[cfg(feature = "crc32")]
#[test]
fn crc32_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Crc32);
}

#[cfg(feature = "crc32c")]
#[test]
fn crc32c_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Crc32c);
}

#[cfg(feature = "crc64-nvme")]
#[test]
fn crc64_nvme_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Crc64Nvme);
}

#[cfg(feature = "adler32")]
#[test]
fn adler32_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Adler32);
}

#[cfg(feature = "crc32-cksum")]
#[test]
fn crc32_cksum_digest_reader_parallel_matches_hash_bytes() {
    check_digest_reader_parallel(Algorithm::Crc32Cksum);
}

/// BLAKE3, the tree hash, and the six checksums whose segments combine hash
/// one stream on several threads; no other algorithm does.
#[test]
fn supports_parallel_lists_exactly_the_splittable_algorithms() {
    let splittable = [
        "blake3",
        "crc32",
        "crc32c",
        "crc64-nvme",
        "adler32",
        "crc32-cksum",
        "crc64-xz",
    ];
    for &algorithm in Algorithm::all() {
        assert_eq!(
            algorithm.supports_parallel(),
            splittable.contains(&algorithm.name()),
            "{}",
            algorithm.name()
        );
    }
}

/// With the real threshold and segment size, a hasher that already received
/// an update of an awkward length gives the digest of the concatenation.
#[cfg(feature = "blake3")]
#[test]
fn blake3_digest_reader_parallel_after_a_prior_update() {
    let input = common::pattern(2 * 1024 * 1024 + 1500 + 3);
    let expected = hash_bytes(Algorithm::Blake3, &input).unwrap();
    for (prior, threads) in [(1500, 4), (1, 3)] {
        let mut hasher = Hasher::new(Algorithm::Blake3);
        hasher.update(&input[..prior]).unwrap();
        let reader = common::LimitedReader::new(&input[prior..], 70_000, 5);
        let digest = hasher.digest_reader_parallel(reader, threads).unwrap();
        assert_eq!(digest, expected, "prior {prior}, {threads} threads");
    }
}

#[cfg(feature = "sum-bsd")]
const SUM_BSD: Algorithm = Algorithm::SumBsd;

/// Named inputs and their BSD `sum` values, printed in decimal by the macOS
/// `/usr/bin/cksum -o 1` and `/usr/bin/sum` (shown in the comments), and
/// written here as four big-endian hex digits.
#[cfg(feature = "sum-bsd")]
const SUM_BSD_STRINGS: &[(&[u8], &str)] = &[
    (b"", "0000"),                                            // 0
    (b"a", "0061"),                                           // 97
    (b"abc", "40ac"),                                         // 16556
    (b"123456789", "d16f"),                                   // 53615
    (b"message digest", "6737"),                              // 26423
    (b"The quick brown fox jumps over the lazy dog", "c56e"), // 50542
];

#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_empty_input_gives_zero_in_two_bytes() {
    let mut empty_update = Hasher::new(SUM_BSD);
    empty_update.update(&[]).unwrap();
    for (digest, context) in [
        (hash_bytes(SUM_BSD, b"").unwrap(), "hash_bytes"),
        (Hasher::new(SUM_BSD).finalize(), "no update"),
        (empty_update.finalize(), "one empty update"),
    ] {
        assert_eq!(digest.algorithm(), SUM_BSD, "{context}");
        assert_eq!(digest.as_bytes(), [0, 0], "{context}");
        assert_eq!(digest.to_hex(), "0000", "{context}");
    }
    // Four digits always, with leading zeroes where the value is small.
    for len in 0..300 {
        let digest = hash_bytes(SUM_BSD, &common::pattern(len)).unwrap();
        assert_eq!(digest.as_bytes().len(), 2, "length {len}");
        assert_eq!(digest.to_hex().len(), 4, "length {len}");
    }
}

#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in SUM_BSD_STRINGS {
        let name = String::from_utf8_lossy(input);
        assert_eq!(
            hash_bytes(SUM_BSD, input).unwrap().to_hex(),
            expected,
            "{name}"
        );
        for split in 0..=input.len() {
            let mut state = Hasher::new(SUM_BSD);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), expected, "{name}, split {split}");
        }
        let mut state = Hasher::new(SUM_BSD);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
            state.update(&[]).unwrap();
        }
        assert_eq!(
            state.finalize().to_hex(),
            expected,
            "{name}, byte at a time"
        );
        let reader = common::LimitedReader::new(input, 3, 2);
        let digest = Hasher::new(SUM_BSD).digest_reader(reader).unwrap();
        assert_eq!(digest.to_hex(), expected, "{name}, reader");
    }
}

/// The rotation makes the checksum depend on the byte order, unlike a plain
/// sum: `ab` is 0x8030 + 0x62 and `ba` is 0x0031 + 0x61 (`sum` prints 32914
/// and 146). Runs of 0xff wrap
/// the 16 bits: 32 bytes give 65533 and 257 bytes 62204, as `cksum -o 1`
/// prints them.
#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_depends_on_byte_order_and_wraps() {
    assert_eq!(hash_bytes(SUM_BSD, b"ab").unwrap().to_hex(), "8092");
    assert_eq!(hash_bytes(SUM_BSD, b"ba").unwrap().to_hex(), "0092");
    assert_ne!(
        hash_bytes(SUM_BSD, b"abc").unwrap().to_hex(),
        hash_bytes(SUM_BSD, b"cba").unwrap().to_hex()
    );
    assert_eq!(hash_bytes(SUM_BSD, &[0xff; 32]).unwrap().to_hex(), "fffd");
    assert_eq!(hash_bytes(SUM_BSD, &[0xff; 257]).unwrap().to_hex(), "f2fc");
    // Leading zero bytes rotate a zero checksum and change nothing.
    assert_eq!(hash_bytes(SUM_BSD, b"\0\0\0a").unwrap().to_hex(), "0061");
}

#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_large_input_splits_chunks_and_readers() {
    let input = common::pattern(70_000);
    let expected = hash_bytes(SUM_BSD, &input).unwrap().to_hex();
    for split in [
        1, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536, 65537,
    ] {
        let mut state = Hasher::new(SUM_BSD);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize().to_hex(), expected, "split {split}");
    }
    for chunk in [1, 3, 16, 17, 4096] {
        let mut state = Hasher::new(SUM_BSD);
        for piece in input.chunks(chunk) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize().to_hex(), expected, "chunks of {chunk}");
    }
    let reader = common::LimitedReader::new(&input, 4097, 3);
    let digest = Hasher::new(SUM_BSD).digest_reader(reader).unwrap();
    assert_eq!(digest.to_hex(), expected, "reader");
}

#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(SUM_BSD.name(), "sum-bsd");
    assert_eq!(SUM_BSD.parameters(), &[]);
    assert!(!SUM_BSD.supports_parallel());
    assert!(!SUM_BSD.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(2),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(SUM_BSD, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: SUM_BSD,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        SUM_BSD,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    assert_eq!(state.finalize().to_hex(), "40ac");
    // `digest_reader_parallel` is `digest_reader` for it.
    let input = common::pattern(3 * 1024 * 1024 + 1);
    let expected = hash_bytes(SUM_BSD, &input).unwrap();
    for threads in [0, 1, 2, 9] {
        let digest = Hasher::new(SUM_BSD)
            .digest_reader_parallel(&input[..], threads)
            .unwrap();
        assert_eq!(digest, expected, "{threads} threads");
    }
}

#[cfg(feature = "sum-bsd")]
#[test]
fn sum_bsd_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(SUM_BSD, &hasher::Params::new());
}

#[cfg(feature = "sum-sysv")]
const SUM_SYSV: Algorithm = Algorithm::SumSysv;

/// Named inputs and their System V `sum` values, printed in decimal by the
/// macOS `/usr/bin/cksum -o 2` (shown in the comments), and written here as
/// four big-endian hex digits.
#[cfg(feature = "sum-sysv")]
const SUM_SYSV_STRINGS: &[(&[u8], &str)] = &[
    (b"", "0000"),                                            // 0
    (b"a", "0061"),                                           // 97
    (b"abc", "0126"),                                         // 294
    (b"123456789", "01dd"),                                   // 477
    (b"message digest", "0585"),                              // 1413
    (b"The quick brown fox jumps over the lazy dog", "0fd9"), // 4057
];

#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_empty_input_gives_zero_in_two_bytes() {
    let mut empty_update = Hasher::new(SUM_SYSV);
    empty_update.update(&[]).unwrap();
    for (digest, context) in [
        (hash_bytes(SUM_SYSV, b"").unwrap(), "hash_bytes"),
        (Hasher::new(SUM_SYSV).finalize(), "no update"),
        (empty_update.finalize(), "one empty update"),
    ] {
        assert_eq!(digest.algorithm(), SUM_SYSV, "{context}");
        assert_eq!(digest.as_bytes(), [0, 0], "{context}");
        assert_eq!(digest.to_hex(), "0000", "{context}");
    }
    for len in 0..300 {
        let digest = hash_bytes(SUM_SYSV, &common::pattern(len)).unwrap();
        assert_eq!(digest.as_bytes().len(), 2, "length {len}");
        assert_eq!(digest.to_hex().len(), 4, "length {len}");
    }
}

#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in SUM_SYSV_STRINGS {
        let name = String::from_utf8_lossy(input);
        assert_eq!(
            hash_bytes(SUM_SYSV, input).unwrap().to_hex(),
            expected,
            "{name}"
        );
        for split in 0..=input.len() {
            let mut state = Hasher::new(SUM_SYSV);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), expected, "{name}, split {split}");
        }
        let mut state = Hasher::new(SUM_SYSV);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
            state.update(&[]).unwrap();
        }
        assert_eq!(
            state.finalize().to_hex(),
            expected,
            "{name}, byte at a time"
        );
        let reader = common::LimitedReader::new(input, 3, 2);
        let digest = Hasher::new(SUM_SYSV).digest_reader(reader).unwrap();
        assert_eq!(digest.to_hex(), expected, "{name}, reader");
    }
}

/// A sum of bytes ignores their order (`abc` and `cba` both give 294), and
/// the fold maps a nonzero sum to 1 to 65535: 257 bytes of 0xff sum to
/// 65535 and give `ffff`, 258 bytes sum to 65790 = 0x100fe and fold to
/// 0xfe + 1 (`cksum -o 2` prints 65535 and 255).
#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_ignores_byte_order_and_folds() {
    assert_eq!(hash_bytes(SUM_SYSV, b"cba").unwrap().to_hex(), "0126");
    assert_eq!(hash_bytes(SUM_SYSV, &[0xff; 257]).unwrap().to_hex(), "ffff");
    assert_eq!(hash_bytes(SUM_SYSV, &[0xff; 258]).unwrap().to_hex(), "00ff");
    assert_eq!(hash_bytes(SUM_SYSV, &[0xff; 32]).unwrap().to_hex(), "1fe0");
    // It is not the BSD sum, which rotates before each addition.
    #[cfg(feature = "sum-bsd")]
    assert_ne!(
        hash_bytes(SUM_SYSV, b"abc").unwrap().as_bytes(),
        hash_bytes(Algorithm::SumBsd, b"abc").unwrap().as_bytes()
    );
}

#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_large_input_splits_chunks_and_readers() {
    let input = common::pattern(70_000);
    let expected = hash_bytes(SUM_SYSV, &input).unwrap().to_hex();
    for split in [
        1, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536, 65537,
    ] {
        let mut state = Hasher::new(SUM_SYSV);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize().to_hex(), expected, "split {split}");
    }
    for chunk in [1, 3, 16, 17, 4096] {
        let mut state = Hasher::new(SUM_SYSV);
        for piece in input.chunks(chunk) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize().to_hex(), expected, "chunks of {chunk}");
    }
    let reader = common::LimitedReader::new(&input, 4097, 3);
    let digest = Hasher::new(SUM_SYSV).digest_reader(reader).unwrap();
    assert_eq!(digest.to_hex(), expected, "reader");
}

#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(SUM_SYSV.name(), "sum-sysv");
    assert_eq!(SUM_SYSV.parameters(), &[]);
    assert!(!SUM_SYSV.supports_parallel());
    assert!(!SUM_SYSV.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(2),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(SUM_SYSV, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: SUM_SYSV,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        SUM_SYSV,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"abc").unwrap();
    assert_eq!(state.finalize().to_hex(), "0126");
    // `digest_reader_parallel` is `digest_reader` for it.
    let input = common::pattern(3 * 1024 * 1024 + 1);
    let expected = hash_bytes(SUM_SYSV, &input).unwrap();
    for threads in [0, 1, 2, 9] {
        let digest = Hasher::new(SUM_SYSV)
            .digest_reader_parallel(&input[..], threads)
            .unwrap();
        assert_eq!(digest, expected, "{threads} threads");
    }
}

#[cfg(feature = "sum-sysv")]
#[test]
fn sum_sysv_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(SUM_SYSV, &hasher::Params::new());
}

#[cfg(feature = "crc16-xmodem")]
const CRC16_XMODEM: Algorithm = Algorithm::Crc16Xmodem;

/// Named inputs and their CRC-16/XMODEM values: the catalogue check value,
/// the two Numerical Recipes codewords the catalogue quotes, and strings
/// whose values Python's `binascii.crc_hqx(data, 0)` and Perl's
/// `Digest::CRC` both give.
#[cfg(feature = "crc16-xmodem")]
const CRC16_XMODEM_STRINGS: &[(&[u8], &str)] = &[
    (b"", "0000"),
    (b"123456789", "31c3"),
    (b"T", "1a71"),
    (b"CatMouse987654321", "e556"),
    (b"a", "7c87"),
    (b"abc", "9dd6"),
    (b"message digest", "9ba6"),
    (b"The quick brown fox jumps over the lazy dog", "f0c8"),
];

#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_empty_input_is_zero_and_check_value_matches_the_catalogue() {
    let mut empty_update = Hasher::new(CRC16_XMODEM);
    empty_update.update(&[]).unwrap();
    for (digest, context) in [
        (hash_bytes(CRC16_XMODEM, b"").unwrap(), "hash_bytes"),
        (Hasher::new(CRC16_XMODEM).finalize(), "no update"),
        (empty_update.finalize(), "one empty update"),
    ] {
        assert_eq!(digest.algorithm(), CRC16_XMODEM, "{context}");
        assert_eq!(digest.as_bytes(), [0, 0], "{context}");
        assert_eq!(digest.to_hex(), "0000", "{context}");
    }
    // The register is printed most significant byte first.
    assert_eq!(
        hash_bytes(CRC16_XMODEM, b"123456789").unwrap().as_bytes(),
        [0x31, 0xc3]
    );
    for len in 0..300 {
        let digest = hash_bytes(CRC16_XMODEM, &common::pattern(len)).unwrap();
        assert_eq!(digest.as_bytes().len(), 2, "length {len}");
        assert_eq!(digest.to_hex().len(), 4, "length {len}");
    }
}

#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in CRC16_XMODEM_STRINGS {
        let name = String::from_utf8_lossy(input);
        assert_eq!(
            hash_bytes(CRC16_XMODEM, input).unwrap().to_hex(),
            expected,
            "{name}"
        );
        for split in 0..=input.len() {
            let mut state = Hasher::new(CRC16_XMODEM);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), expected, "{name}, split {split}");
        }
        let mut state = Hasher::new(CRC16_XMODEM);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
            state.update(&[]).unwrap();
        }
        assert_eq!(
            state.finalize().to_hex(),
            expected,
            "{name}, byte at a time"
        );
        let reader = common::LimitedReader::new(input, 3, 2);
        let digest = Hasher::new(CRC16_XMODEM).digest_reader(reader).unwrap();
        assert_eq!(digest.to_hex(), expected, "{name}, reader");
    }
}

/// With a zero initial value, leading zero bytes do not change the CRC, and
/// appending the CRC high byte first gives the catalogue residue, 0.
#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_ignores_leading_zeros_and_leaves_a_zero_residue() {
    let mut padded = vec![0; 17];
    padded.extend_from_slice(b"123456789");
    assert_eq!(hash_bytes(CRC16_XMODEM, &padded).unwrap().to_hex(), "31c3");
    assert_eq!(
        hash_bytes(CRC16_XMODEM, &[0; 1000]).unwrap().to_hex(),
        "0000"
    );
    let input = common::pattern(5000);
    let mut codeword = input.clone();
    codeword.extend_from_slice(hash_bytes(CRC16_XMODEM, &input).unwrap().as_bytes());
    assert_eq!(
        hash_bytes(CRC16_XMODEM, &codeword).unwrap().to_hex(),
        "0000"
    );
}

#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_large_input_splits_chunks_and_readers() {
    let input = common::pattern(70_000);
    let expected = hash_bytes(CRC16_XMODEM, &input).unwrap().to_hex();
    for split in [
        1, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536, 65537,
    ] {
        let mut state = Hasher::new(CRC16_XMODEM);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize().to_hex(), expected, "split {split}");
    }
    for chunk in [1, 3, 16, 17, 4096] {
        let mut state = Hasher::new(CRC16_XMODEM);
        for piece in input.chunks(chunk) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize().to_hex(), expected, "chunks of {chunk}");
    }
    let reader = common::LimitedReader::new(&input, 4097, 3);
    let digest = Hasher::new(CRC16_XMODEM).digest_reader(reader).unwrap();
    assert_eq!(digest.to_hex(), expected, "reader");
}

#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(CRC16_XMODEM.name(), "crc16-xmodem");
    assert_eq!(CRC16_XMODEM.parameters(), &[]);
    assert!(!CRC16_XMODEM.supports_parallel());
    assert!(!CRC16_XMODEM.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(2),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(CRC16_XMODEM, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: CRC16_XMODEM,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        CRC16_XMODEM,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"123456789").unwrap();
    assert_eq!(state.finalize().to_hex(), "31c3");
    // `digest_reader_parallel` is `digest_reader` for it.
    let input = common::pattern(3 * 1024 * 1024 + 1);
    let expected = hash_bytes(CRC16_XMODEM, &input).unwrap();
    for threads in [0, 1, 2, 9] {
        let digest = Hasher::new(CRC16_XMODEM)
            .digest_reader_parallel(&input[..], threads)
            .unwrap();
        assert_eq!(digest, expected, "{threads} threads");
    }
}

#[cfg(feature = "crc16-xmodem")]
#[test]
fn crc16_xmodem_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(CRC16_XMODEM, &hasher::Params::new());
}

#[cfg(feature = "crc16-modbus")]
const CRC16_MODBUS: Algorithm = Algorithm::Crc16Modbus;

/// Named inputs and their CRC-16/MODBUS values: the catalogue check value,
/// strings and a Modbus RTU request whose values Perl's `Digest::CRC` and a
/// project-written bitwise script both give.
#[cfg(feature = "crc16-modbus")]
const CRC16_MODBUS_STRINGS: &[(&[u8], &str)] = &[
    (b"", "ffff"),
    (b"123456789", "4b37"),
    (b"a", "a87e"),
    (b"abc", "5749"),
    (b"message digest", "3aef"),
    (b"The quick brown fox jumps over the lazy dog", "a89c"),
    (&[0x01, 0x03, 0x00, 0x00, 0x00, 0x0a], "cdc5"),
];

#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_empty_input_is_the_initial_value_and_check_value_matches_the_catalogue() {
    let mut empty_update = Hasher::new(CRC16_MODBUS);
    empty_update.update(&[]).unwrap();
    for (digest, context) in [
        (hash_bytes(CRC16_MODBUS, b"").unwrap(), "hash_bytes"),
        (Hasher::new(CRC16_MODBUS).finalize(), "no update"),
        (empty_update.finalize(), "one empty update"),
    ] {
        assert_eq!(digest.algorithm(), CRC16_MODBUS, "{context}");
        assert_eq!(digest.as_bytes(), [0xff, 0xff], "{context}");
        assert_eq!(digest.to_hex(), "ffff", "{context}");
    }
    // The register is printed most significant byte first, the reverse of
    // the order Modbus RTU transmits.
    assert_eq!(
        hash_bytes(CRC16_MODBUS, b"123456789").unwrap().as_bytes(),
        [0x4b, 0x37]
    );
    for len in 0..300 {
        let digest = hash_bytes(CRC16_MODBUS, &common::pattern(len)).unwrap();
        assert_eq!(digest.as_bytes().len(), 2, "length {len}");
        assert_eq!(digest.to_hex().len(), 4, "length {len}");
    }
}

#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_strings_cover_all_two_way_splits_and_byte_updates() {
    for &(input, expected) in CRC16_MODBUS_STRINGS {
        let name = String::from_utf8_lossy(input);
        assert_eq!(
            hash_bytes(CRC16_MODBUS, input).unwrap().to_hex(),
            expected,
            "{name}"
        );
        for split in 0..=input.len() {
            let mut state = Hasher::new(CRC16_MODBUS);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), expected, "{name}, split {split}");
        }
        let mut state = Hasher::new(CRC16_MODBUS);
        for byte in input {
            state.update(std::slice::from_ref(byte)).unwrap();
            state.update(&[]).unwrap();
        }
        assert_eq!(
            state.finalize().to_hex(),
            expected,
            "{name}, byte at a time"
        );
        let reader = common::LimitedReader::new(input, 3, 2);
        let digest = Hasher::new(CRC16_MODBUS).digest_reader(reader).unwrap();
        assert_eq!(digest.to_hex(), expected, "{name}, reader");
    }
}

/// With an all-ones initial value, leading zero bytes change the CRC (the
/// reason Modbus starts from 0xffff), and appending the CRC low byte first,
/// as Modbus RTU sends it, gives the catalogue residue, 0.
#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_counts_leading_zeros_and_leaves_a_zero_residue() {
    let mut padded = vec![0; 1];
    padded.extend_from_slice(b"123456789");
    assert_ne!(hash_bytes(CRC16_MODBUS, &padded).unwrap().to_hex(), "4b37");
    assert_ne!(
        hash_bytes(CRC16_MODBUS, &[0]).unwrap(),
        hash_bytes(CRC16_MODBUS, &[0, 0]).unwrap()
    );
    let input = common::pattern(5000);
    let crc = hash_bytes(CRC16_MODBUS, &input).unwrap();
    let mut frame = input.clone();
    frame.extend([crc.as_bytes()[1], crc.as_bytes()[0]]);
    assert_eq!(hash_bytes(CRC16_MODBUS, &frame).unwrap().to_hex(), "0000");
    // It is not CRC-16/XMODEM.
    #[cfg(feature = "crc16-xmodem")]
    assert_ne!(
        hash_bytes(CRC16_MODBUS, b"123456789").unwrap().as_bytes(),
        hash_bytes(Algorithm::Crc16Xmodem, b"123456789")
            .unwrap()
            .as_bytes()
    );
}

#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_large_input_splits_chunks_and_readers() {
    let input = common::pattern(70_000);
    let expected = hash_bytes(CRC16_MODBUS, &input).unwrap().to_hex();
    for split in [
        1, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536, 65537,
    ] {
        let mut state = Hasher::new(CRC16_MODBUS);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize().to_hex(), expected, "split {split}");
    }
    for chunk in [1, 3, 16, 17, 4096] {
        let mut state = Hasher::new(CRC16_MODBUS);
        for piece in input.chunks(chunk) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize().to_hex(), expected, "chunks of {chunk}");
    }
    let reader = common::LimitedReader::new(&input, 4097, 3);
    let digest = Hasher::new(CRC16_MODBUS).digest_reader(reader).unwrap();
    assert_eq!(digest.to_hex(), expected, "reader");
}

#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(CRC16_MODBUS.name(), "crc16-modbus");
    assert_eq!(CRC16_MODBUS.parameters(), &[]);
    assert!(!CRC16_MODBUS.supports_parallel());
    assert!(!CRC16_MODBUS.accelerated());
    for (params, parameter) in [
        (hasher::Params::new().seed(0), hasher::Parameter::Seed),
        (hasher::Params::new().key(&[0; 16]), hasher::Parameter::Key),
        (
            hasher::Params::new().output_length(2),
            hasher::Parameter::OutputLength,
        ),
    ] {
        assert_eq!(
            Hasher::with_params(CRC16_MODBUS, &params).err(),
            Some(hasher::ParamError::Unsupported {
                algorithm: CRC16_MODBUS,
                parameter
            })
        );
    }
    // `simd` is accepted and changes nothing.
    let mut state = Hasher::with_execution(
        CRC16_MODBUS,
        &hasher::Params::new(),
        &hasher::Execution::new().simd(true),
    )
    .unwrap();
    state.update(b"123456789").unwrap();
    assert_eq!(state.finalize().to_hex(), "4b37");
    // `digest_reader_parallel` is `digest_reader` for it.
    let input = common::pattern(3 * 1024 * 1024 + 1);
    let expected = hash_bytes(CRC16_MODBUS, &input).unwrap();
    for threads in [0, 1, 2, 9] {
        let digest = Hasher::new(CRC16_MODBUS)
            .digest_reader_parallel(&input[..], threads)
            .unwrap();
        assert_eq!(digest, expected, "{threads} threads");
    }
}

#[cfg(feature = "crc16-modbus")]
#[test]
fn crc16_modbus_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(CRC16_MODBUS, &hasher::Params::new());
}

/// MurmurHash2 (seed 0) of every prefix length 0 to 64 of the pattern input,
/// byte `i` = `i % 251`: every tail length 0 to 3 after 0 to 16 blocks. From
/// Apache Commons Codec `MurmurHash2.hash32`, the first 65 lines of
/// `tests/vectors/murmur2/reference-lengths.tsv`.
#[cfg(feature = "murmur2")]
const MURMUR2_ASCENDING: [&str; 65] = [
    "00000000", "bd6e4ee9", "1167e392", "318055e2", "885998a4", "4e670459", "6c94fcd0", "9c2f2640",
    "c0e47bcb", "9047b394", "3a5b80cd", "2f538274", "522b5ad5", "411f19a6", "a422978e", "21d68481",
    "43073c5f", "77d3aab1", "5a0e6655", "c3a0381f", "50d3147c", "ed66599b", "4f537728", "c06371fd",
    "3a29c88c", "e294ba6c", "f8975ddd", "7f32dce2", "27ae3e97", "8ce17ca3", "9e337991", "e16e7d1d",
    "236cbcf1", "41695a91", "62f5aca4", "3e4b2f2a", "8dd33e20", "71b9e332", "f77ea01e", "f0d94000",
    "72035d40", "09b7f48b", "aacd9939", "446f5089", "1f58d7fa", "f516d557", "6c6a0194", "d8bc68ff",
    "9aa4be22", "396b99ae", "50863196", "4ef31127", "9cc666eb", "6d66b69f", "5e63b5f9", "11737610",
    "eb8cca83", "8fca34f2", "bcc5a0be", "b3f89106", "f139e319", "b991e67b", "557e4bf8", "ce2a21a0",
    "039adf9a",
];

#[cfg(feature = "murmur2")]
fn murmur2_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Murmur2, "{context}");
    assert_eq!(digest.as_bytes().len(), 4, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

/// MurmurHash2 of `input` with `seed`, through `with_params`.
#[cfg(feature = "murmur2")]
fn murmur2_seeded(seed: u64, input: &[u8]) -> Digest {
    let params = hasher::Params::new().seed(seed);
    let mut state = Hasher::with_params(Algorithm::Murmur2, &params).unwrap();
    state.update(input).unwrap();
    state.finalize()
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_named_values_in_both_byte_orders() {
    // From Apache Commons Codec `MurmurHash2.hash32(data, length, seed)`,
    // the integer result; the digest is its little-endian bytes, so its hex
    // is the byte reverse. The 0x9747b28c values are from Kafka's
    // `UtilsTest.testMurmur2` (`public_murmur2.rs` runs all six).
    let cases: &[(u64, &[u8], u32, &str)] = &[
        (0, b"", 0, "00000000"),
        (1, b"", 0x5bd1_5e36, "365ed15b"),
        (0xffff_ffff, b"", 0xb359_66b0, "b06659b3"),
        (0, b"hello", 0xe561_29cb, "cb2961e5"),
        (0, b"foo", 0x8fea_6375, "7563ea8f"),
        (0, b"abc", 0x1357_7c9b, "9b7c5713"),
        (0xffff_ffff, b"abc", 0xec4b_8b60, "608b4bec"),
        (0, b"123456789", 0xdccb_0167, "6701cbdc"),
        (
            0,
            b"The quick brown fox jumps over the lazy dog",
            0x2127_29d0,
            "d0292721",
        ),
        (0x9747_b28c, b"21", 0xc5f2_f8ec, "ecf8f2c5"),
        (0x9747_b28c, b"abc", 0x1c94_221b, "1b22941c"),
    ];
    for &(seed, input, integer, hex) in cases {
        let context = format!("seed {seed:#x}, input {input:?}");
        let digest = murmur2_seeded(seed, input);
        let bytes: [u8; 4] = digest.as_bytes().try_into().unwrap();
        assert_eq!(u32::from_le_bytes(bytes), integer, "{context}");
        murmur2_check(digest, hex, &context);
    }
    // Seed 0 is the default, through every entry point.
    murmur2_check(
        hash_bytes(Algorithm::Murmur2, b"hello").unwrap(),
        "cb2961e5",
        "hash_bytes",
    );
    murmur2_check(
        Hasher::new(Algorithm::Murmur2).finalize(),
        "00000000",
        "no update",
    );
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in MURMUR2_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        murmur2_check(
            hash_bytes(Algorithm::Murmur2, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Murmur2);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            murmur2_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Murmur2);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        murmur2_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_large_input_splits_chunks_and_readers() {
    // From Apache Commons Codec.
    let input = common::pattern(65_600);
    let expected = "2224fddf";
    murmur2_check(
        hash_bytes(Algorithm::Murmur2, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 2, 3, 4, 5, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::Murmur2);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        murmur2_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 37] {
        let mut state = Hasher::new(Algorithm::Murmur2);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur2_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    murmur2_check(
        hash_reader(Algorithm::Murmur2, reader).unwrap(),
        expected,
        "short reader",
    );
    murmur2_check(
        Hasher::new(Algorithm::Murmur2)
            .digest_reader(&input[..])
            .unwrap(),
        expected,
        "digest_reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Murmur2.supports_parallel());
    murmur2_check(
        Hasher::new(Algorithm::Murmur2)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_multi_megabyte_input() {
    // From Apache Commons Codec: the first 4,194,319 bytes of the pattern
    // input and one million `a` bytes.
    let input = common::pattern(4_194_319);
    let expected = "156cf2f7";
    murmur2_check(
        hash_bytes(Algorithm::Murmur2, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Murmur2);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        murmur2_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    murmur2_check(
        hash_reader(Algorithm::Murmur2, &input[..]).unwrap(),
        expected,
        "hash_reader",
    );
    murmur2_check(
        hash_bytes(Algorithm::Murmur2, &vec![b'a'; 1_000_000]).unwrap(),
        "4701b883",
        "one million 'a'",
    );
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_seed_above_32_bits_is_rejected_not_truncated() {
    for seed in [
        u64::from(u32::MAX) + 1,
        0x1_0000_0001,
        0x9747_b28c_9747_b28c,
        u64::MAX,
    ] {
        let params = hasher::Params::new().seed(seed);
        let error = Hasher::with_params(Algorithm::Murmur2, &params)
            .err()
            .unwrap_or_else(|| panic!("seed {seed:#x} was accepted"));
        assert_eq!(
            error,
            hasher::ParamError::InvalidSeed {
                algorithm: Algorithm::Murmur2,
                max: 4_294_967_295,
                actual: seed,
            }
        );
        assert_eq!(error.algorithm(), Algorithm::Murmur2);
        assert_eq!(error.parameter(), hasher::Parameter::Seed);
        assert_eq!(
            error.to_string(),
            format!("murmur2 takes a seed of at most 4294967295, not {seed}")
        );
        let execution = hasher::Execution::new().simd(true);
        assert_eq!(
            Hasher::with_execution(Algorithm::Murmur2, &params, &execution).err(),
            Some(error)
        );
    }
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_takes_only_the_seed_and_has_no_back_end() {
    assert_eq!(Algorithm::Murmur2.name(), "murmur2");
    assert_eq!(Algorithm::Murmur2.parameters(), [hasher::Parameter::Seed]);
    assert!(!Algorithm::Murmur2.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(4),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Murmur2, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Murmur2);
    }
    // `simd` is accepted and changes nothing.
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::Murmur2, &hasher::Params::new(), &execution).unwrap();
    state.update(b"hello").unwrap();
    murmur2_check(state.finalize(), "cb2961e5", "with simd");
}

#[cfg(feature = "murmur2")]
#[test]
fn murmur2_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().seed(u64::from(u32::MAX)),
    ] {
        common::check_reader_boundaries(Algorithm::Murmur2, &params);
    }
}

/// The whole input is buffered, at most 2^31 - 1 bytes, the reference's
/// `int len`. Needs about 2 GiB of memory, about 3 GiB at the last growth
/// step (twice, one after the other), so
/// it does not run by default:
/// `cargo test --release --locked -p hasher-lib --test conformance murmur2_rejects -- --ignored`.
/// On a 32-bit target the allocation may fail earlier, which is
/// `UpdateError::OutOfMemory`, so the test is for 64-bit targets.
#[cfg(feature = "murmur2")]
#[cfg(target_pointer_width = "64")]
#[test]
#[ignore = "allocates 2 GiB"]
fn murmur2_rejects_input_over_the_int_range() {
    let piece = vec![0x5a; 1 << 20];
    let mut state = Hasher::new(Algorithm::Murmur2);
    for _ in 0..2047 {
        state.update(&piece).unwrap();
    }
    // Exactly 2^31 - 1 bytes are accepted; the byte that would make the
    // length 2^31 is not, and changes nothing.
    state.update(&piece[1..]).unwrap();
    assert_eq!(state.update(b"x"), Err(hasher::UpdateError::InputTooLong));
    assert_eq!(state.update(&[]), Ok(()));
    assert_eq!(state.finalize().as_bytes().len(), 4);
    // Through a reader, 2^31 bytes are an `InvalidData` error.
    let error = Hasher::new(Algorithm::Murmur2)
        .digest_reader(io::repeat(0x5a).take(1 << 31))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// CityHash64 of every prefix length 0 to 129 of the pattern input, byte
/// `i` = `i % 251`: both sides of every length class (16, 32, 64) and of
/// the first two 64-byte blocks of the long path. From the Kotlin compiler's
/// CityHash64 port, the first 130 lines of
/// `tests/vectors/cityhash64/reference-lengths.tsv`.
#[cfg(feature = "cityhash64")]
const CITYHASH64_ASCENDING: [&str; 130] = [
    "9ae16a3b2f90404f",
    "be6056edf5e94b54",
    "c2a04665ed038d75",
    "94a13d22e9eba49a",
    "82bffd898958e540",
    "b4bfa9e87732c149",
    "92fdbcd8e94a2333",
    "a2e0bff20db0a6a1",
    "ad5a13e1e8e93b98",
    "81371e150e4ad84f",
    "9b704db2b2d6ffea",
    "f3212b3c1d803add",
    "9fd5df33aefc3d7d",
    "c1c5cf5c853d3c92",
    "4bd9a87bb2bb4671",
    "862a51555943bd9d",
    "0efd25a0a34156d4",
    "bbb6a6f8f20d1f1c",
    "79f8c18b091f57e6",
    "9397ab7e5511df31",
    "8dd7e7f1bf16a0e9",
    "ebed9d4fcec9fa24",
    "28e6d435e458f020",
    "0662e334e298fddc",
    "3f3b313dcbd16ec7",
    "b49fc64083cc4c3e",
    "1313dbdeed4e9ded",
    "427e4dbedaea19f6",
    "a56007058a23efa6",
    "96081fedc82adf9f",
    "48abb0e9ebd50ea7",
    "fbd950af27ef6941",
    "1a9d8199972cdf49",
    "46e1378cbc22daba",
    "b5bac3abe70d1522",
    "28e59da3f3008300",
    "0011dfc4eea43101",
    "3645772b95bd3743",
    "629946fa201ac819",
    "a5f6faba3c6fb303",
    "36f7dd7a65e93d1c",
    "c07403048a1eeda7",
    "ca4d3c89744f43a3",
    "4cf58d31ed02513e",
    "9e07c00bd59d7a01",
    "5e776542af3c0519",
    "fa62d2a4bc5d87c6",
    "b7f64877a70ee14a",
    "c7099eac443f4625",
    "60b11c741d047a11",
    "73286092ee9394c9",
    "7877a8d9b5a4b929",
    "d589cb2ce84723a8",
    "a85c240f3e025587",
    "c3d98ecdb6bf52cd",
    "f890c6323948a021",
    "96a5683630a4333f",
    "a84168edcd8646cc",
    "67f1e6f0ccfdf70e",
    "84cb84c6edffeab6",
    "e954fc8f7968db69",
    "b29212c2d2ef6b03",
    "2f20733b20979be3",
    "af30927a77ada6ef",
    "e99ab80f5ec7dca5",
    "ac589c990483dd2e",
    "af6f3ea7de248f72",
    "15452a0335f8d3ff",
    "87faaf9ffc00b792",
    "d735fd9242f41d1d",
    "bebcb91fd6057b44",
    "0177474a5d1ebbe6",
    "9273be0076008b09",
    "4ff1e9fb068a6a2b",
    "a9bd698beab91622",
    "112ef9fd43f6ab0c",
    "bd41cfd5fb432baf",
    "20959f28fef778b5",
    "7dc5c0f6bffa9f3a",
    "5d8d82ca24381650",
    "4feedc7dada54816",
    "993dad25f4602235",
    "48ac17a39fa67d56",
    "a69f17df1e2b88c4",
    "62e9f87e7484d48e",
    "86b1f8e0d03141a2",
    "4ccf1f0ffc2468c4",
    "c0828aa177219532",
    "ffdce2c7bf331b8f",
    "6992c7d1be0fd9ca",
    "d1715e9954348633",
    "cd69d2919e30aa60",
    "a5f2c86dc3e7480b",
    "536f357a66399901",
    "b9da9a2379c19379",
    "364ae6782f889be4",
    "e3f6cd656b9c26be",
    "b1541a33562869ea",
    "72bf686a93a755af",
    "af958d2eb9ed0dff",
    "a47fe83e60b34cc6",
    "d61f11279fb8a7e5",
    "7ebe4b3d74386431",
    "41cc5ad24988a733",
    "0b87a4fb288a06c2",
    "e3c3810bf671386c",
    "7c1f3a08a8e24551",
    "8edc6a63e8b10115",
    "a0ce313ca06c2d01",
    "531f781e2c8264bc",
    "d2a65241d3709bbe",
    "96042182140074fd",
    "c2bb46ba9af19ed3",
    "e031e70d24a3eb33",
    "f9d935c7400b2407",
    "663845cc33b07f0a",
    "ca3fc22c3bcd0200",
    "2c8dc0bcac69bd81",
    "3e49372b20c3da04",
    "bb9384101d3bbe76",
    "612b5e5a1c296054",
    "1f5f351cc71b79a3",
    "5775c3be1a6af9fa",
    "de6a78ea8ba8dd0e",
    "90c6012b151e7de3",
    "8db4fd55a93183f1",
    "b4e37477c19e1ef3",
    "efd614390a7b1d95",
    "10b153630af1f395",
    "46be8f236f918770",
];

#[cfg(feature = "cityhash64")]
fn cityhash64_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::CityHash64, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_named_values() {
    // The empty input is k2 (city.cc), also the first row of city-test.cc;
    // the others are from the Kotlin compiler's CityHash64 port. The digest
    // is the 64-bit result big-endian.
    let cases: &[(&[u8], u64)] = &[
        (b"", 0x9ae1_6a3b_2f90_404f),
        (b"a", 0xb345_4265_b6df_75e3),
        (b"abc", 0x24a5_b3a0_74e7_f369),
        (b"hello", 0xb48b_e5a9_3138_0ce8),
        (b"123456789", 0x6290_b5b9_9f49_dc6a),
        (
            b"The quick brown fox jumps over the lazy dog",
            0xc268_7249_28fe_ca7d,
        ),
    ];
    for &(input, integer) in cases {
        let context = format!("input {input:?}");
        let digest = hash_bytes(Algorithm::CityHash64, input).unwrap();
        assert_eq!(digest.as_bytes(), integer.to_be_bytes(), "{context}");
        cityhash64_check(digest, &format!("{integer:016x}"), &context);
    }
    cityhash64_check(
        Hasher::new(Algorithm::CityHash64).finalize(),
        "9ae16a3b2f90404f",
        "no update",
    );
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in CITYHASH64_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        cityhash64_check(
            hash_bytes(Algorithm::CityHash64, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::CityHash64);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            cityhash64_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::CityHash64);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        cityhash64_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_large_input_splits_chunks_and_readers() {
    // From the Kotlin compiler's CityHash64 port.
    let input = common::pattern(65_600);
    let expected = "0fd9e180e96ec901";
    cityhash64_check(
        hash_bytes(Algorithm::CityHash64, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 63, 64, 65, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::CityHash64);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        cityhash64_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 37] {
        let mut state = Hasher::new(Algorithm::CityHash64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        cityhash64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    cityhash64_check(
        hash_reader(Algorithm::CityHash64, reader).unwrap(),
        expected,
        "short reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::CityHash64.supports_parallel());
    cityhash64_check(
        Hasher::new(Algorithm::CityHash64)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_multi_megabyte_input() {
    // From the Kotlin compiler's CityHash64 port.
    let input = common::pattern(4_194_319);
    let expected = "88f7ab6713f45ced";
    cityhash64_check(
        hash_bytes(Algorithm::CityHash64, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::CityHash64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        cityhash64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    cityhash64_check(
        hash_bytes(Algorithm::CityHash64, &vec![b'a'; 1_000_000]).unwrap(),
        "10ab1561375117bc",
        "one million 'a'",
    );
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_takes_a_seed_and_has_no_back_end() {
    assert_eq!(Algorithm::CityHash64.name(), "cityhash64");
    assert_eq!(
        Algorithm::CityHash64.parameters(),
        &[hasher::Parameter::Seed, hasher::Parameter::Seed0]
    );
    assert!(!Algorithm::CityHash64.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(8),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::CityHash64, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::CityHash64);
    }
    // Any u64 seed is accepted.
    for seed in [0, 1, u64::from(u32::MAX) + 1, u64::MAX] {
        Hasher::with_params(Algorithm::CityHash64, &hasher::Params::new().seed(seed)).unwrap();
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::CityHash64, &hasher::Params::new(), &execution).unwrap();
    state.update(b"abc").unwrap();
    cityhash64_check(state.finalize(), "24a5b3a074e7f369", "with simd");
}

/// `CityHash64WithSeed(s, len, seed)` = `HashLen16(CityHash64(s, len) - k2,
/// seed)` (city.cc), with `HashLen16(u, v)` = `Hash128to64` (city.h),
/// restated here to derive seeded values from the pinned unseeded ones. This
/// follows the reference's formula and is not an independent value; the
/// independent check is the `CityHash64WithSeed` column of `city-test.cc` in
/// `tests/public_cityhash64.rs`.
#[cfg(feature = "cityhash64")]
fn cityhash64_with_seed_from(unseeded: &str, seed: u64) -> String {
    cityhash64_with_seeds_from(unseeded, CITYHASH64_K2, seed)
}

/// `k2` of city.cc, the `seed0` that `CityHash64WithSeed` passes to
/// `CityHash64WithSeeds`.
#[cfg(feature = "cityhash64")]
const CITYHASH64_K2: u64 = 0x9ae1_6a3b_2f90_404f;

/// `CityHash64WithSeeds(s, len, seed0, seed1)` = `HashLen16(CityHash64(s,
/// len) - seed0, seed1)` (city.cc), restated like
/// [`cityhash64_with_seed_from`]; not an independent value. The independent
/// check is the `CityHash64WithSeeds` column of `city-test.cc` in
/// `tests/public_cityhash64.rs`.
#[cfg(feature = "cityhash64")]
fn cityhash64_with_seeds_from(unseeded: &str, seed0: u64, seed1: u64) -> String {
    const K_MUL: u64 = 0x9ddf_ea08_eb38_2d69;
    let u = u64::from_str_radix(unseeded, 16)
        .unwrap()
        .wrapping_sub(seed0);
    let mut a = (u ^ seed1).wrapping_mul(K_MUL);
    a ^= a >> 47;
    let mut b = (seed1 ^ a).wrapping_mul(K_MUL);
    b ^= b >> 47;
    format!("{:016x}", b.wrapping_mul(K_MUL))
}

/// `seed0` is accepted only with `seed`, any `u64`, and by no other algorithm.
#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_seed0_needs_the_seed() {
    let params = hasher::Params::new().seed0(7);
    assert_eq!(params.get_seed0(), Some(7));
    assert_eq!(params.get_seed(), None);
    let error = Hasher::with_params(Algorithm::CityHash64, &params)
        .err()
        .unwrap();
    assert_eq!(
        error,
        hasher::ParamError::Seed0WithoutSeed {
            algorithm: Algorithm::CityHash64
        }
    );
    assert_eq!(error.algorithm(), Algorithm::CityHash64);
    assert_eq!(error.parameter(), hasher::Parameter::Seed0);
    assert_eq!(hasher::Parameter::Seed0.name(), "seed0");
    assert_eq!(
        error.to_string(),
        "cityhash64 takes seed0 only together with seed"
    );
    // The same through `with_execution`, with and without `simd`.
    for simd in [false, true] {
        let execution = hasher::Execution::new().simd(simd);
        assert_eq!(
            Hasher::with_execution(Algorithm::CityHash64, &params, &execution).err(),
            Some(error)
        );
    }
    for seed0 in [0, 1, u64::from(u32::MAX) + 1, u64::MAX] {
        for seed in [0, u64::MAX] {
            let params = hasher::Params::new().seed(seed).seed0(seed0);
            Hasher::with_params(Algorithm::CityHash64, &params).unwrap();
        }
    }
    // Every other algorithm rejects it as unsupported, with or without a seed.
    for &algorithm in Algorithm::all() {
        if algorithm == Algorithm::CityHash64 {
            continue;
        }
        assert!(
            !algorithm.parameters().contains(&hasher::Parameter::Seed0),
            "{}",
            algorithm.name()
        );
        let error = Hasher::with_params(algorithm, &hasher::Params::new().seed0(0))
            .err()
            .unwrap();
        assert_eq!(
            error,
            hasher::ParamError::Unsupported {
                algorithm,
                parameter: hasher::Parameter::Seed0
            }
        );
        assert_eq!(
            error.to_string(),
            format!("{} does not support the seed0 parameter", algorithm.name())
        );
        if algorithm.parameters().contains(&hasher::Parameter::Seed) {
            let params = hasher::Params::new().seed(1).seed0(0);
            assert_eq!(
                Hasher::with_params(algorithm, &params)
                    .err()
                    .map(|error| error.parameter()),
                Some(hasher::Parameter::Seed0),
                "{}",
                algorithm.name()
            );
        }
    }
}

/// `CityHash64WithSeed(s, len, seed)` is `CityHash64WithSeeds(s, len, k2,
/// seed)`: `seed0 = k2` with a seed gives the one-seed digest, at every
/// length class.
#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_seed0_k2_is_the_one_seed_digest() {
    let input = common::pattern(300);
    for len in [0, 1, 3, 4, 8, 16, 17, 32, 33, 64, 65, 128, 129, 300] {
        for seed in [0, 1, 1_234_567, u64::MAX] {
            let one = hasher::Params::new().seed(seed);
            let two = hasher::Params::new().seed(seed).seed0(CITYHASH64_K2);
            let mut one = Hasher::with_params(Algorithm::CityHash64, &one).unwrap();
            let mut two = Hasher::with_params(Algorithm::CityHash64, &two).unwrap();
            one.update(&input[..len]).unwrap();
            two.update(&input[..len]).unwrap();
            assert_eq!(one.finalize(), two.finalize(), "length {len}, seed {seed}");
        }
    }
    // Another seed0 gives another digest.
    let mut other = Hasher::with_params(
        Algorithm::CityHash64,
        &hasher::Params::new().seed(5).seed0(CITYHASH64_K2 + 1),
    )
    .unwrap();
    other.update(b"abc").unwrap();
    let mut one =
        Hasher::with_params(Algorithm::CityHash64, &hasher::Params::new().seed(5)).unwrap();
    one.update(b"abc").unwrap();
    assert_ne!(other.finalize(), one.finalize());
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_two_seed_named_values() {
    // The first row of city-test.cc: the empty input with kSeed0 = 1234567
    // and kSeed1 = k0 is 3feac5f636039766 (an upstream value, not derived).
    const K0: u64 = 0xc3a5_c85c_97cb_3127;
    let params = hasher::Params::new().seed0(1_234_567).seed(K0);
    let digest = Hasher::with_params(Algorithm::CityHash64, &params)
        .unwrap()
        .finalize();
    cityhash64_check(
        digest,
        "3feac5f636039766",
        "empty input, seed0 1234567, seed k0",
    );
    // The CLI example: `abc` with --seed 5 --seed0 7.
    let params = hasher::Params::new().seed(5).seed0(7);
    let mut state = Hasher::with_params(Algorithm::CityHash64, &params).unwrap();
    state.update(b"abc").unwrap();
    cityhash64_check(
        state.finalize(),
        &cityhash64_with_seeds_from("24a5b3a074e7f369", 7, 5),
        "abc, seed0 7, seed 5",
    );
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_two_seed_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (seed0, seed) in [
        (0, 0),
        (7, 5),
        (1_234_567, 0xc3a5_c85c_97cb_3127),
        (u64::MAX, 1),
    ] {
        let params = hasher::Params::new().seed(seed).seed0(seed0);
        let hasher = || Hasher::with_params(Algorithm::CityHash64, &params).unwrap();
        for (len, unseeded) in CITYHASH64_ASCENDING.iter().enumerate() {
            let expected = &cityhash64_with_seeds_from(unseeded, seed0, seed);
            let input = common::pattern(len);
            let context = format!("seed0 {seed0}, seed {seed}, length {len}");
            let mut state = hasher();
            state.update(&input).unwrap();
            cityhash64_check(state.finalize(), expected, &format!("{context}, one-shot"));
            for split in 0..=len {
                let mut state = hasher();
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                cityhash64_check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}"),
                );
            }
            let mut state = hasher();
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            cityhash64_check(
                state.finalize(),
                expected,
                &format!("{context}, one-byte updates"),
            );
            cityhash64_check(
                hasher().digest_reader(&input[..]).unwrap(),
                expected,
                &format!("{context}, digest_reader"),
            );
        }
        // The 65,600-byte input of `cityhash64_large_input_splits_chunks_and_readers`.
        let input = common::pattern(65_600);
        let expected = &cityhash64_with_seeds_from("0fd9e180e96ec901", seed0, seed);
        for split in [1, 64, 65, 32768, 65599] {
            let mut state = hasher();
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            cityhash64_check(
                state.finalize(),
                expected,
                &format!("seed0 {seed0}, seed {seed}, 65600 bytes, split {split}"),
            );
        }
        cityhash64_check(
            hasher().digest_reader_parallel(&input[..], 4).unwrap(),
            expected,
            &format!("seed0 {seed0}, seed {seed}, 65600 bytes, digest_reader_parallel"),
        );
    }
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_seeded_named_values() {
    // The first row of city-test.cc: the empty input with kSeed0 = 1234567
    // is 75106db890237a4a (an upstream value, not derived).
    let params = hasher::Params::new().seed(1_234_567);
    let digest = Hasher::with_params(Algorithm::CityHash64, &params)
        .unwrap()
        .finalize();
    cityhash64_check(digest, "75106db890237a4a", "empty input, seed 1234567");
    // Seed 0 is a seed: CityHash64WithSeed(s, len, 0) is not CityHash64.
    for (input, unseeded) in [(&b""[..], "9ae16a3b2f90404f"), (b"abc", "24a5b3a074e7f369")] {
        let params = hasher::Params::new().seed(0);
        let mut state = Hasher::with_params(Algorithm::CityHash64, &params).unwrap();
        state.update(input).unwrap();
        let digest = state.finalize();
        assert_ne!(digest.to_hex(), unseeded, "input {input:?}");
        cityhash64_check(
            digest,
            &cityhash64_with_seed_from(unseeded, 0),
            &format!("input {input:?}, seed 0"),
        );
    }
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_seeded_vectors_cover_all_two_way_splits_and_byte_updates() {
    for seed in [0, 1_234_567, u64::MAX] {
        let params = hasher::Params::new().seed(seed);
        let hasher = || Hasher::with_params(Algorithm::CityHash64, &params).unwrap();
        for (len, unseeded) in CITYHASH64_ASCENDING.iter().enumerate() {
            let expected = &cityhash64_with_seed_from(unseeded, seed);
            let input = common::pattern(len);
            let context = format!("seed {seed}, length {len}");
            let mut state = hasher();
            state.update(&input).unwrap();
            cityhash64_check(state.finalize(), expected, &format!("{context}, one-shot"));
            for split in 0..=len {
                let mut state = hasher();
                state.update(&input[..split]).unwrap();
                state.update(&[]).unwrap();
                state.update(&input[split..]).unwrap();
                cityhash64_check(
                    state.finalize(),
                    expected,
                    &format!("{context}, split {split}"),
                );
            }
            let mut state = hasher();
            for byte in input.chunks(1) {
                state.update(byte).unwrap();
            }
            cityhash64_check(
                state.finalize(),
                expected,
                &format!("{context}, one-byte updates"),
            );
            cityhash64_check(
                hasher().digest_reader(&input[..]).unwrap(),
                expected,
                &format!("{context}, digest_reader"),
            );
        }
    }
}

#[cfg(feature = "cityhash64")]
#[test]
fn cityhash64_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::CityHash64, &hasher::Params::new());
}

/// The whole input is buffered, at most 4 GiB. Needs about 4 GiB of memory,
/// about 6 GiB at the last growth step (twice, one after the other), so it does not run by default:
/// `cargo test --release --locked -p hasher-lib --test conformance cityhash64_rejects -- --ignored`.
/// On a 32-bit target the buffer stops at 2^31 - 1 bytes, so the test is
/// for 64-bit targets.
#[cfg(feature = "cityhash64")]
#[cfg(target_pointer_width = "64")]
#[test]
#[ignore = "allocates 4 GiB"]
fn cityhash64_rejects_input_over_four_gibibytes() {
    let piece = vec![0x5a; 1 << 20];
    let mut state = Hasher::new(Algorithm::CityHash64);
    for _ in 0..4096 {
        state.update(&piece).unwrap();
    }
    // Exactly 4 GiB is accepted; one more byte is not and changes nothing.
    assert_eq!(state.update(b"x"), Err(hasher::UpdateError::InputTooLong));
    assert_eq!(state.update(&[]), Ok(()));
    assert_eq!(state.finalize().as_bytes().len(), 8);
    let error = Hasher::new(Algorithm::CityHash64)
        .digest_reader(io::repeat(0x5a).take((1 << 32) + 1))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// FarmHash Fingerprint64 of every prefix length 0 to 129 of the pattern
/// input, byte `i` = `i % 251`: both sides of every length class (16, 32,
/// 64) and of the first two 64-byte chunks of the long path. From Guava's
/// and hash4j's FarmHash ports, which agree, the first 130 lines of
/// `tests/vectors/farmhash-fingerprint64/reference-lengths.tsv`.
#[cfg(feature = "farmhash-fingerprint64")]
const FARMHASH_FINGERPRINT64_ASCENDING: [&str; 130] = [
    "9ae16a3b2f90404f",
    "be6056edf5e94b54",
    "c2a04665ed038d75",
    "94a13d22e9eba49a",
    "82bffd898958e540",
    "b4bfa9e87732c149",
    "92fdbcd8e94a2333",
    "a2e0bff20db0a6a1",
    "ad5a13e1e8e93b98",
    "81371e150e4ad84f",
    "9b704db2b2d6ffea",
    "f3212b3c1d803add",
    "9fd5df33aefc3d7d",
    "c1c5cf5c853d3c92",
    "4bd9a87bb2bb4671",
    "862a51555943bd9d",
    "0efd25a0a34156d4",
    "bbb6a6f8f20d1f1c",
    "79f8c18b091f57e6",
    "9397ab7e5511df31",
    "8dd7e7f1bf16a0e9",
    "ebed9d4fcec9fa24",
    "28e6d435e458f020",
    "0662e334e298fddc",
    "3f3b313dcbd16ec7",
    "b49fc64083cc4c3e",
    "1313dbdeed4e9ded",
    "427e4dbedaea19f6",
    "a56007058a23efa6",
    "96081fedc82adf9f",
    "48abb0e9ebd50ea7",
    "fbd950af27ef6941",
    "1a9d8199972cdf49",
    "e8756ec1cb75524e",
    "3b5a31d076602763",
    "d125901cc888cabf",
    "4b5510f6f2b80b5a",
    "8b8c8f06a644fabb",
    "6753a1ee42b32ecc",
    "c8331af96a69bbca",
    "08f45b937b49468c",
    "c2d411b5986f1a6a",
    "545ca6fcb5789ea3",
    "3aa957ec44a9f2d7",
    "940ea90673b1dae6",
    "157e61bc9ce013ab",
    "d2ca9034b55f9e47",
    "9b525fd6f7475a40",
    "f39d81eacd9b8a63",
    "c9870386e5274d91",
    "ab2b921ff69cc9f4",
    "314b680050ebbbd4",
    "02d26d169a983ba5",
    "34ad44bcbe94dcc2",
    "8f3a8215ce36f6db",
    "b9fb9c2693fb8b12",
    "37a5a68d37ae4ec4",
    "27deac2f47bbf078",
    "89076f3ca27fe04e",
    "1026eb04d299b453",
    "68d72483bd71e205",
    "0dc62942735f5845",
    "e2921db30dfab934",
    "01c1f788a248076f",
    "f58504bb53decc4b",
    "c6a3282c3e793dbe",
    "34399c070ab61a86",
    "0570c29ff2ab0eae",
    "8c76edb2f3a43553",
    "e77ff9376d41718c",
    "e01b109ec7dde8af",
    "d63ce483b5e81baa",
    "132d25a5965fdaf6",
    "11f0c3cec4fc58dd",
    "2d047d5e08c8d635",
    "336c8a2d9c9b5235",
    "a5611bd9f7a53cd5",
    "824e2090cf4f0c6e",
    "df15d9e9aa24d3ba",
    "7b7576bd05f2fef8",
    "1bf2e60e23c3eb0a",
    "1f129955a3ac9ce0",
    "ac3eacb82fe1c888",
    "6d2fb00eb40d457b",
    "51c04ca336943167",
    "926bba87b1ae4397",
    "a5cad047356e66a2",
    "4ecdf9834a74c385",
    "205e6a64c6528adc",
    "f838911716af3460",
    "6556dd7be1d71409",
    "efaba81425947e45",
    "9e82d95c898b0660",
    "bca6bf01108630b1",
    "3c59f2da89595a13",
    "c5e0d074d83f0d5f",
    "9262c6b1d31b6c87",
    "e01a595db9500cb5",
    "0c9e96395242dfcf",
    "2026297055426873",
    "3cff0f886d8d6195",
    "7f96eab444ad7989",
    "c90caeba9cc3f88e",
    "a000eb0864aa5464",
    "c46d27f9dd4c3b80",
    "4a1f48ca42847b8f",
    "442c9137b694d4b2",
    "87a209326bfe8f34",
    "a9a9c5cf2ad44d37",
    "449b1eb27eb0494d",
    "146e02e138e9a80b",
    "86ec259764689627",
    "02401f62bf5760fd",
    "3e276ac1a35489b6",
    "3bb953497e4c21ae",
    "a97caf24e8690a95",
    "b4e1fcd44e782f3d",
    "6f23a60580a4be01",
    "09c330c9c067ede9",
    "6e412f68795f3d54",
    "5f8a35409c64531c",
    "5e3ac6b7f2c5edf9",
    "8eb353552cd858c6",
    "c15d42379e2a8142",
    "7be0ad6e8d9699f4",
    "5bf0c11b97b3b53a",
    "2eb54d6760af6e5b",
    "ea8be9fa05393db5",
    "1c484c95f0ea5dd3",
    "ce8ba3741121083e",
];

#[cfg(feature = "farmhash-fingerprint64")]
fn farmhash_fingerprint64_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(
        digest.algorithm(),
        Algorithm::FarmHashFingerprint64,
        "{context}"
    );
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_named_values() {
    // The empty input is k2 (farmhash.cc), also the first row of the
    // farmhashna self-test; the others are from Guava's and hash4j's FarmHash
    // ports. Up to 32 bytes FarmHash Fingerprint64 equals CityHash64 v1.1.
    // The digest is the 64-bit result big-endian.
    let cases: &[(&[u8], u64)] = &[
        (b"", 0x9ae1_6a3b_2f90_404f),
        (b"a", 0xb345_4265_b6df_75e3),
        (b"abc", 0x24a5_b3a0_74e7_f369),
        (b"hello", 0xb48b_e5a9_3138_0ce8),
        (b"123456789", 0x6290_b5b9_9f49_dc6a),
        (
            b"The quick brown fox jumps over the lazy dog",
            0xabbe_83f3_3b1b_5134,
        ),
    ];
    for &(input, integer) in cases {
        let context = format!("input {input:?}");
        let digest = hash_bytes(Algorithm::FarmHashFingerprint64, input).unwrap();
        assert_eq!(digest.as_bytes(), integer.to_be_bytes(), "{context}");
        farmhash_fingerprint64_check(digest, &format!("{integer:016x}"), &context);
    }
    farmhash_fingerprint64_check(
        Hasher::new(Algorithm::FarmHashFingerprint64).finalize(),
        "9ae16a3b2f90404f",
        "no update",
    );
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in FARMHASH_FINGERPRINT64_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        farmhash_fingerprint64_check(
            hash_bytes(Algorithm::FarmHashFingerprint64, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            farmhash_fingerprint64_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        farmhash_fingerprint64_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_chunk_multiples_and_three_way_splits() {
    // The lengths at and around whole 64-byte chunks, where the last chunk
    // is the final round's input itself (64, 128, 192) or overlaps it, split
    // in three at every pair of offsets that ends a chunk or is next to one.
    // From Guava's and hash4j's FarmHash ports.
    let input = common::pattern(193);
    for (len, expected) in [
        (64, "f58504bb53decc4b"),
        (65, "c6a3282c3e793dbe"),
        (128, "1c484c95f0ea5dd3"),
        (129, "ce8ba3741121083e"),
        (192, "6a48f302825fe8d4"),
        (193, "7c2613a6ee7a0ecb"),
    ] {
        let points = [0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193]
            .into_iter()
            .filter(|&point| point <= len)
            .collect::<Vec<_>>();
        for &first in &points {
            for &second in points.iter().filter(|&&point| point >= first) {
                let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
                state.update(&input[..first]).unwrap();
                state.update(&input[first..second]).unwrap();
                state.update(&input[second..len]).unwrap();
                farmhash_fingerprint64_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, splits {first} and {second}"),
                );
            }
        }
    }
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_large_input_splits_chunks_and_readers() {
    // From Guava's and hash4j's FarmHash ports.
    let input = common::pattern(65_600);
    let expected = "df088eb58a73ccac";
    farmhash_fingerprint64_check(
        hash_bytes(Algorithm::FarmHashFingerprint64, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 63, 64, 65, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        farmhash_fingerprint64_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 37, 63, 64, 65, 128] {
        let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        farmhash_fingerprint64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    farmhash_fingerprint64_check(
        hash_reader(Algorithm::FarmHashFingerprint64, reader).unwrap(),
        expected,
        "short reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::FarmHashFingerprint64.supports_parallel());
    farmhash_fingerprint64_check(
        Hasher::new(Algorithm::FarmHashFingerprint64)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_multi_megabyte_input() {
    // From Guava's and hash4j's FarmHash ports.
    let input = common::pattern(4_194_319);
    let expected = "97096cf73ee10d76";
    farmhash_fingerprint64_check(
        hash_bytes(Algorithm::FarmHashFingerprint64, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::FarmHashFingerprint64);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        farmhash_fingerprint64_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    farmhash_fingerprint64_check(
        hash_bytes(Algorithm::FarmHashFingerprint64, &vec![b'a'; 1_000_000]).unwrap(),
        "e8997dde2feb6349",
        "one million 'a'",
    );
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(
        Algorithm::FarmHashFingerprint64.name(),
        "farmhash-fingerprint64"
    );
    assert!(Algorithm::FarmHashFingerprint64.parameters().is_empty());
    assert!(!Algorithm::FarmHashFingerprint64.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(8),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::FarmHashFingerprint64, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::FarmHashFingerprint64);
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state = Hasher::with_execution(
        Algorithm::FarmHashFingerprint64,
        &hasher::Params::new(),
        &execution,
    )
    .unwrap();
    state.update(b"abc").unwrap();
    farmhash_fingerprint64_check(state.finalize(), "24a5b3a074e7f369", "with simd");
}

#[cfg(feature = "farmhash-fingerprint64")]
#[test]
fn farmhash_fingerprint64_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::FarmHashFingerprint64, &hasher::Params::new());
}

/// wyhash with seed 0 of every prefix length 0 to 129 of the pattern input,
/// byte `i` = `i % 251`: both sides of the 16-byte short path, of the first
/// two 48-byte blocks and of the 16-byte steps after them. From the
/// project's transcription of `wyhash.h`, confirmed by hash4j given the 4.2
/// secret except at 48 and 96; the first 130 lines of
/// `tests/vectors/wyhash/reference-lengths.tsv`.
#[cfg(feature = "wyhash")]
const WYHASH_ASCENDING: [&str; 130] = [
    "93228a4de0eec5a2",
    "8e6d4af7d310c8c4",
    "5121ba5bc9a828b5",
    "78c4aa0c972a522d",
    "e08aeeb68058fb32",
    "845a2c5da2318785",
    "cd82974fce6df97f",
    "094e98feb6055cc6",
    "b4d6ac74d009e1d4",
    "b42922e019b409be",
    "17b9ead432120ac5",
    "a51fa8a613d0e5b9",
    "44a77a3d52394b70",
    "031e7fc29c5b1c14",
    "4b0bfbbf3d4d4343",
    "87edaf96d89a08ef",
    "305fdea0ed4a2619",
    "d29ffdd201a46f9a",
    "ba791bb17daa7f85",
    "533da1cfe5d82852",
    "eb98e77e6f97e7a3",
    "0823c2fdbede070d",
    "14a780100c94da83",
    "735a0e86527147f0",
    "552fd95202f660a3",
    "fefca803aad12562",
    "3b77c45f2716a0b7",
    "f4b778c508fc2e5b",
    "40f3a21ca85ad0e3",
    "9228511e409b9d65",
    "ca5018f579c035f2",
    "ebc13906e5018315",
    "5b00c06ef7540f8f",
    "5e1a2536ff90cc32",
    "e9931d353b79e16f",
    "5e31da595c4dcf5c",
    "348afba6b26e3eca",
    "580ad0acf39caf8a",
    "0eeb0f52ae695b61",
    "6568c50f2413cba6",
    "95aeea5cd8b05818",
    "7f45961636c6c64b",
    "de6e9874f73a8248",
    "3912ae19d15f7204",
    "20c548ecf6a2ca1e",
    "daee935765d09767",
    "ec80451789a71d80",
    "e2cb58f6ab8e4419",
    "ecbfb7ff9e3d9a97",
    "0691f11bac523a91",
    "38718bddf65158f1",
    "13167158193b3c61",
    "5130d54aadfecc58",
    "59f509b7b38c2c74",
    "930b68fa1d6dcb9f",
    "778db6d73c0ee3dc",
    "d23b6428502c93b1",
    "eeab9eff8048baf7",
    "33a1ecf1c2703402",
    "e564e6786850e0b8",
    "ca65903e98141571",
    "c7bc0852b58535c7",
    "4e94601a0dec5f91",
    "907220c8cff2e2c7",
    "e0fe4c75f61d710d",
    "74602394786a8035",
    "32d991e366289bf5",
    "d427854f78b212a0",
    "f699b2a4ee051d91",
    "13a53b8612e8b5d3",
    "1316ef7773c75a37",
    "8f72415cd2902b69",
    "ee6646d1c4993066",
    "a77b187ff31a356a",
    "8fe0eb082be89661",
    "e6f325feee5130e9",
    "cc86578c59f6b73b",
    "9423406976afe12d",
    "23ca7adb28dda96c",
    "cf1627bfa79f8255",
    "df0c0834c84748a8",
    "7d4fafb4b350bd72",
    "7dfa2b0412003c7a",
    "7bd1cc586381deaf",
    "d3ca2c0026b02e75",
    "f59a487506d7fc7c",
    "f0687b146cf45d33",
    "95896115ebb07588",
    "c0cbc3f1ad91d208",
    "d82b34fdea32cdee",
    "b233bbb81fc1acee",
    "e64afb3eaa969492",
    "91d72143dc206435",
    "104dae28b7b9983f",
    "10319e8585f9fed2",
    "a39f0af73a3eee99",
    "948137d69794b570",
    "2501575738d109be",
    "9ad6d1bd2a08f1a6",
    "4a09382889b575d7",
    "77ed9a7dfb9ac9b7",
    "7738352a3e3813c9",
    "ffe0c1c376882f70",
    "378ce60b9725363a",
    "730a268c96feb636",
    "af549b8fd59e69a8",
    "f44db8a30186f21b",
    "a83123e58420012a",
    "600f7382b4f74bcd",
    "37cc3d3fe8cac904",
    "f6b5bca885bc77d5",
    "869baaa70c652386",
    "d5d66c3600d58c47",
    "416264a3863568da",
    "2061abe3e4b6ecba",
    "15c549f5fcd327ee",
    "171eed0ddd0d5887",
    "81682d160afc37e7",
    "0864ef2644b9a62b",
    "cb600076d57b893e",
    "150f20e81603cd56",
    "2a2a82ef62aa0e02",
    "63c8d78782483b67",
    "84f3d288a3de57ff",
    "d3fcecd2c18f1bbb",
    "549f27a6fcf11353",
    "104711fa47200331",
    "766e08dbb996f344",
    "693d6d731c86b2ee",
    "681978fad3f15d26",
];

#[cfg(feature = "wyhash")]
fn wyhash_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::Wyhash, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "wyhash")]
fn wyhash_seeded(seed: u64) -> Hasher {
    Hasher::with_params(Algorithm::Wyhash, &hasher::Params::new().seed(seed)).unwrap()
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_test_vector_messages() {
    // The seven messages of `test_vector.cpp`, each with its index as the
    // seed; the repository prints them but publishes no values. From the
    // project's transcription of `wyhash.h` and hash4j given the 4.2 secret.
    let cases: [(&[u8], u64); 7] = [
        (b"", 0x9322_8a4d_e0ee_c5a2),
        (b"a", 0xc5ba_c3db_1787_13c4),
        (b"abc", 0xa97f_2f7b_1d9b_3314),
        (b"message digest", 0x786d_1f1d_f380_1df4),
        (b"abcdefghijklmnopqrstuvwxyz", 0xdca5_a813_8ad3_7c87),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            0xb9e7_34f1_17cf_af70,
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            0x6cc5_eab4_9a92_d617,
        ),
    ];
    for (seed, &(input, integer)) in cases.iter().enumerate() {
        let context = format!("message {input:?}, seed {seed}");
        let mut state = wyhash_seeded(seed as u64);
        state.update(input).unwrap();
        let digest = state.finalize();
        assert_eq!(digest.as_bytes(), integer.to_be_bytes(), "{context}");
        wyhash_check(digest, &format!("{integer:016x}"), &context);
    }
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_named_values() {
    // Seed 0 (the default). From the project's transcription of `wyhash.h`
    // and hash4j given the 4.2 secret.
    for (input, expected) in [
        (&b""[..], "93228a4de0eec5a2"),
        (b"abc", "989b4a209c1011c9"),
        (b"hello", "49a593f92a7c549f"),
        (b"123456789", "60f3465ddb602c77"),
        (
            b"The quick brown fox jumps over the lazy dog",
            "08e445df107bb587",
        ),
    ] {
        wyhash_check(
            hash_bytes(Algorithm::Wyhash, input).unwrap(),
            expected,
            &format!("input {input:?}"),
        );
    }
    wyhash_check(
        Hasher::new(Algorithm::Wyhash).finalize(),
        "93228a4de0eec5a2",
        "no update",
    );
    // The largest seed is accepted and not truncated.
    for (seed, expected) in [(42, "b0632d5ba93fcab5"), (u64::MAX, "78d078fe7b7d1058")] {
        let mut state = wyhash_seeded(seed);
        state.update(b"abc").unwrap();
        wyhash_check(state.finalize(), expected, &format!("abc, seed {seed}"));
    }
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in WYHASH_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        wyhash_check(
            hash_bytes(Algorithm::Wyhash, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::Wyhash);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            wyhash_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::Wyhash);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        wyhash_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_block_edges_and_three_way_splits() {
    // The lengths around the 16-byte short path, the 48-byte blocks and the
    // 16-byte steps, where the last 16 bytes overlap consumed bytes, split
    // in three at every pair of edge offsets. 48, 96 and 144 are from the
    // project's transcription only; the others also from hash4j.
    let input = common::pattern(145);
    for (len, expected) in [
        (16, "305fdea0ed4a2619"),
        (17, "d29ffdd201a46f9a"),
        (32, "5b00c06ef7540f8f"),
        (47, "e2cb58f6ab8e4419"),
        (48, "ecbfb7ff9e3d9a97"),
        (49, "0691f11bac523a91"),
        (64, "e0fe4c75f61d710d"),
        (95, "a39f0af73a3eee99"),
        (96, "948137d69794b570"),
        (97, "2501575738d109be"),
        (144, "263095b62cd84b34"),
    ] {
        let points = [0, 1, 15, 16, 17, 32, 47, 48, 49, 64, 95, 96, 97, 143, 144]
            .into_iter()
            .filter(|&point| point <= len)
            .collect::<Vec<_>>();
        for &first in &points {
            for &second in points.iter().filter(|&&point| point >= first) {
                let mut state = Hasher::new(Algorithm::Wyhash);
                state.update(&input[..first]).unwrap();
                state.update(&input[first..second]).unwrap();
                state.update(&input[second..len]).unwrap();
                wyhash_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, splits {first} and {second}"),
                );
            }
        }
    }
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_large_input_splits_chunks_and_readers() {
    // From the project's transcription of `wyhash.h` and hash4j given the
    // 4.2 secret.
    let input = common::pattern(65_600);
    let expected = "9a16460bc06c3778";
    wyhash_check(
        hash_bytes(Algorithm::Wyhash, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 47, 48, 49, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::Wyhash);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        wyhash_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 16, 37, 47, 48, 49, 96] {
        let mut state = Hasher::new(Algorithm::Wyhash);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        wyhash_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    wyhash_check(
        hash_reader(Algorithm::Wyhash, reader).unwrap(),
        expected,
        "short reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::Wyhash.supports_parallel());
    wyhash_check(
        Hasher::new(Algorithm::Wyhash)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
    let mut state = wyhash_seeded(0x0123_4567_89ab_cdef);
    state.update(&input[..1000]).unwrap();
    wyhash_check(state.finalize(), "9dbe70291a789916", "1000 bytes, seeded");
    let mut state = wyhash_seeded(u64::MAX);
    state.update(&input[..100]).unwrap();
    wyhash_check(
        state.finalize(),
        "881bc6f2a449cbb5",
        "100 bytes, largest seed",
    );
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_multi_megabyte_input() {
    // From the project's transcription of `wyhash.h` and hash4j given the
    // 4.2 secret.
    let input = common::pattern(4_194_319);
    let expected = "4e53097d6f3be54f";
    wyhash_check(
        hash_bytes(Algorithm::Wyhash, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::Wyhash);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        wyhash_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    wyhash_check(
        hash_bytes(Algorithm::Wyhash, &vec![b'a'; 1_000_000]).unwrap(),
        "a4b55a4cead1aa5e",
        "one million 'a'",
    );
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_takes_a_seed_only_and_has_no_back_end() {
    assert_eq!(Algorithm::Wyhash.name(), "wyhash");
    assert_eq!(Algorithm::Wyhash.parameters(), &[hasher::Parameter::Seed]);
    assert!(!Algorithm::Wyhash.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(8),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::Wyhash, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::Wyhash);
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state = Hasher::with_execution(
        Algorithm::Wyhash,
        &hasher::Params::new().seed(42),
        &execution,
    )
    .unwrap();
    state.update(b"abc").unwrap();
    wyhash_check(state.finalize(), "b0632d5ba93fcab5", "with simd");
}

#[cfg(feature = "wyhash")]
#[test]
fn wyhash_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::Wyhash, &hasher::Params::new());
    common::check_reader_boundaries(Algorithm::Wyhash, &hasher::Params::new().seed(u64::MAX));
}

/// rapidhash V3 with seed 0 of every prefix length 0 to 129 of the pattern
/// input, byte `i` = `i % 251`: both sides of the 16-byte short path, of each
/// 16-byte step and of the first 112-byte block. From hash4j's
/// `Hashing.rapidhashV3()`, equal to the project's transcription of
/// `rapidhash.h`; the first 130 lines of
/// `tests/vectors/rapidhash-v3/reference-lengths.tsv`.
#[cfg(feature = "rapidhash-v3")]
const RAPIDHASH_V3_ASCENDING: [&str; 130] = [
    "0338dc4be2cecdae",
    "4f23c791b16eba02",
    "fd31e98c893fa10f",
    "dbd091bcf57ae814",
    "46fef26db4943adf",
    "780350d4a370d3f5",
    "0f63754d0338d55a",
    "7f403e573bb8ebc1",
    "da56413ff396af3e",
    "e48a75b5cbf2af29",
    "f8056d4836a16d62",
    "89003cf00c42799c",
    "573c9e082844c13e",
    "f5211cec11e5d1e4",
    "04fea37d78ecb31f",
    "8ec6dfea933104bb",
    "d6bfc1bcf7e9ca19",
    "7508c9e74d5b5366",
    "f2f208fb716048ba",
    "cc5404d14cab195b",
    "c3327ecb8ae1ff23",
    "03da88b9db17d93c",
    "e38a12f3b7c66373",
    "8eafd81dfc7baf7e",
    "07b0547f109be79e",
    "92f037d7ba3f8115",
    "9f8af6e6e31688f7",
    "291914221f0bcbe8",
    "4d67094dc63f1b48",
    "b235cc1b2db79c10",
    "37d38bacef7f50a0",
    "a0e039c5b97d67f3",
    "c0186990f026b180",
    "eb4ff8393398a779",
    "da118e2a33c8c502",
    "fe700b91af91d39e",
    "1179e07470ab4959",
    "6e2cdf0d00217788",
    "f1007eaa56d235de",
    "5b6525d356f231a6",
    "0912f2e3f0fcdb14",
    "bfbd5728740ab26b",
    "203d774b23a4469d",
    "f4e1480f1f29babf",
    "7250e205ed43e3c1",
    "e3fe8171bae279a3",
    "677d49b7d90f4617",
    "e6ed23c058015cb9",
    "ecd5ed3e946f9c91",
    "635a714c24c02d64",
    "ce27ee5de245cffa",
    "82a7909ba43da82d",
    "4c2b79aa57cba504",
    "6cf5dabe1a0e28be",
    "ab3ac0fbc12ea5e3",
    "e9d268583c38db67",
    "856b539704da46d2",
    "75ae53b52db0f1cc",
    "361dc7a5d49bfe3a",
    "185379a2aa4de5f2",
    "37c917f1de9494e2",
    "b09bd712090bbf21",
    "7c51740af8188c3c",
    "6e16067dfef300a8",
    "d1a6cc5fe6cf87f4",
    "0d4b77027ae7d700",
    "3ffedcc554831634",
    "9f68a393c5764a35",
    "5ba29d89f40e17f3",
    "cfda6c3f5909862e",
    "8067f8d6898ca6a9",
    "4be1c686c1982c24",
    "de100d46b92be5ba",
    "400d0140e6e37dd5",
    "b9c2e4e9ef19a933",
    "2be7a8a0285731ed",
    "edb4cf9b5c4f6de4",
    "89bc93fedd7b5899",
    "85bf49ffaf75a0d8",
    "29809c72d7013a6e",
    "e7e477a0dffeae1f",
    "ab742caab8765cd2",
    "a77189e9d1971a56",
    "6d1ecf45c737a1cd",
    "cdde049798be0744",
    "0f2279880e7eb9d6",
    "7bf0ba73c87ce89e",
    "42ee00fe0cf434ab",
    "90130c04f5c4d571",
    "f358484163ef61d9",
    "b052b6b77947ecd9",
    "e28091135ce9e3a7",
    "36ab2026f9553e7e",
    "6ea2e5ef9f20e42e",
    "c69eee6f5be03f3f",
    "971ddea58e4b4bf0",
    "1e9a8d81b63de536",
    "07784269b17cbbfe",
    "d4f53a7e866f2c8e",
    "39dadbbb8e9a4ac6",
    "9f4755923349237b",
    "21829ab2ad8a7b08",
    "e9c55c9f78de09de",
    "86e2b61a2020d1b3",
    "ea0ceda2da9b686c",
    "1d1b353c46d6a944",
    "b4b80265a4ab32ae",
    "50eb9846c2ec8953",
    "cb731ef76389bef7",
    "a9ab2163f24bd981",
    "1cf9b6a8a544e374",
    "c72721d21a642834",
    "667174637fd34ae7",
    "abaf0e2bdacf7e23",
    "b46e9281e860df18",
    "ae3d0506039f6b8e",
    "bad56f93bed764ff",
    "816c0b210eeb55e2",
    "30db22e9552875fb",
    "78ce193b19157b18",
    "625e20d46f261139",
    "d9867e594e03a964",
    "31e1ac987ce8c421",
    "0bfac4f948f4aeff",
    "6b54480f4f1fba31",
    "15e645739e8ea705",
    "0b2ced2ecd7dcdba",
    "e554749d19722d4f",
    "a461a0b1d2f8656c",
    "7aa1cba714d28415",
];

#[cfg(feature = "rapidhash-v3")]
fn rapidhash_v3_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::RapidhashV3, "{context}");
    assert_eq!(digest.as_bytes().len(), 8, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "rapidhash-v3")]
fn rapidhash_v3_seeded(seed: u64) -> Hasher {
    Hasher::with_params(Algorithm::RapidhashV3, &hasher::Params::new().seed(seed)).unwrap()
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_named_values() {
    // Seed 0 (the default). From hash4j's `Hashing.rapidhashV3()` and the
    // project's transcription of `rapidhash.h`.
    for (input, expected) in [
        (&b""[..], "0338dc4be2cecdae"),
        (b"a", "599f47df33a2e1eb"),
        (b"abc", "cb475beafa9c0da2"),
        (b"hello", "2e2d7651b45f7946"),
        (b"123456789", "7e7d033b96b916a1"),
        (
            b"The quick brown fox jumps over the lazy dog",
            "91722dc8d52a3f7b",
        ),
    ] {
        rapidhash_v3_check(
            hash_bytes(Algorithm::RapidhashV3, input).unwrap(),
            expected,
            &format!("input {input:?}"),
        );
    }
    rapidhash_v3_check(
        Hasher::new(Algorithm::RapidhashV3).finalize(),
        "0338dc4be2cecdae",
        "no update",
    );
    // The largest seed is accepted and not truncated.
    for (seed, expected) in [(42, "c9ec8265a55d0854"), (u64::MAX, "ac0a982a5654a40d")] {
        let mut state = rapidhash_v3_seeded(seed);
        state.update(b"abc").unwrap();
        rapidhash_v3_check(state.finalize(), expected, &format!("abc, seed {seed}"));
    }
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_lengths_five_to_seven_are_the_re_released_v3() {
    // The re-released V3 reads `a` from the first and `b` from the last 4
    // bytes; the first V3 release swapped them, which changes lengths 5 to 7
    // only. From hash4j's `Hashing.rapidhashV3()` (not `rapidhashV3Legacy`).
    let input = common::pattern(7);
    for (len, expected) in [
        (5, "780350d4a370d3f5"),
        (6, "0f63754d0338d55a"),
        (7, "7f403e573bb8ebc1"),
    ] {
        rapidhash_v3_check(
            hash_bytes(Algorithm::RapidhashV3, &input[..len]).unwrap(),
            expected,
            &format!("length {len}"),
        );
    }
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in RAPIDHASH_V3_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        rapidhash_v3_check(
            hash_bytes(Algorithm::RapidhashV3, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::RapidhashV3);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            rapidhash_v3_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::RapidhashV3);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        rapidhash_v3_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_block_edges_and_three_way_splits() {
    // The lengths around the 16-byte short path, the 16-byte steps and the
    // 112-byte blocks, where a block that ends the input is not consumed by
    // the loop and the last 16 bytes overlap consumed bytes, split in three at
    // every pair of edge offsets. From hash4j's `Hashing.rapidhashV3()` and
    // the project's transcription of `rapidhash.h`.
    let input = common::pattern(337);
    for (len, expected) in [
        (16, "d6bfc1bcf7e9ca19"),
        (17, "7508c9e74d5b5366"),
        (32, "c0186990f026b180"),
        (33, "eb4ff8393398a779"),
        (96, "1e9a8d81b63de536"),
        (97, "07784269b17cbbfe"),
        (112, "667174637fd34ae7"),
        (113, "abaf0e2bdacf7e23"),
        (127, "e554749d19722d4f"),
        (128, "a461a0b1d2f8656c"),
        (129, "7aa1cba714d28415"),
        (224, "eefa9c2e54fc0df1"),
        (225, "f6c6e7081ab8456d"),
        (336, "0fa0041568cab271"),
        (337, "3a04a5f4dfe5d425"),
    ] {
        let points = [
            0, 1, 15, 16, 17, 32, 33, 96, 97, 111, 112, 113, 127, 128, 129, 223, 224, 225, 335, 336,
        ]
        .into_iter()
        .filter(|&point| point <= len)
        .collect::<Vec<_>>();
        for &first in &points {
            for &second in points.iter().filter(|&&point| point >= first) {
                let mut state = Hasher::new(Algorithm::RapidhashV3);
                state.update(&input[..first]).unwrap();
                state.update(&input[first..second]).unwrap();
                state.update(&input[second..len]).unwrap();
                rapidhash_v3_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, splits {first} and {second}"),
                );
            }
        }
    }
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_large_input_splits_chunks_and_readers() {
    // From hash4j's `Hashing.rapidhashV3()` and the project's transcription
    // of `rapidhash.h`.
    let input = common::pattern(65_600);
    let expected = "ff88f98114ca2812";
    rapidhash_v3_check(
        hash_bytes(Algorithm::RapidhashV3, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [
        1, 111, 112, 113, 224, 32767, 32768, 32769, 65535, 65536, 65599,
    ] {
        let mut state = Hasher::new(Algorithm::RapidhashV3);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        rapidhash_v3_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 16, 37, 111, 112, 113, 224] {
        let mut state = Hasher::new(Algorithm::RapidhashV3);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        rapidhash_v3_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    rapidhash_v3_check(
        hash_reader(Algorithm::RapidhashV3, reader).unwrap(),
        expected,
        "short reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::RapidhashV3.supports_parallel());
    rapidhash_v3_check(
        Hasher::new(Algorithm::RapidhashV3)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
    let mut state = rapidhash_v3_seeded(0x0123_4567_89ab_cdef);
    state.update(&input[..1000]).unwrap();
    rapidhash_v3_check(state.finalize(), "0608b3a6802f598a", "1000 bytes, seeded");
    let mut state = rapidhash_v3_seeded(u64::MAX);
    state.update(&input[..100]).unwrap();
    rapidhash_v3_check(
        state.finalize(),
        "153008484a1b8800",
        "100 bytes, largest seed",
    );
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_multi_megabyte_input() {
    // From hash4j's `Hashing.rapidhashV3()` and the project's transcription
    // of `rapidhash.h`.
    let input = common::pattern(4_194_319);
    let expected = "390715bca584fafa";
    rapidhash_v3_check(
        hash_bytes(Algorithm::RapidhashV3, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::RapidhashV3);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        rapidhash_v3_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    rapidhash_v3_check(
        hash_bytes(Algorithm::RapidhashV3, &vec![b'a'; 1_000_000]).unwrap(),
        "ad28481e936de4b7",
        "one million 'a'",
    );
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_takes_a_seed_only_and_has_no_back_end() {
    assert_eq!(Algorithm::RapidhashV3.name(), "rapidhash-v3");
    assert_eq!(
        Algorithm::RapidhashV3.parameters(),
        &[hasher::Parameter::Seed]
    );
    assert!(!Algorithm::RapidhashV3.accelerated());
    for params in [
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(8),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::RapidhashV3, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::RapidhashV3);
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state = Hasher::with_execution(
        Algorithm::RapidhashV3,
        &hasher::Params::new().seed(42),
        &execution,
    )
    .unwrap();
    state.update(b"abc").unwrap();
    rapidhash_v3_check(state.finalize(), "c9ec8265a55d0854", "with simd");
}

#[cfg(feature = "rapidhash-v3")]
#[test]
fn rapidhash_v3_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::RapidhashV3, &hasher::Params::new());
    common::check_reader_boundaries(
        Algorithm::RapidhashV3,
        &hasher::Params::new().seed(u64::MAX),
    );
}

/// QuickXorHash of every prefix length 0 to 200 of the pattern input, byte
/// `i` = `i % 251`: one 160-byte period and the start of the next. From the
/// project's transcription of Microsoft's C# reference (script-only beyond
/// the rclone table); the first 201 lines of
/// `tests/vectors/quickxorhash/reference-lengths.tsv`.
#[cfg(feature = "quickxorhash")]
const QUICKXORHASH_ASCENDING: [&str; 201] = [
    "0000000000000000000000000000000000000000",
    "0000000000000000000000000100000000000000",
    "0008000000000000000000000200000000000000",
    "0008800000000000000000000300000000000000",
    "0008800006000000000000000400000000000000",
    "0008800006400000000000000500000000000000",
    "0008800006408002000000000600000000000000",
    "0008800006408002180000000700000000000000",
    "000880000640800218e000000800000000000000",
    "000880000640800218e000080900000000000000",
    "000880000640800218e000084200000000000000",
    "000880000640800218e000084380020000000000",
    "000880000640800218e000084480021600000000",
    "000880000640800218e0000845800216c0000000",
    "000880000640800218e0000846800216c0800600",
    "000880000640800218e0000847800216c0800638",
    "e00980000640800218e0000858800216c0800638",
    "e00990000640800218e0000859800216c0800638",
    "e00990880640800218e000085a800216c0800638",
    "e00990888644800218e000085b800216c0800638",
    "e00990888644a60218e000085c800216c0800638",
    "e00990888644a64219e000085d800216c0800638",
    "e00990888644a64299ea00085e800216c0800638",
    "e00990888644a64299ea58085f800216c0800638",
    "e00990888644a64299ea58e852800216c0800638",
    "e00990888644a64299ea58e853980216c0800638",
    "e00990888644a64299ea58e85098ca16c0800638",
    "e00990888644a64299ea58e85198ca96c6800638",
    "e00990888644a64299ea58e85698ca96c6b60638",
    "e00990888644a64299ea58e85798ca96c6b6c639",
    "ee0990888644a64299ea58e85498ca96c6b6c6b9",
    "ee7190888644a64299ea58e85598ca96c6b6c6b9",
    "ee71708b8644a64299ea58e86a98ca96c6b6c6b9",
    "ee71708ba644a64299ea58e86b98ca96c6b6c6b9",
    "ee71708ba64ca74299ea58e86898ca96c6b6c6b9",
    "ee71708ba64c274a99ea58e86998ca96c6b6c6b9",
    "ee71708ba64c274adfea58e86e98ca96c6b6c6b9",
    "ee71708ba64c274adfaa5ae86f98ca96c6b6c6b9",
    "ee71708ba64c274adfaadafa6c98ca96c6b6c6b9",
    "ee71708ba64c274adfaadafaf598ca96c6b6c6b9",
    "ee71708ba64c274adfaadafafa78ce96c6b6c6b9",
    "ee71708ba64c274adfaadafafb78cebec6b6c6b9",
    "ee71708ba64c274adfaadafaf878cebe8eb7c6b9",
    "ee71708ba64c274adfaadafaf978cebe8e37ccb9",
    "ee71708ba64c274adfaadafafe78cebe8e37ccef",
    "2e73708ba64c274adfaadafaff78cebe8e37ccef",
    "2ef3668ba64c274adfaadafafc78cebe8e37ccef",
    "2ef36633a64c274adfaadafafd78cebe8e37ccef",
    "2ef366334649274adfaadafae278cebe8e37ccef",
    "2ef366334649174adfaadafae378cebe8e37ccef",
    "2ef36633464917c2deaadafae078cebe8e37ccef",
    "2ef36633464917c25ea6dafae178cebe8e37ccef",
    "2ef36633464917c25ea6bcfae678cebe8e37ccef",
    "2ef36633464917c25ea6bcbae478cebe8e37ccef",
    "2ef36633464917c25ea6bcba6762cebe8e37ccef",
    "2ef36633464917c25ea6bcba666216be8e37ccef",
    "2ef36633464917c25ea6bcba6962165e8837ccef",
    "2ef36633464917c25ea6bcba6862165e880fccef",
    "2ef36633464917c25ea6bcba6b62165e880f04ee",
    "20f36633464917c25ea6bcba6a62165e880f046e",
    "20856633464917c25ea6bcba6d62165e880f046e",
    "2085a630464917c25ea6bcba6c62165e880f046e",
    "2085a6b0584917c25ea6bcba6f62165e880f046e",
    "2085a6b058b117c25ea6bcba6e62165e880f046e",
    "2085a6b058b1f7c55ea6bcba1162165e880f046e",
    "2085a6b058b1f7c51ea6bcba1062165e880f046e",
    "2085a6b058b1f7c51eaebeba1362165e880f046e",
    "2085a6b058b1f7c51eae3eaa1262165e880f046e",
    "2085a6b058b1f7c51eae3eaa9362165e880f046e",
    "2085a6b058b1f7c51eae3eaa9222125e880f046e",
    "2085a6b058b1f7c51eae3eaa9122927c880f046e",
    "2085a6b058b1f7c51eae3eaa9022927c900e046e",
    "2085a6b058b1f7c51eae3eaa9f22927c90ee0c6e",
    "2085a6b058b1f7c51eae3eaa9e22927c90ee0c26",
    "6887a6b058b1f7c51eae3eaa9d22927c90ee0c26",
    "6807b4b058b1f7c51eae3eaa9c22927c90ee0c26",
    "6807b42658b1f7c51eae3eaa9b22927c90ee0c26",
    "6807b42698b5f7c51eae3eaa9a22927c90ee0c26",
    "6807b4269835d1c51eae3eaa9922927c90ee0c26",
    "6807b4269835d1fd1fae3eaa9822927c90ee0c26",
    "6807b4269835d1fdffa73eaa8722927c90ee0c26",
    "6807b4269835d1fdffa76eaa8622927c90ee0c26",
    "6807b4269835d1fdffa76e228722927c90ee0c26",
    "6807b4269835d1fdffa76e220636927c90ee0c26",
    "6807b4269835d1fdffa76e220136347c90ee0c26",
    "6807b4269835d1fdffa76e220036343c95ee0c26",
    "6807b4269835d1fdffa76e220336343c15c40c26",
    "6807b4269835d1fdffa76e220236343c15c45427",
    "6207b4269835d1fdffa76e220d36343c15c454c7",
    "625fb4269835d1fdffa76e220c36343c15c454c7",
    "625f7c249835d1fdffa76e220f36343c15c454c7",
    "625f7ca48e35d1fdffa76e220e36343c15c454c7",
    "625f7ca48e83d1fdffa76e220936343c15c454c7",
    "625f7ca48e8311f8ffa76e220836343c15c454c7",
    "625f7ca48e831178d1a76e220b36343c15c454c7",
    "625f7ca48e831178d1df6f220a36343c15c454c7",
    "625f7ca48e831178d1df8f293536343c15c454c7",
    "625f7ca48e831178d1df8f295436343c15c454c7",
    "625f7ca48e831178d1df8f29573e373c15c454c7",
    "625f7ca48e831178d1df8f29563eb72415c454c7",
    "625f7ca48e831178d1df8f29513eb724d3c454c7",
    "625f7ca48e831178d1df8f29503eb724d38452c7",
    "625f7ca48e831178d1df8f29533eb724d384d2f5",
    "fa5e7ca48e831178d1df8f29523eb724d384d2f5",
    "fabe70a48e831178d1df8f295d3eb724d384d2f5",
    "fabe70cc8e831178d1df8f295c3eb724d384d2f5",
    "fabe70ccc6801178d1df8f295f3eb724d384d2f5",
    "fabe70ccc6000b78d1df8f295e3eb724d384d2f5",
    "fabe70ccc6000baed1df8f29593eb724d384d2f5",
    "fabe70ccc6000bae11d98f29583eb724d384d2f5",
    "fabe70ccc6000bae1159b9295b3eb724d384d2f5",
    "fabe70ccc6000bae1159b9915b3eb724d384d2f5",
    "fabe70ccc6000bae1159b991a433b724d384d2f5",
    "fabe70ccc6000bae1159b991a533c724d384d2f5",
    "fabe70ccc6000bae1159b991a633c7acd084d2f5",
    "fabe70ccc6000bae1159b991a733c7ac5098d2f5",
    "fabe70ccc6000bae1159b991a033c7ac509834f5",
    "fdbe70ccc6000bae1159b991a133c7ac509834b5",
    "7d8470ccc6000bae1159b991a233c7ac509834b5",
    "7d84a8cdc6000bae1159b991a333c7ac509834b5",
    "7d84a82dc8000bae1159b991ac33c7ac509834b5",
    "7d84a82dc8780bae1159b991ad33c7ac509834b5",
    "7d84a82dc878c3ad1159b991ae33c7ac509834b5",
    "7d84a82dc878c32d0f59b991af33c7ac509834b5",
    "7d84a82dc878c32d0fafb991a833c7ac509834b5",
    "7d84a82dc878c32d0faf7996a933c7ac509834b5",
    "7d84a82dc878c32d0faf79169433c7ac509834b5",
    "7d84a82dc878c32d0faf791695cbc6ac509834b5",
    "7d84a82dc878c32d0faf79166acb26a3509834b5",
    "7d84a82dc878c32d0faf79166bcb26a3d09834b5",
    "7d84a82dc878c32d0faf791668cb26a3d09030b5",
    "7d84a82dc878c32d0faf791669cb26a3d090b095",
    "7b85a82dc878c32d0faf79166ecb26a3d090b095",
    "7bc5a02dc878c32d0faf79166fcb26a3d090b095",
    "7bc5206fc878c32d0faf79166ccb26a3d090b095",
    "7bc5206fd07ac32d0faf79166dcb26a3d090b095",
    "7bc5206fd09ad32d0faf791662cb26a3d090b095",
    "7bc5206fd09ad3a50faf791663cb26a3d090b095",
    "7bc5206fd09ad3a547ab791660cb26a3d090b095",
    "7bc5206fd09ad3a5472b5b1661cb26a3d090b095",
    "7bc5206fd09ad3a5472b5b0067cb26a3d090b095",
    "7bc5206fd09ad3a5472b5b00a6c326a3d090b095",
    "7bc5206fd09ad3a5472b5b00a54360a3d090b095",
    "7bc5206fd09ad3a5472b5b00a443609bd290b095",
    "7bc5206fd09ad3a5472b5b00bb43609b3281b095",
    "7bc5206fd09ad3a5472b5b00ba43609b32812095",
    "7fc5206fd09ad3a5472b5b00b943609b3281201d",
    "ffe1206fd09ad3a5472b5b00b843609b3281201d",
    "ffe1066ed09ad3a5472b5b00bf43609b3281201d",
    "ffe1062ed99ad3a5472b5b00be43609b3281201d",
    "ffe1062e59d0d3a5472b5b00bd43609b3281201d",
    "ffe1062e59d08ba7472b5b00bc43609b3281201d",
    "ffe1062e59d08b47552b5b00b343609b3281201d",
    "ffe1062e59d08b4755b35b00b243609b3281201d",
    "ffe1062e59d08b4755b39304b143609b3281201d",
    "ffe1062e59d08b4755b393849643609b3281201d",
    "ffe1062e59d08b4755b393849175619b3281201d",
    "ffe1062e59d08b4755b393849075a1923281201d",
    "ffe1062e59d08b4755b393849375a1127c81201d",
    "ffe1062e59d08b4755b393849275a1127cf9221d",
    "ffe1062e59d08b4755b39384ad75a1127cf9c20e",
    "5fe1062e59d08b4755b39384ac75a1127cf9c20e",
    "5fe9032e59d08b4755b39384af75a1127cf9c20e",
    "5fe9830659d08b4755b39384ae75a1127cf9c20e",
    "5fe983061fd18b4755b39384a975a1127cf9c20e",
    "5fe983061f91814755b39384a875a1127cf9c20e",
    "5fe983061f91011555b39384ab75a1127cf9c20e",
    "5fe983061f910115cdb19384aa75a1127cf9c20e",
    "5fe983061f910115cd518784a575a1127cf9c20e",
    "5fe983061f910115cd51872ca475a1127cf9c20e",
    "5fe983061f910115cd51872cef70a1127cf9c20e",
    "5fe983061f910115cd51872ceef08b127cf9c20e",
    "5fe983061f910115cd51872ce9f08b447df9c20e",
    "5fe983061f910115cd51872ce8f08b44bdf3c20e",
    "5fe983061f910115cd51872cebf08b44bd73940e",
    "5de983061f910115cd51872ceaf08b44bd7394b6",
    "bdfc83061f910115cd51872cf5f08b44bd7394b6",
    "bdfc33061f910115cd51872cf4f08b44bd7394b6",
    "bdfc338e1a910115cd51872cf7f08b44bd7394b6",
    "bdfc338e9abd0115cd51872cf6f08b44bd7394b6",
    "bdfc338e9abd6714cd51872cf1f08b44bd7394b6",
    "bdfc338e9abd6754c651872cf0f08b44bd7394b6",
    "bdfc338e9abd6754460b872cf3f08b44bd7394b6",
    "bdfc338e9abd6754460b5f2ef2f08b44bd7394b6",
    "bdfc338e9abd6754460b5fceebf08b44bd7394b6",
    "bdfc338e9abd6754460b5fceea488b44bd7394b6",
    "bdfc338e9abd6754460b5fcee9484341bd7394b6",
    "bdfc338e9abd6754460b5fcee84843c1937394b6",
    "bdfc338e9abd6754460b5fceef4843c1930595b6",
    "bdfc338e9abd6754460b5fceee4843c1930555bd",
    "e3fc338e9abd6754460b5fceed4843c19305553d",
    "e304318e9abd6754460b5fceec4843c19305553d",
    "e304d1999abd6754460b5fce934843c19305553d",
    "e304d1995abd6754460b5fce924843c19305553d",
    "e304d1995ab56154460b5fce914843c19305553d",
    "e304d1995ab5e164460b5fce904843c19305553d",
    "e304d1995ab5e164c00a5fce974843c19305553d",
    "e304d1995ab5e164c04a53ce964843c19305553d",
    "e304d1995ab5e164c04ad3ac954843c19305553d",
    "e304d1995ab5e164c04ad3ac8c4b43c19305553d",
    "e304d1995ab5e164c04ad3ac83ab5bc19305553d",
];

#[cfg(feature = "quickxorhash")]
fn quickxorhash_check(digest: Digest, expected: &str, context: &str) {
    assert_eq!(digest.algorithm(), Algorithm::QuickXorHash, "{context}");
    assert_eq!(digest.as_bytes().len(), 20, "{context}");
    assert_eq!(digest.as_bytes(), decode_hex(expected), "{context}");
    assert_eq!(digest.to_hex(), expected, "{context}");
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_named_values() {
    // From the project's transcription of the C# reference; the empty input
    // and the one- to three-byte layout match rclone's table.
    for (input, expected) in [
        (&b""[..], "0000000000000000000000000000000000000000"),
        (b"a", "6100000000000000000000000100000000000000"),
        (b"abc", "6110c31800000000000000000300000000000000"),
        (b"hello", "6828031bd8f00600000000000500000000000000"),
        (b"123456789", "3190c10c6850031bdc0007390900000000000000"),
        (
            b"The quick brown fox jumps over the lazy dog",
            "6cc4a56f2b26c492fa4bbe57c1f31c4193a972be",
        ),
    ] {
        quickxorhash_check(
            hash_bytes(Algorithm::QuickXorHash, input).unwrap(),
            expected,
            &format!("input {input:?}"),
        );
    }
    quickxorhash_check(
        Hasher::new(Algorithm::QuickXorHash).finalize(),
        "0000000000000000000000000000000000000000",
        "no update",
    );
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_vectors_cover_all_two_way_splits_and_byte_updates() {
    for (len, expected) in QUICKXORHASH_ASCENDING.iter().enumerate() {
        let input = common::pattern(len);
        quickxorhash_check(
            hash_bytes(Algorithm::QuickXorHash, &input).unwrap(),
            expected,
            &format!("length {len}, one-shot"),
        );
        for split in 0..=len {
            let mut state = Hasher::new(Algorithm::QuickXorHash);
            state.update(&input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&input[split..]).unwrap();
            quickxorhash_check(
                state.finalize(),
                expected,
                &format!("length {len}, split {split}"),
            );
        }
        let mut state = Hasher::new(Algorithm::QuickXorHash);
        for byte in input.chunks(1) {
            state.update(byte).unwrap();
        }
        quickxorhash_check(
            state.finalize(),
            expected,
            &format!("length {len}, one-byte updates"),
        );
    }
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_period_edges_and_three_way_splits() {
    // Around one and two 160-byte periods, where the bit positions repeat,
    // split in three at every pair of edge offsets. From the project's
    // transcription of the C# reference.
    let input = common::pattern(321);
    for (len, expected) in [
        (159, "ffe1062e59d08b4755b393849275a1127cf9221d"),
        (160, "ffe1062e59d08b4755b39384ad75a1127cf9c20e"),
        (161, "5fe1062e59d08b4755b39384ac75a1127cf9c20e"),
        (320, "fe519b75f41aae0224da60b24c8037a4826d2e02"),
        (321, "bb519b75f41aae0224da60b24d8037a4826d2e02"),
    ] {
        let points = [0, 1, 14, 15, 159, 160, 161, 319, 320]
            .into_iter()
            .filter(|&point| point <= len)
            .collect::<Vec<_>>();
        for &first in &points {
            for &second in points.iter().filter(|&&point| point >= first) {
                let mut state = Hasher::new(Algorithm::QuickXorHash);
                state.update(&input[..first]).unwrap();
                state.update(&input[first..second]).unwrap();
                state.update(&input[second..len]).unwrap();
                quickxorhash_check(
                    state.finalize(),
                    expected,
                    &format!("length {len}, splits {first} and {second}"),
                );
            }
        }
    }
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_large_input_splits_chunks_and_readers() {
    // From the project's transcription of the C# reference.
    let input = common::pattern(65_600);
    let expected = "85a55a7f8daa71051b4af2b0cf6d6e489dcc3bfe";
    quickxorhash_check(
        hash_bytes(Algorithm::QuickXorHash, &input).unwrap(),
        expected,
        "one update",
    );
    // 32768 is the size of the stack buffer `hash_reader` starts with.
    for split in [1, 159, 160, 161, 32767, 32768, 32769, 65535, 65536, 65599] {
        let mut state = Hasher::new(Algorithm::QuickXorHash);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        quickxorhash_check(state.finalize(), expected, &format!("split {split}"));
    }
    for size in [3, 5, 16, 37, 159, 160, 161, 320] {
        let mut state = Hasher::new(Algorithm::QuickXorHash);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        quickxorhash_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    let reader = ShortReader {
        remaining: &input,
        interrupts: 2,
    };
    quickxorhash_check(
        hash_reader(Algorithm::QuickXorHash, reader).unwrap(),
        expected,
        "short reader",
    );
    // There is no parallel path: with threads it is `digest_reader`.
    assert!(!Algorithm::QuickXorHash.supports_parallel());
    quickxorhash_check(
        Hasher::new(Algorithm::QuickXorHash)
            .digest_reader_parallel(&input[..], 8)
            .unwrap(),
        expected,
        "digest_reader_parallel",
    );
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_multi_megabyte_input() {
    // From the 160-bit integer formulation of the project's reference script.
    let input = common::pattern(4_194_319);
    let expected = "b28787349a0aabb323fc8f7047606bd37c23c40c";
    quickxorhash_check(
        hash_bytes(Algorithm::QuickXorHash, &input).unwrap(),
        expected,
        "one update",
    );
    for size in [7, 4099, 65_536] {
        let mut state = Hasher::new(Algorithm::QuickXorHash);
        for chunk in input.chunks(size) {
            state.update(chunk).unwrap();
        }
        quickxorhash_check(state.finalize(), expected, &format!("{size}-byte chunks"));
    }
    // 6,250 copies of each phase cancel, leaving only the length 0x0f4240.
    quickxorhash_check(
        hash_bytes(Algorithm::QuickXorHash, &vec![b'a'; 1_000_000]).unwrap(),
        "00000000000000000000000040420f0000000000",
        "one million 'a'",
    );
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(Algorithm::QuickXorHash.name(), "quickxorhash");
    assert!(Algorithm::QuickXorHash.parameters().is_empty());
    assert!(!Algorithm::QuickXorHash.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(20),
    ] {
        let Err(error) = Hasher::with_params(Algorithm::QuickXorHash, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), Algorithm::QuickXorHash);
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(Algorithm::QuickXorHash, &hasher::Params::new(), &execution)
            .unwrap();
    state.update(b"abc").unwrap();
    quickxorhash_check(
        state.finalize(),
        "6110c31800000000000000000300000000000000",
        "with simd",
    );
}

#[cfg(feature = "quickxorhash")]
#[test]
fn quickxorhash_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(Algorithm::QuickXorHash, &hasher::Params::new());
}

// KT128 (RFC 9861 section 3.2, empty customization string). Expected values
// are from Bouncy Castle 1.80.2 `Kangaroo.KangarooTwelve` through
// `tests/vectors/kt128/Kt128Reference.java`, each equal to the output of the
// project-written `tests/vectors/kt128/kt128_reference.py`; both reproduce all
// 18 KT128 vectors of RFC 9861, and the values at 8,191 and 8,192 bytes and
// the empty message at 32 and 64 bytes are RFC 9861 vectors themselves. See
// `tests/vectors/kt128/cases.tsv`.

#[cfg(feature = "kt128")]
const KT128: Algorithm = Algorithm::Kt128;

/// KT128 at the default 32 bytes of pattern inputs around the chunk
/// boundaries (the input string S is one byte longer than the message, so a
/// message of 8,192 bytes is already a tree), and of `abc` and one million
/// `a` bytes.
#[cfg(feature = "kt128")]
const KT128_DEFAULT_LENGTH: [(&str, &str); 16] = [
    (
        "pattern-8190",
        "7ac81b5496133d564d35c6b5e66e2f95ea2ae8d775f60420abb0a15024d3d4f8",
    ),
    (
        "pattern-8191",
        "1b577636f723643e990cc7d6a659837436fd6a103626600eb8301cd1dbe553d6",
    ),
    (
        "pattern-8192",
        "48f256f6772f9edfb6a8b661ec92dc93b95ebd05a08a17b39ae3490870c926c3",
    ),
    (
        "pattern-8193",
        "bb66fe72eaea5179418d5295ee1344854d8ad7f3fa17efcb467ec152341284cf",
    ),
    (
        "pattern-16382",
        "273831dbeb5435b590f28bb3dadfcd3c5519d6e313f43f21feca24cc5084c2d3",
    ),
    (
        "pattern-16383",
        "e3ded52118ea64eaf04c7531c6ccb95e32924b7c2b87b2ce68ff2f2ee46e84ef",
    ),
    (
        "pattern-16384",
        "82778f7f7234c83352e76837b721fbdbb5270b88010d84fa5ab0b61ec8ce0956",
    ),
    (
        "pattern-16385",
        "5f8d2b943922b451842b4e82740d02369e2d5f9f33c5123509a53b955fe177b2",
    ),
    (
        "pattern-16386",
        "d72374c60ac9f0625a218aab1ba6a13908b74af105f873074e14ba02e1f69813",
    ),
    (
        "pattern-24575",
        "daacf62e434bdd126fbe9e61fae38d1429e9dddfaf8f999095585c3cbf366a4a",
    ),
    (
        "pattern-24576",
        "f4082a8fe7d1635aa042cd1da63bf235f91c231886c29896f9fe3818c60cd360",
    ),
    (
        "pattern-24577",
        "38cb940999aca742d69dd79298c6051c4e316bf2a7b866aca960a1fc85fad3f8",
    ),
    (
        "pattern-65536",
        "26fbd1ca564b32ec52f0b4d9a562039aa75eaa1de7498b07d3b9c6d9a3614706",
    ),
    (
        "pattern-1000000",
        "40a71d478e8cc49fe623fa6fb303296991d278315bb2b16579b544f1ae2a2de3",
    ),
    (
        "abc",
        "ab174f328c55a5510b0b209791bf8b60e801a7cfc2aa42042dcb8f547fbe3a7d",
    ),
    (
        "million-a",
        "cc94c13dfb5859e99c0ad29136b059ee146f8b7bbabc833d1bba252c3579a120",
    ),
];

/// The first 336 bytes (two 168-byte rate blocks) of KT128 of the empty
/// message; the first 64 are RFC 9861 vectors.
#[cfg(feature = "kt128")]
const KT128_EMPTY_336: &str = "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5\
    4269c056b8c82e48276038b6d292966cc07a3d4645272e31ff38508139eb0a71\
    0c08b9978b6df4186b2ceb05ed681cdbd44dab7b14c8bc597507d8d4810d604d\
    5e35f89e490b30df84cc316ad57ef2f0a5e0c03d281a50d7ca20d1bdb90524dc\
    5dc2a1cf144d143e9865e1b8edc8db4df7bc692c1c9ba1b553c976ee20458894\
    ef4d65008d96b89159c7baf61bdc50b732446bcbd7ea72a6a3256bae291c39f7\
    9d5cd55aba979d64b608f7f4991c1b3417d9d5cbe2b9dcf652dff89e2c3f3a2a\
    2277c25f273ad8bd5409a022fee601b7e8c95447f5a7ee4dc0e90326ef2e5d54\
    408e8027a75f7c3645e92a566b3e79698e7cfff226a1926abb035ddd2c136214\
    6d59615fff97b5f7f0cdbd811b74796ea2cb5195d6b9dc65264fdc4ac837f65f\
    a57ff64050515f2ef0455bf576877152";

/// The last 32 bytes of the 65,536-byte output of the empty message and of
/// the 8,192-byte pattern input (a tree).
#[cfg(feature = "kt128")]
const KT128_LONG_TAILS: [(&str, &str); 2] = [
    (
        "empty",
        "7efe9d9d38cb51632b809e6ab2306876d2b555815895afc868722aff50422c8e",
    ),
    (
        "pattern-8192",
        "b28a8cede30bc83cdaed749ddd0ad2298fce41acad6913d1e7ad12deef27057d",
    ),
];

/// The input a `KT128_DEFAULT_LENGTH` or `KT128_LONG_TAILS` name stands for.
#[cfg(feature = "kt128")]
fn kt128_input(name: &str) -> Vec<u8> {
    match name {
        "empty" => Vec::new(),
        "abc" => b"abc".to_vec(),
        "million-a" => vec![b'a'; 1_000_000],
        pattern => common::pattern(pattern["pattern-".len()..].parse().unwrap()),
    }
}

#[cfg(feature = "kt128")]
fn kt128_hasher(output_length: usize) -> Hasher {
    Hasher::with_params(KT128, &hasher::Params::new().output_length(output_length)).unwrap()
}

#[cfg(feature = "kt128")]
#[test]
fn kt128_empty_input_at_many_output_lengths() {
    let first = common::decode_hex(KT128_EMPTY_336);
    for length in [1, 16, 32, 64, 167, 168, 169, 335, 336] {
        let digest = kt128_hasher(length).finalize();
        common::check_digest(digest, KT128, &first[..length], &format!("{length} bytes"));
    }
    for (name, tail) in KT128_LONG_TAILS {
        let mut state = kt128_hasher(65_536);
        state.update(&kt128_input(name)).unwrap();
        let digest = state.finalize();
        let bytes = digest.as_bytes();
        assert_eq!(bytes.len(), 65_536);
        assert_eq!(
            bytes[65_536 - 32..],
            common::decode_hex(tail)[..],
            "{name}, last 32 of 65,536 bytes"
        );
    }
}

#[cfg(feature = "kt128")]
#[test]
fn kt128_default_length_is_32_bytes() {
    let first = common::decode_hex(KT128_EMPTY_336);
    for digest in [
        Hasher::new(KT128).finalize(),
        Hasher::with_params(KT128, &hasher::Params::new())
            .unwrap()
            .finalize(),
        hash_bytes(KT128, b"").unwrap(),
        hasher::hash_reader(KT128, std::io::empty()).unwrap(),
    ] {
        common::check_digest(digest, KT128, &first[..32], "default length");
    }
    assert_eq!(kt128_hasher(32).finalize(), Hasher::new(KT128).finalize());
}

/// Every named value with one update, a split at half the length and chunks
/// that do and do not divide the 8,192-byte chunk, and the inputs up to 8,193
/// bytes split in two every 97 bytes, in the last 4 bytes and around the
/// chunk edge.
#[cfg(feature = "kt128")]
#[test]
fn kt128_reference_vectors_with_splits_and_byte_updates() {
    for (name, expected) in KT128_DEFAULT_LENGTH {
        let input = kt128_input(name);
        let expected = common::decode_hex(expected);
        let chunks: &[usize] = if input.len() > 100_000 {
            &[8192, 65_536]
        } else {
            &[1, 167, 168, 4096, 8191, 8192, 8193]
        };
        common::check_message(KT128, &input, &expected, chunks, name);
        if input.len() <= 8193 {
            let splits = (0..=input.len())
                .step_by(97)
                .chain(input.len().saturating_sub(3)..=input.len())
                .chain([8190, 8191, 8192].into_iter().filter(|&s| s <= input.len()));
            for split in splits {
                let mut state = Hasher::new(KT128);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(
                    state.finalize().as_bytes(),
                    expected,
                    "{name}, split {split}"
                );
            }
        }
    }
}

/// For the same input, every output is a prefix of every longer one, for a
/// single node and for a tree.
#[cfg(feature = "kt128")]
#[test]
fn kt128_shorter_output_is_a_prefix_of_a_longer_one() {
    for input in [&b""[..], b"abc", &common::pattern(8192)] {
        let mut longest = kt128_hasher(2000);
        longest.update(input).unwrap();
        let longest = longest.finalize();
        for length in (1..=400).chain([1007, 1008, 1009, 1999]) {
            let mut state = kt128_hasher(length);
            for chunk in input.chunks(1000) {
                state.update(chunk).unwrap();
            }
            assert_eq!(
                state.finalize().as_bytes(),
                &longest.as_bytes()[..length],
                "input of {} bytes, {length} bytes",
                input.len()
            );
        }
    }
}

#[cfg(feature = "kt128")]
#[test]
fn kt128_accepts_exactly_the_output_length() {
    assert_eq!(KT128.parameters(), [hasher::Parameter::OutputLength]);
    assert_eq!(KT128.name(), "kt128");
    assert!(!KT128.supports_parallel());
    assert!(!KT128.accelerated());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
    ] {
        let error = Hasher::with_params(KT128, &params).err().unwrap();
        assert_eq!(error.algorithm(), KT128);
        let parameter = error.parameter();
        assert_eq!(
            error,
            hasher::ParamError::Unsupported {
                algorithm: KT128,
                parameter
            }
        );
        assert_eq!(
            error.to_string(),
            format!("kt128 does not support the {} parameter", parameter.name())
        );
    }
    // A request for the accelerated back ends runs the portable code.
    let execution = hasher::Execution::new().simd(true);
    let state = Hasher::with_execution(KT128, &hasher::Params::new(), &execution).unwrap();
    assert_eq!(state.finalize(), Hasher::new(KT128).finalize());
}

#[cfg(feature = "kt128")]
#[test]
fn kt128_rejects_output_lengths_out_of_range() {
    for length in [0, 65_537, 1 << 20, usize::MAX] {
        let params = hasher::Params::new().output_length(length);
        let error = Hasher::with_params(KT128, &params)
            .err()
            .unwrap_or_else(|| panic!("an output length of {length} was accepted"));
        assert_eq!(error.algorithm(), KT128);
        assert_eq!(error.parameter(), hasher::Parameter::OutputLength);
        assert_eq!(
            error,
            hasher::ParamError::InvalidOutputLength {
                algorithm: KT128,
                min: 1,
                max: 65_536,
                actual: length
            }
        );
        assert_eq!(
            error.to_string(),
            format!("kt128 takes an output length of 1 to 65536 bytes, not {length}")
        );
    }
    for length in [1, 2, 65_535, 65_536] {
        let digest = kt128_hasher(length).finalize();
        assert_eq!(digest.as_bytes().len(), length);
    }
}

/// KT128 is not SHAKE128: the permutation has 12 rounds instead of 24, the
/// domain byte differs and the input carries the customization length.
#[cfg(all(feature = "kt128", feature = "shake128"))]
#[test]
fn kt128_differs_from_shake128() {
    for input in [
        &b""[..],
        b"abc",
        &common::pattern(168),
        &common::pattern(8192),
    ] {
        for length in [1, 32, 64, 200] {
            let mut kt128 = kt128_hasher(length);
            kt128.update(input).unwrap();
            let mut shake128 = shake128_hasher(length);
            shake128.update(input).unwrap();
            assert_ne!(
                kt128.finalize().as_bytes(),
                shake128.finalize().as_bytes(),
                "input of {} bytes, {length} bytes",
                input.len()
            );
        }
    }
}

#[cfg(feature = "kt128")]
#[test]
fn kt128_reader_crosses_the_stack_and_heap_buffer_edges() {
    for params in [
        hasher::Params::new(),
        hasher::Params::new().output_length(1),
        hasher::Params::new().output_length(400),
    ] {
        common::check_reader_boundaries(KT128, &params);
    }
}

// Streebog-256 (GOST R 34.11-2012, RFC 6986). Digests are lowest byte first,
// the RFC's printed values reversed. Expected values are from Bouncy Castle
// 1.80.2 `GOST3411_2012_256Digest`, each equal to the project-written
// `tests/vectors/streebog-256/streebog_reference.py`; M1 and M2 are the RFC
// 6986 section 10 examples. See `tests/vectors/streebog-256/cases.tsv`.

#[cfg(feature = "streebog-256")]
const STREEBOG_256: Algorithm = Algorithm::Streebog256;

#[cfg(feature = "streebog-256")]
const STREEBOG_256_VECTORS: [(&str, &str); 13] = [
    (
        "empty",
        "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb",
    ),
    (
        "m1",
        "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500",
    ),
    (
        "m2",
        "9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50",
    ),
    (
        "abc",
        "4e2919cf137ed41ec4fb6270c61826cc4fffb660341e0af3688cd0626d23b481",
    ),
    (
        "million-a",
        "841af1a0b2f92a800fb1b7e4aabc8e48763153c448a0fc57c90ba830e130f152",
    ),
    (
        "pattern-63",
        "937c66cf8c151d92d5acac335d951073c69711727172443c93aba97071b8f48b",
    ),
    (
        "pattern-64",
        "1bce2366e4aecd63c75f972bfc6a514e03e2125920bea5b59cbd8ce0be56b8f3",
    ),
    (
        "pattern-65",
        "3ce0351669ec6743d326120c67e27043eb7742a874c61a933c4d8970364cb97c",
    ),
    (
        "pattern-127",
        "50e9dccd71eb50caffa51963c24d8c74d8e0e86cbf653480f3301d9ca523653e",
    ),
    (
        "pattern-128",
        "927285165104e5587233772ce496d96bf108c942f4399986a6bc8e908e9622a4",
    ),
    (
        "pattern-129",
        "7373f7d09afe51640d2dfdb9a2d8bd293455340c35f252906503170eb3e6a37d",
    ),
    (
        "pattern-1000000",
        "a19d84b5e4e419f4e320c1b175ca8c34ceb2be7e63529762881d0f06ea5a6ccc",
    ),
    (
        "ff-64",
        "964a5ab60286f106288743e2fe1a422d160898ca1bd535e831aa500cfe34d7e8",
    ),
];

/// The input a `STREEBOG_256_VECTORS` name stands for.
#[cfg(feature = "streebog-256")]
fn streebog_256_input(name: &str) -> Vec<u8> {
    match name {
        "empty" => Vec::new(),
        "m1" => b"012345678901234567890123456789012345678901234567890123456789012".to_vec(),
        // RFC 6986 section 10.2, its printed hexadecimal read lowest byte first.
        "m2" => {
            let mut bytes = common::decode_hex(
                "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2\
                 f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202c\
                 e8f0f2e5e220e5d1",
            );
            bytes.reverse();
            bytes
        }
        "abc" => b"abc".to_vec(),
        "million-a" => vec![b'a'; 1_000_000],
        "ff-64" => vec![0xff; 64],
        pattern => common::pattern(pattern["pattern-".len()..].parse().unwrap()),
    }
}

#[cfg(feature = "streebog-256")]
#[test]
fn streebog_256_vectors_with_splits_and_byte_updates() {
    for (name, expected) in STREEBOG_256_VECTORS {
        let input = streebog_256_input(name);
        let expected = common::decode_hex(expected);
        let chunks: &[usize] = if input.len() > 10_000 {
            &[64, 4096, 65_537]
        } else {
            &[1, 63, 64, 65]
        };
        common::check_message(STREEBOG_256, &input, &expected, chunks, name);
        if input.len() <= 129 {
            for split in 0..=input.len() {
                let mut state = Hasher::new(STREEBOG_256);
                state.update(&input[..split]).unwrap();
                state.update(&input[split..]).unwrap();
                assert_eq!(
                    state.finalize().as_bytes(),
                    expected,
                    "{name}, split {split}"
                );
            }
        }
    }
}

/// The RFC 6986 values as the RFC prints them, most significant byte first,
/// are the reverse of Hasher's output.
#[cfg(feature = "streebog-256")]
#[test]
fn streebog_256_output_is_the_rfc_value_reversed() {
    for (name, rfc) in [
        (
            "m1",
            "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
        ),
        (
            "m2",
            "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
        ),
    ] {
        let mut expected = common::decode_hex(rfc);
        expected.reverse();
        let digest = hash_bytes(STREEBOG_256, &streebog_256_input(name)).unwrap();
        assert_eq!(digest.as_bytes(), expected, "{name}");
    }
}

#[cfg(feature = "streebog-256")]
#[test]
fn streebog_256_takes_no_parameter_and_has_no_back_end() {
    assert_eq!(STREEBOG_256.name(), "streebog-256");
    assert!(STREEBOG_256.parameters().is_empty());
    assert!(!STREEBOG_256.accelerated());
    assert!(!STREEBOG_256.supports_parallel());
    for params in [
        hasher::Params::new().seed(0),
        hasher::Params::new().key(&[0; 16]),
        hasher::Params::new().output_length(32),
    ] {
        let Err(error) = Hasher::with_params(STREEBOG_256, &params) else {
            panic!("{params:?} accepted");
        };
        assert!(
            matches!(error, hasher::ParamError::Unsupported { .. }),
            "{error:?}"
        );
        assert_eq!(error.algorithm(), STREEBOG_256);
    }
    let execution = hasher::Execution::new().simd(true);
    let mut state =
        Hasher::with_execution(STREEBOG_256, &hasher::Params::new(), &execution).unwrap();
    state.update(b"abc").unwrap();
    assert_eq!(
        state.finalize().to_hex(),
        "4e2919cf137ed41ec4fb6270c61826cc4fffb660341e0af3688cd0626d23b481"
    );
}

/// N and EPSILON are defined modulo 2^512: `update` never fails.
#[cfg(feature = "streebog-256")]
#[test]
fn streebog_256_update_never_fails() {
    let mut state = Hasher::new(STREEBOG_256);
    let block = [0x5a; 4096];
    for _ in 0..64 {
        state.update(&block).unwrap();
        state.update(&[]).unwrap();
    }
    assert_eq!(
        state.finalize(),
        hash_bytes(STREEBOG_256, &vec![0x5a; 4096 * 64]).unwrap()
    );
}

#[cfg(feature = "streebog-256")]
#[test]
fn streebog_256_reader_crosses_the_stack_and_heap_buffer_edges() {
    common::check_reader_boundaries(STREEBOG_256, &hasher::Params::new());
}
