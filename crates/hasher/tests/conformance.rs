use hasher::{hash_bytes, hash_reader, Algorithm, Digest, Hasher};
use std::io::{self, Read};

const CASES: &str = include_str!("../../../tests/vectors/sha256/cases.tsv");
const SHA256: Algorithm = Algorithm::Sha256;
const SHA512: Algorithm = Algorithm::Sha512;
const MD5: Algorithm = Algorithm::Md5;
const SHA1: Algorithm = Algorithm::Sha1;

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

struct Vector<'a> {
    name: &'a str,
    input: Vec<u8>,
    hex: &'a str,
    source: &'a str,
}

impl Vector<'_> {
    fn check(&self, digest: Digest, mode: impl std::fmt::Display) {
        let context = format!("{} ({}) via {mode}", self.name, self.source);
        assert_eq!(digest.algorithm(), SHA256, "{context}");
        assert_eq!(digest.as_bytes().len(), 32, "{context}");
        assert_eq!(digest.as_bytes(), decode_hex(self.hex), "{context}");
        assert_eq!(digest.to_hex(), self.hex, "{context}");
    }
}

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

struct ShortReader<'a> {
    remaining: &'a [u8],
    interrupts: usize,
}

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
    }
}

#[test]
fn sha256_vectors_cover_all_two_way_splits_of_short_messages() {
    for case in vectors().filter(|case| case.input.len() <= 256) {
        for split in 0..=case.input.len() {
            let mut state = Hasher::new(SHA256);
            state.update(&case.input[..split]).unwrap();
            state.update(&[]).unwrap();
            state.update(&case.input[split..]).unwrap();
            case.check(state.finalize(), format_args!("split at {split}"));
        }
    }
}

#[test]
fn sha256_vectors_cover_byte_updates_and_seeded_partitions() {
    for case in vectors() {
        let mut state = Hasher::new(SHA256);
        for byte in case.input.chunks(1) {
            state.update(byte).unwrap();
        }
        case.check(state.finalize(), "one-byte updates");

        for seed in [1u32, 0xabcdef01, 0x12345678] {
            let mut stream = seed;
            let mut state = Hasher::new(SHA256);
            let mut offsets = vec![0];
            while let Some(&start) = offsets.last().filter(|&&start| start < case.input.len()) {
                stream = stream.wrapping_mul(1664525).wrapping_add(1013904223);
                let end = (start + 1 + ((stream >> 16) as usize % 113)).min(case.input.len());
                state.update(&case.input[start..end]).unwrap();
                offsets.push(end);
            }
            case.check(
                state.finalize(),
                format_args!("seed {seed:#x}, splits {offsets:?}"),
            );
        }
    }
}

struct Fault;

impl Read for Fault {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scripted failure",
        ))
    }
}

#[test]
fn sha256_reader_preserves_io_errors_before_or_during_input() {
    for prefix in [&b""[..], &b"already hashed"[..]] {
        let error = hash_reader(SHA256, prefix.chain(Fault)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "scripted failure");
    }
}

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
        let mut state = Hasher::new(SHA512);
        for chunk in input.chunks(37) {
            state.update(chunk).unwrap();
        }
        let ours = state.finalize().to_hex();
        let expected = hash_bytes(SHA512, &input).unwrap().to_hex();
        assert_eq!(ours, expected, "length {len}");
    }
    let mut state = Hasher::new(SHA512);
    state.update(vectors[2].0).unwrap();
    assert_eq!(state.finalize().to_hex(), "91452c161291f3c0d68ed9a97d8193dcd8c078ea9f57c9d30f439e8371be1d6f70450b35b96fe798d48ca1803f688dfd97e13c50e95bd5a25c893ae30333c53f");
}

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
        let expected = std::process::Command::new("md5")
            .arg("-q")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map(|mut child| {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(&input).unwrap();
                child.wait_with_output().unwrap()
            });
        if let Ok(output) = expected {
            assert_eq!(result, String::from_utf8(output.stdout).unwrap().trim());
        }
    }
}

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
        for split in 0..=input.len() {
            let mut h = Hasher::new(SHA1);
            h.update(&input[..split]).unwrap();
            h.update(&input[split..]).unwrap();
            assert_eq!(h.finalize().to_hex(), *expected);
        }
    }
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        hash_bytes(SHA1, &million).unwrap().to_hex(),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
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
    }
}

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
        for split in 0..=input.len() {
            let mut state = Hasher::new(Algorithm::Crc32);
            state.update(&input[..split]).unwrap();
            state.update(&input[split..]).unwrap();
            assert_eq!(state.finalize().to_hex(), *expected);
        }
    }
    let input = (0..32769).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let expected = hash_bytes(Algorithm::Crc32, &input).unwrap();
    for split in [1, 54, 55, 56, 57, 63, 64, 65, 127, 128, 129, 32767, 32768] {
        let mut state = Hasher::new(Algorithm::Crc32);
        state.update(&input[..split]).unwrap();
        state.update(&input[split..]).unwrap();
        assert_eq!(state.finalize(), expected, "split {split}");
    }
}
