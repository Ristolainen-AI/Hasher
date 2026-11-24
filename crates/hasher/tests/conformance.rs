use hasher::{hash_bytes, hash_reader, Algorithm, Digest, Hasher};
use std::io::{self, Read};

const CASES: &str = include_str!("../../../tests/vectors/sha256/cases.tsv");
const SHA256: Algorithm = Algorithm::Sha256;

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
