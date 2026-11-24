//! Byte-oriented streaming hashes with implementations written in Rust.
#![forbid(unsafe_code)]

use std::{fmt, io};

mod crc32;
mod md5;
mod sha1;
mod sha256;
mod sha512;

/// Algorithms supported by this version of Hasher.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Algorithm {
    #[default]
    Sha256,
    Sha512,
    Md5,
    Sha1,
    Crc32,
}

/// The input exceeds the algorithm's maximum message length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputTooLong;

impl fmt::Display for InputTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("input exceeds the algorithm's message length limit")
    }
}

impl std::error::Error for InputTooLong {}

/// The final digest and the algorithm that produced it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Digest {
    algorithm: Algorithm,
    bytes: Vec<u8>,
}

impl Digest {
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Incremental hash state. Create one instance per input.
pub struct Hasher {
    state: State,
}

enum State {
    Sha256(sha256::Sha256),
    Sha512(sha512::Sha512),
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Crc32(crc32::Crc32),
}

impl Hasher {
    pub fn new(algorithm: Algorithm) -> Self {
        let state = match algorithm {
            Algorithm::Sha256 => State::Sha256(sha256::Sha256::new()),
            Algorithm::Sha512 => State::Sha512(sha512::Sha512::new()),
            Algorithm::Md5 => State::Md5(md5::Md5::new()),
            Algorithm::Sha1 => State::Sha1(sha1::Sha1::new()),
            Algorithm::Crc32 => State::Crc32(crc32::Crc32::new()),
        };
        Self { state }
    }

    /// Append bytes in message order. A rejected update leaves the state unchanged.
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), InputTooLong> {
        match &mut self.state {
            State::Sha256(state) => state.update(bytes),
            State::Sha512(state) => state.update(bytes),
            State::Md5(state) => state.update(bytes),
            State::Sha1(state) => state.update(bytes),
            State::Crc32(state) => {
                state.update(bytes);
                Ok(())
            }
        }
    }

    /// Consume the state and produce the digest.
    pub fn finalize(self) -> Digest {
        match self.state {
            State::Sha256(state) => Digest {
                algorithm: Algorithm::Sha256,
                bytes: state.finalize().to_vec(),
            },
            State::Sha512(state) => Digest {
                algorithm: Algorithm::Sha512,
                bytes: state.finalize().to_vec(),
            },
            State::Md5(state) => Digest {
                algorithm: Algorithm::Md5,
                bytes: state.finalize().to_vec(),
            },
            State::Sha1(state) => Digest {
                algorithm: Algorithm::Sha1,
                bytes: state.finalize().to_vec(),
            },
            State::Crc32(state) => Digest {
                algorithm: Algorithm::Crc32,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
        }
    }
}

/// Hash an entire byte slice.
pub fn hash_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Digest, InputTooLong> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(bytes)?;
    Ok(hasher.finalize())
}

/// Hash a stream through EOF, retrying interrupted reads.
/// A length overflow becomes an `InvalidData` error.
pub fn hash_reader(algorithm: Algorithm, mut reader: impl io::Read) -> io::Result<Digest> {
    let mut hasher = Hasher::new(algorithm);
    let mut buffer = [0; 32 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finalize()),
            Ok(count) => hasher
                .update(&buffer[..count])
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
