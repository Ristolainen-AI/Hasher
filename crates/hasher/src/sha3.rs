//! SHA3-256, SHA3-512, SHA3-384 and SHA3-224 as specified by NIST FIPS 202
//! section 6.1: Keccak[c] with the SHA-3 domain suffix `01` and a d-bit
//! output, where the capacity c is twice d. See the implementation guides at
//! repository paths `docs/sha3-256.md`, `docs/sha3-512.md`, `docs/sha3-384.md`
//! and `docs/sha3-224.md`.

use crate::keccak::Sponge;

/// The suffix `01` of SHA3-d(M) = KECCAK[2d](M || 01, d), followed by the
/// first bit of pad10*1, packed least significant bit first.
const SUFFIX: u8 = 0x06;

/// The SHA3-256 rate r = 1600 - c with capacity c = 512 bits, in bytes.
#[cfg(feature = "sha3-256")]
const RATE_256: usize = 136;

/// The SHA3-512 rate r = 1600 - c with capacity c = 1024 bits, in bytes.
#[cfg(feature = "sha3-512")]
const RATE_512: usize = 72;

/// The SHA3-384 rate r = 1600 - c with capacity c = 768 bits, in bytes.
#[cfg(feature = "sha3-384")]
const RATE_384: usize = 104;

/// The SHA3-224 rate r = 1600 - c with capacity c = 448 bits, in bytes.
#[cfg(feature = "sha3-224")]
const RATE_224: usize = 144;

#[cfg(feature = "sha3-256")]
pub(crate) struct Sha3_256 {
    sponge: Sponge<RATE_256, SUFFIX>,
}

#[cfg(feature = "sha3-256")]
impl Sha3_256 {
    pub(crate) fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    pub(crate) fn finalize(self) -> [u8; 32] {
        self.sponge.finalize()
    }
}

#[cfg(feature = "sha3-512")]
pub(crate) struct Sha3_512 {
    sponge: Sponge<RATE_512, SUFFIX>,
}

#[cfg(feature = "sha3-512")]
impl Sha3_512 {
    pub(crate) fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    /// The 64-byte output fits inside one 72-byte rate block, so one squeeze suffices.
    pub(crate) fn finalize(self) -> [u8; 64] {
        self.sponge.finalize()
    }
}

#[cfg(feature = "sha3-384")]
pub(crate) struct Sha3_384 {
    sponge: Sponge<RATE_384, SUFFIX>,
}

#[cfg(feature = "sha3-384")]
impl Sha3_384 {
    pub(crate) fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    /// The 48-byte output fits inside one 104-byte rate block, so one squeeze suffices.
    pub(crate) fn finalize(self) -> [u8; 48] {
        self.sponge.finalize()
    }
}

#[cfg(feature = "sha3-224")]
pub(crate) struct Sha3_224 {
    sponge: Sponge<RATE_224, SUFFIX>,
}

#[cfg(feature = "sha3-224")]
impl Sha3_224 {
    pub(crate) fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    /// The 28-byte output fits inside one 144-byte rate block, so one squeeze suffices.
    pub(crate) fn finalize(self) -> [u8; 28] {
        self.sponge.finalize()
    }
}
