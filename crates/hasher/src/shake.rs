//! SHAKE128 and SHAKE256 as specified by NIST FIPS 202 section 6.2: the
//! extendable-output functions SHAKE128(M, d) = KECCAK[256](M || 1111, d) and
//! SHAKE256(M, d) = KECCAK[512](M || 1111, d), whose output can be any length.
//! Hasher takes byte-aligned messages and whole-byte output lengths. See the
//! implementation guides at repository paths `docs/shake128.md` and
//! `docs/shake256.md`.

use crate::keccak::Sponge;

/// The suffix `1111` of SHAKE128(M, d) and SHAKE256(M, d), followed by the
/// first bit of pad10*1, packed least significant bit first.
const SUFFIX: u8 = 0x1f;

/// The SHAKE256 rate r = 1600 - c with capacity c = 512 bits, in bytes.
#[cfg(feature = "shake256")]
const RATE_256: usize = 136;

/// The SHAKE256 output length in bytes when none is set: 512 bits, twice the
/// 256-bit security strength, so the default output has the full collision
/// resistance of the function.
#[cfg(feature = "shake256")]
pub(crate) const DEFAULT_OUTPUT_LEN_256: usize = 64;

/// The SHAKE256 output lengths in bytes that `Hasher::with_params` accepts,
/// inclusive. The digest is held in memory, so the cap keeps a mistyped
/// length from allocating gigabytes.
#[cfg(feature = "shake256")]
pub(crate) const OUTPUT_LENS_256: (usize, usize) = (1, 65_536);

/// The SHAKE128 rate r = 1600 - c with capacity c = 256 bits, in bytes.
#[cfg(feature = "shake128")]
const RATE_128: usize = 168;

/// The SHAKE128 output length in bytes when none is set: 256 bits, twice the
/// 128-bit security strength, so the default output has the full collision
/// resistance of the function.
#[cfg(feature = "shake128")]
pub(crate) const DEFAULT_OUTPUT_LEN_128: usize = 32;

/// The SHAKE128 output lengths in bytes that `Hasher::with_params` accepts,
/// inclusive, with the same cap as SHAKE256.
#[cfg(feature = "shake128")]
pub(crate) const OUTPUT_LENS_128: (usize, usize) = (1, 65_536);

/// SHAKE256: the sponge with a 136-byte rate.
#[cfg(feature = "shake256")]
pub(crate) type Shake256 = Shake<RATE_256>;

/// SHAKE128: the sponge with a 168-byte rate.
#[cfg(feature = "shake128")]
pub(crate) type Shake128 = Shake<RATE_128>;

/// A SHAKE state with rate `RATE` bytes and the SHAKE domain suffix. The two
/// functions differ only in the rate, and in the defaults and limits that
/// `lib.rs` applies before calling `new`.
pub(crate) struct Shake<const RATE: usize> {
    sponge: Sponge<RATE, SUFFIX>,
    /// The output length in bytes, at most 65,536, which fits a `u32` and
    /// keeps the state small.
    output_len: u32,
}

impl<const RATE: usize> Shake<RATE> {
    /// A state that produces `output_len` bytes, which the caller has checked
    /// against the function's accepted output lengths.
    pub(crate) fn new(output_len: usize) -> Self {
        debug_assert!(output_len > 0);
        Self {
            sponge: Sponge::new(),
            output_len: u32::try_from(output_len).expect("output length checked by the caller"),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    /// The first `output_len` bytes of the output, squeezed block by block.
    pub(crate) fn finalize(self) -> Vec<u8> {
        let mut out = vec![0; self.output_len as usize];
        self.sponge.squeeze(&mut out);
        out
    }
}
