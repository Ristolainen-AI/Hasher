//! MurmurHash3 as Austin Appleby's public-domain reference implementation
//! defines it: `MurmurHash3.cpp` in the SMHasher repository, function
//! `MurmurHash3_x86_32` and `MurmurHash3_x64_128`. There is no other
//! specification; the constants, rotations and finalisers below are those of
//! that file.
//! See the implementation guides at repository paths `docs/murmur3-x86-32.md`
//! and `docs/murmur3-x64-128.md`.

#[cfg(feature = "murmur3-x64-128")]
use crate::UpdateError;

/// The first block multiplier of `MurmurHash3_x86_32`.
#[cfg(feature = "murmur3-x86-32")]
const C1_32: u32 = 0xcc9e_2d51;

/// The second block multiplier of `MurmurHash3_x86_32`.
#[cfg(feature = "murmur3-x86-32")]
const C2_32: u32 = 0x1b87_3593;

/// The input not yet mixed: fewer than `N` bytes, `N` being the block length.
struct Pending<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Pending<N> {
    fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    /// Passes every complete `N`-byte block of the pending bytes followed by
    /// `input` to `mix`, in input order, and keeps the rest.
    fn feed(&mut self, mut input: &[u8], mut mix: impl FnMut(&[u8; N])) {
        if self.len != 0 {
            let consumed = input.len().min(N - self.len);
            self.bytes[self.len..self.len + consumed].copy_from_slice(&input[..consumed]);
            self.len += consumed;
            input = &input[consumed..];
            if self.len < N {
                return;
            }
            mix(&self.bytes);
            self.len = 0;
        }
        let mut blocks = input.chunks_exact(N);
        for block in &mut blocks {
            mix(block.try_into().expect("one MurmurHash3 block"));
        }
        let tail = blocks.remainder();
        self.bytes[..tail.len()].copy_from_slice(tail);
        self.len = tail.len();
    }

    /// The tail: the last `len % N` bytes of the input.
    fn tail(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The little-endian value of up to `M` bytes, zero-extended: the reference's
/// `switch` over the tail length, which XORs byte `i` in at bit `8 i`.
fn le_padded<const M: usize>(bytes: &[u8]) -> [u8; M] {
    let mut padded = [0; M];
    padded[..bytes.len()].copy_from_slice(bytes);
    padded
}

/// The `MurmurHash3_x86_32` state.
#[cfg(feature = "murmur3-x86-32")]
pub(crate) struct Murmur3X86_32 {
    h1: u32,
    pending: Pending<4>,
    /// The input length modulo 2^32, the form in which the finalisation
    /// XORs it in.
    len: u32,
}

#[cfg(feature = "murmur3-x86-32")]
impl Murmur3X86_32 {
    /// The state for `MurmurHash3_x86_32(key, len, seed, out)`.
    pub(crate) fn new(seed: u32) -> Self {
        Self {
            h1: seed,
            pending: Pending::new(),
            len: 0,
        }
    }

    /// Never fails: only the length modulo 2^32 is used, so no counter has a
    /// limit.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        // Truncation is the length modulo 2^32.
        self.len = self.len.wrapping_add(bytes.len() as u32);
        let h1 = &mut self.h1;
        self.pending.feed(bytes, |block| {
            *h1 ^= mix_k1_32(u32::from_le_bytes(*block));
            *h1 = h1.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
        });
    }

    /// The 32-bit result. The reference stores it in its output buffer in
    /// native byte order; `lib.rs` writes it little-endian.
    pub(crate) fn finalize(self) -> u32 {
        let mut h1 = self.h1;
        let tail = self.pending.tail();
        if !tail.is_empty() {
            h1 ^= mix_k1_32(u32::from_le_bytes(le_padded(tail)));
        }
        h1 ^= self.len;
        fmix32(h1)
    }
}

/// `k1 *= c1; k1 = ROTL32(k1, 15); k1 *= c2`.
#[cfg(feature = "murmur3-x86-32")]
fn mix_k1_32(k1: u32) -> u32 {
    k1.wrapping_mul(C1_32).rotate_left(15).wrapping_mul(C2_32)
}

/// The reference `fmix32`, which makes every input bit affect every output bit.
#[cfg(feature = "murmur3-x86-32")]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// The first lane multiplier of `MurmurHash3_x64_128`.
#[cfg(feature = "murmur3-x64-128")]
const C1_64: u64 = 0x87c3_7b91_1142_53d5;

/// The second lane multiplier of `MurmurHash3_x64_128`.
#[cfg(feature = "murmur3-x64-128")]
const C2_64: u64 = 0x4cf5_ad43_2745_937f;

/// The `MurmurHash3_x64_128` state.
#[cfg(feature = "murmur3-x64-128")]
pub(crate) struct Murmur3X64_128 {
    h1: u64,
    h2: u64,
    pending: Pending<16>,
    /// The input length, which the finalisation XORs into both halves as a
    /// 64-bit value.
    len: u64,
}

#[cfg(feature = "murmur3-x64-128")]
impl Murmur3X64_128 {
    /// The state for `MurmurHash3_x64_128(key, len, seed, out)`: the 32-bit
    /// seed starts both halves.
    pub(crate) fn new(seed: u32) -> Self {
        Self {
            h1: u64::from(seed),
            h2: u64::from(seed),
            pending: Pending::new(),
            len: 0,
        }
    }

    /// Fails once the total length no longer fits the 64-bit value the
    /// finalisation XORs in.
    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(bytes.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.len = self
            .len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;
        let (h1, h2) = (&mut self.h1, &mut self.h2);
        self.pending.feed(bytes, |block| {
            let (k1, k2) = block.split_at(8);
            let k1 = u64::from_le_bytes(k1.try_into().expect("8 bytes"));
            let k2 = u64::from_le_bytes(k2.try_into().expect("8 bytes"));
            *h1 ^= mix_k1_64(k1);
            *h1 = h1
                .rotate_left(27)
                .wrapping_add(*h2)
                .wrapping_mul(5)
                .wrapping_add(0x52dc_e729);
            *h2 ^= mix_k2_64(k2);
            *h2 = h2
                .rotate_left(31)
                .wrapping_add(*h1)
                .wrapping_mul(5)
                .wrapping_add(0x3849_5ab5);
        });
        Ok(())
    }

    /// `h1` in the high 64 bits and `h2` in the low ones. The reference
    /// stores `h1` then `h2` in native byte order; `lib.rs` writes each
    /// little-endian.
    pub(crate) fn finalize(self) -> (u64, u64) {
        let (mut h1, mut h2) = (self.h1, self.h2);
        let tail = self.pending.tail();
        if tail.len() > 8 {
            h2 ^= mix_k2_64(u64::from_le_bytes(le_padded(&tail[8..])));
        }
        if !tail.is_empty() {
            h1 ^= mix_k1_64(u64::from_le_bytes(le_padded(&tail[..tail.len().min(8)])));
        }
        h1 ^= self.len;
        h2 ^= self.len;
        h1 = h1.wrapping_add(h2);
        h2 = h2.wrapping_add(h1);
        h1 = fmix64(h1);
        h2 = fmix64(h2);
        h1 = h1.wrapping_add(h2);
        h2 = h2.wrapping_add(h1);
        (h1, h2)
    }
}

/// `k1 *= c1; k1 = ROTL64(k1, 31); k1 *= c2`.
#[cfg(feature = "murmur3-x64-128")]
fn mix_k1_64(k1: u64) -> u64 {
    k1.wrapping_mul(C1_64).rotate_left(31).wrapping_mul(C2_64)
}

/// `k2 *= c2; k2 = ROTL64(k2, 33); k2 *= c1`.
#[cfg(feature = "murmur3-x64-128")]
fn mix_k2_64(k2: u64) -> u64 {
    k2.wrapping_mul(C2_64).rotate_left(33).wrapping_mul(C1_64)
}

/// The reference `fmix64`.
#[cfg(feature = "murmur3-x64-128")]
fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^= k >> 33;
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The length enters the finalisation modulo 2^32.
    #[cfg(feature = "murmur3-x86-32")]
    #[test]
    fn murmur3_x86_32_length_wraps() {
        let mut state = Murmur3X86_32::new(0);
        state.len = u32::MAX;
        state.update(b"ab");
        assert_eq!(state.len, 1);
        assert_eq!(state.pending.tail(), b"ab");
    }

    /// The length enters the finalisation as a 64-bit value, so a total
    /// that does not fit is an error and leaves the state unchanged.
    #[cfg(feature = "murmur3-x64-128")]
    #[test]
    fn murmur3_x64_128_length_overflow_is_an_error() {
        let mut state = Murmur3X64_128::new(0);
        state.len = u64::MAX - 1;
        assert_eq!(state.update(b"a"), Ok(()));
        assert_eq!(state.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(state.len, u64::MAX);
        assert_eq!(state.pending.tail(), b"a");
    }

    /// The pending buffer hands out whole blocks in order and keeps the tail.
    #[test]
    fn pending_feeds_whole_blocks_in_order() {
        let mut pending = Pending::<4>::new();
        let mut blocks = Vec::new();
        for piece in [&b"a"[..], b"bc", b"defgh", b"", b"ijklm"] {
            pending.feed(piece, |block| blocks.push(*block));
        }
        assert_eq!(blocks, [*b"abcd", *b"efgh", *b"ijkl"]);
        assert_eq!(pending.tail(), b"m");
    }
}
