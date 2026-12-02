//! The Keccak-p[1600, n_r] permutations and the sponge construction of NIST
//! FIPS 202, shared by the SHA-3 hash functions, the SHAKE extendable-output
//! functions and the original Keccak-256, which use Keccak-f[1600] (24
//! rounds), and by KT128, whose TurboSHAKE128 uses the last 12 of those rounds
//! (RFC 9861 section 2.2). See the implementation guides at repository paths
//! `docs/sha3-256.md`, `docs/sha3-512.md`, `docs/sha3-384.md`,
//! `docs/sha3-224.md`, `docs/keccak-256.md`, `docs/shake256.md`,
//! `docs/shake128.md` and `docs/kt128.md`.
//!
//! The state array A of FIPS 202 section 3.1 is held as 25 lanes of 64 bits,
//! with lane A[x, y] at index `x + 5 * y`. Bit z of a lane is bit z of the
//! `u64`, so the byte string of section 3.1.3 maps onto the lanes in
//! little-endian order.

/// Number of rounds of Keccak-f[1600] = Keccak-p[1600, 24], FIPS 202 section
/// 3.4, and the default round count of [`Sponge`].
const ROUNDS: usize = 24;
/// The width b in bytes: 1600 bits, FIPS 202 section 3.1.
const WIDTH: usize = 200;

/// The round constants RC of FIPS 202 section 3.2.5 (Algorithm 6) for rounds 0 to 23.
const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The round constants of the last `NR` rounds, RC[24 - NR] to RC[23], as an
/// array of length `NR`. Iterating over an array by value, as the 24-round
/// permutation always did, keeps the loop as fast as before; iterating over a
/// slice of `RC` measured about 20 % slower for SHA3-256, SHAKE128 and
/// Keccak-256 (`docs/kt128.md`).
struct LastRounds<const NR: usize>;

impl<const NR: usize> LastRounds<NR> {
    const RC: [u64; NR] = {
        assert!(NR > 0 && NR <= ROUNDS);
        let mut out = [0; NR];
        let mut i = 0;
        while i < NR {
            out[i] = RC[ROUNDS - NR + i];
            i += 1;
        }
        out
    };
}

/// The rho offsets of FIPS 202 section 3.2.2, Table 2, for lane A[x, y] at
/// index `x + 5 * y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, // y = 0
    36, 44, 6, 55, 20, // y = 1
    3, 10, 43, 25, 39, // y = 2
    41, 45, 15, 21, 8, // y = 3
    18, 2, 61, 56, 14, // y = 4
];

/// Keccak-p[1600, `NR`], FIPS 202 section 3.3: the last `NR` of the 24 rounds
/// of theta, rho, pi, chi and iota, so round indices `24 - NR` to 23 and their
/// round constants. `NR = 24` is Keccak-f[1600] (section 3.4), and `NR = 12` the
/// permutation of TurboSHAKE (RFC 9861 section 2.2). The round count is a
/// constant, so each instance compiles to its own loop over a fixed array.
fn keccak_p<const NR: usize>(a: &mut [u64; 25]) {
    for rc in LastRounds::<NR>::RC {
        // theta, section 3.2.1.
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho, section 3.2.2.
        for (lane, offset) in a.iter_mut().zip(RHO) {
            *lane = lane.rotate_left(offset);
        }
        // pi, section 3.2.3: A'[x, y] = A[(x + 3y) mod 5, x].
        let b = *a;
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[(x + 3 * y) % 5 + 5 * x];
            }
        }
        // chi, section 3.2.4: A'[x, y] = A[x, y] ^ (!A[x + 1, y] & A[x + 2, y]).
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // iota, section 3.2.5.
        a[0] ^= rc;
    }
}

/// SPONGE[Keccak-p[1600, `NR`], pad10*1, r] of FIPS 202 section 4 for a
/// byte-aligned message, with rate `RATE` bytes and the domain-separation bits
/// `SUFFIX`. `NR` defaults to 24, Keccak-f[1600]; TurboSHAKE uses 12.
///
/// `SUFFIX` holds the bits appended to the message (section 6.1: `01` for the
/// SHA-3 hash functions, `1111` for SHAKE) followed by the first bit of
/// pad10*1, packed from the least significant bit as section B.2 describes, so
/// it is `0x06` for SHA-3, `0x1F` for SHAKE and `0x01` for the original
/// Keccak, which appends no bits before pad10*1. TurboSHAKE's domain byte D of
/// RFC 9861 section 2.2 is the same byte, so it is `SUFFIX` unchanged.
/// The last bit of pad10*1 is bit 7 of the last byte of the rate.
pub(crate) struct Sponge<const RATE: usize, const SUFFIX: u8, const NR: usize = ROUNDS> {
    state: [u64; 25],
    /// Bytes of the current block already absorbed into `state`, 0 to `RATE - 1`.
    used: usize,
}

impl<const RATE: usize, const SUFFIX: u8, const NR: usize> Sponge<RATE, SUFFIX, NR> {
    /// Every rate is a whole number of lanes smaller than the width, so that
    /// whole lanes load directly and the capacity is not empty.
    const VALID_RATE: () = assert!(RATE.is_multiple_of(8) && RATE > 0 && RATE < WIDTH);

    pub(crate) fn new() -> Self {
        let () = Self::VALID_RATE;
        Self {
            state: [0; 25],
            used: 0,
        }
    }

    /// XORs one message byte into the state at byte offset `index` of the rate.
    fn xor_byte(&mut self, index: usize, byte: u8) {
        self.state[index / 8] ^= u64::from(byte) << (8 * (index % 8));
    }

    /// Absorbs bytes in message order. A block is permuted as soon as it is
    /// full, because the padding never needs to revisit a completed block.
    pub(crate) fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.used == 0 {
                while let Some((block, rest)) = input.split_first_chunk::<RATE>() {
                    for (lane, bytes) in self.state.iter_mut().zip(block.chunks_exact(8)) {
                        *lane ^= u64::from_le_bytes(bytes.try_into().expect("one lane"));
                    }
                    keccak_p::<NR>(&mut self.state);
                    input = rest;
                }
                if input.is_empty() {
                    break;
                }
            }
            let take = input.len().min(RATE - self.used);
            for (offset, &byte) in input[..take].iter().enumerate() {
                self.xor_byte(self.used + offset, byte);
            }
            self.used += take;
            input = &input[take..];
            if self.used == RATE {
                keccak_p::<NR>(&mut self.state);
                self.used = 0;
            }
        }
    }

    /// Pads the last block with `SUFFIX` and the final 1 bit of pad10*1,
    /// permutes, and returns the first `N` bytes of the state. When one byte of
    /// the block is free both land in it, giving `SUFFIX | 0x80`. `N` must not
    /// exceed the rate, so one squeeze suffices.
    // Only the fixed-output algorithms call this; SHAKE calls `squeeze`.
    #[cfg(any(
        feature = "sha3-256",
        feature = "sha3-512",
        feature = "sha3-384",
        feature = "sha3-224",
        feature = "keccak-256"
    ))]
    pub(crate) fn finalize<const N: usize>(self) -> [u8; N] {
        const { assert!(N <= RATE) };
        let mut out = [0; N];
        self.squeeze(&mut out);
        out
    }

    /// Pads the last block as [`Sponge::finalize`] does, then fills `out` with
    /// the first `out.len()` bytes of the sponge output Z of FIPS 202
    /// Algorithm 8: the first `RATE` bytes of the state after each
    /// permutation, permuting again before every further block. Any length
    /// works; an empty `out` only pads and permutes.
    pub(crate) fn squeeze(mut self, out: &mut [u8]) {
        self.xor_byte(self.used, SUFFIX);
        self.xor_byte(RATE - 1, 0x80);
        keccak_p::<NR>(&mut self.state);
        let mut blocks = out.chunks_mut(RATE).peekable();
        while let Some(block) = blocks.next() {
            for (bytes, lane) in block.chunks_mut(8).zip(self.state) {
                bytes.copy_from_slice(&lane.to_le_bytes()[..bytes.len()]);
            }
            if blocks.peek().is_some() {
                keccak_p::<NR>(&mut self.state);
            }
        }
    }

    /// The same absorbed state with another domain suffix, for a caller that
    /// learns the suffix only at the end: KT128 absorbs its final node before
    /// it knows whether the input is a single node (`0x07`) or a tree (`0x06`).
    #[cfg(feature = "kt128")]
    pub(crate) fn with_suffix<const NEW: u8>(self) -> Sponge<RATE, NEW, NR> {
        Sponge {
            state: self.state,
            used: self.used,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rc(t) of FIPS 202 Algorithm 5: the output bit of an 8-bit LFSR. Bit i of
    /// `r` is R[i]; prepending a 0 bit is a left shift, and R[8] is fed back
    /// into R[0], R[4], R[5] and R[6] before truncation to 8 bits.
    fn rc_bit(t: usize) -> u64 {
        let mut r: u16 = 1;
        for _ in 0..t % 255 {
            r <<= 1;
            if r & 0x100 != 0 {
                r ^= 0x171;
            }
        }
        u64::from(r & 1)
    }

    #[test]
    fn round_constants_follow_algorithm_6() {
        for (round, &constant) in RC.iter().enumerate() {
            let mut expected = 0u64;
            for j in 0..=6 {
                expected |= rc_bit(j + 7 * round) << ((1 << j) - 1);
            }
            assert_eq!(constant, expected, "round {round}");
        }
    }

    #[test]
    fn rho_offsets_follow_algorithm_2() {
        let mut expected = [0u32; 25];
        let (mut x, mut y) = (1, 0);
        for t in 0..24 {
            expected[x + 5 * y] = ((t + 1) * (t + 2) / 2 % 64) as u32;
            (x, y) = (y, (2 * x + 3 * y) % 5);
        }
        assert_eq!(RHO, expected);
    }

    #[test]
    fn one_free_byte_pads_to_suffix_or_0x80() {
        let mut sponge = Sponge::<136, 0x06>::new();
        sponge.absorb(&[0; 135]);
        let mut padded = sponge.state;
        padded[16] ^= 0x86 << 56;
        keccak_p::<ROUNDS>(&mut padded);
        let mut out = [0; 8];
        sponge.squeeze(&mut out);
        assert_eq!(out, padded[0].to_le_bytes());
    }

    /// Output past the first block is the state after one more permutation,
    /// and each output is a prefix of every longer one.
    #[test]
    fn squeeze_permutes_between_blocks() {
        const RATE: usize = 72;
        let mut padded = [0u64; 25];
        padded[0] ^= 0x1f;
        padded[RATE / 8 - 1] ^= 0x80 << 56;
        keccak_p::<ROUNDS>(&mut padded);
        let first = padded;
        keccak_p::<ROUNDS>(&mut padded);
        let second = padded;
        let mut expected = Vec::new();
        for lane in &first[..RATE / 8] {
            expected.extend_from_slice(&lane.to_le_bytes());
        }
        for lane in &second[..RATE / 8] {
            expected.extend_from_slice(&lane.to_le_bytes());
        }
        expected.extend_from_slice(&{
            let mut third = second;
            keccak_p::<ROUNDS>(&mut third);
            third[0].to_le_bytes()
        });
        for len in 0..=expected.len() {
            let mut out = vec![0; len];
            Sponge::<RATE, 0x1f>::new().squeeze(&mut out);
            assert_eq!(out, expected[..len], "{len}");
        }
    }
}
