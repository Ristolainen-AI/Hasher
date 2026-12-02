//! SipHash, the keyed pseudorandom function of Aumasson and Bernstein,
//! "SipHash: a fast short-input PRF" (2012), with 64-bit output. Section 2
//! defines the state, the compression and finalization rounds and the
//! padding; Appendix A works through one example. See `docs/siphash-2-4.md`.
//!
//! [`SipHash`] takes the number of compression rounds `C` and finalization
//! rounds `D` as constants. Two aliases of the same code are compiled, each
//! behind its own feature: SipHash-2-4, the paper's recommended choice, and
//! SipHash-1-3 (see `docs/siphash-1-3.md`).

/// The four initialization constants of section 2.1, the ASCII text
/// "somepseudorandomlygeneratedbytes" read as big-endian 64-bit words.
const INIT: [u64; 4] = [
    0x736f_6d65_7073_6575,
    0x646f_7261_6e64_6f6d,
    0x6c79_6765_6e65_7261,
    0x7465_6462_7974_6573,
];

/// The key length in bytes: two 64-bit words.
pub(crate) const KEY_LEN: usize = 16;

/// SipHash-c-d with 64-bit output over a byte stream.
///
/// The message is processed in 64-bit little-endian words. The final word
/// holds the last `len % 8` bytes and, in its most significant byte, the
/// message length modulo 256 (section 2.2). Only that byte of the length is
/// used, so the length is kept modulo 256 and there is no length limit.
pub(crate) struct SipHash<const C: usize, const D: usize> {
    v: [u64; 4],
    /// The bytes after the last full word; `len % 8` of them are valid.
    tail: [u8; 8],
    /// The message length modulo 256. 256 is a multiple of 8, so
    /// `len % 8` is also the number of bytes in `tail`.
    len: u8,
}

/// SipHash-2-4: two compression rounds per word and four finalization rounds.
#[cfg(feature = "siphash-2-4")]
pub(crate) type SipHash24 = SipHash<2, 4>;

/// SipHash-1-3: one compression round per word and three finalization rounds.
#[cfg(feature = "siphash-1-3")]
pub(crate) type SipHash13 = SipHash<1, 3>;

impl<const C: usize, const D: usize> SipHash<C, D> {
    /// The state for `key`: k0 is its first eight bytes and k1 its last
    /// eight, each read little-endian (section 2.1).
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let (k0, k1) = key.split_at(8);
        let k0 = u64::from_le_bytes(k0.try_into().expect("eight bytes"));
        let k1 = u64::from_le_bytes(k1.try_into().expect("eight bytes"));
        Self {
            v: [INIT[0] ^ k0, INIT[1] ^ k1, INIT[2] ^ k0, INIT[3] ^ k1],
            tail: [0; 8],
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        let buffered = usize::from(self.len % 8);
        // Only the low eight bits of the length are ever used.
        self.len = self.len.wrapping_add(bytes.len() as u8);
        if buffered > 0 {
            let take = (8 - buffered).min(bytes.len());
            self.tail[buffered..buffered + take].copy_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if buffered + take < 8 {
                return;
            }
            let word = u64::from_le_bytes(self.tail);
            self.compress(word);
        }
        let mut words = bytes.chunks_exact(8);
        for word in &mut words {
            self.compress(u64::from_le_bytes(word.try_into().expect("eight bytes")));
        }
        let rest = words.remainder();
        self.tail[..rest.len()].copy_from_slice(rest);
    }

    pub(crate) fn finalize(mut self) -> u64 {
        let buffered = usize::from(self.len % 8);
        let mut last = [0; 8];
        last[..buffered].copy_from_slice(&self.tail[..buffered]);
        last[7] = self.len;
        self.compress(u64::from_le_bytes(last));
        self.v[2] ^= 0xff;
        for _ in 0..D {
            self.round();
        }
        self.v[0] ^ self.v[1] ^ self.v[2] ^ self.v[3]
    }

    /// One message word: `v3 ^= m`, `C` rounds, `v0 ^= m` (section 2.2).
    fn compress(&mut self, word: u64) {
        self.v[3] ^= word;
        for _ in 0..C {
            self.round();
        }
        self.v[0] ^= word;
    }

    /// SipRound, the ARX network of section 2.2 (Figure 2.1).
    fn round(&mut self) {
        let [mut v0, mut v1, mut v2, mut v3] = self.v;
        v0 = v0.wrapping_add(v1);
        v1 = v1.rotate_left(13);
        v1 ^= v0;
        v0 = v0.rotate_left(32);
        v2 = v2.wrapping_add(v3);
        v3 = v3.rotate_left(16);
        v3 ^= v2;
        v0 = v0.wrapping_add(v3);
        v3 = v3.rotate_left(21);
        v3 ^= v0;
        v2 = v2.wrapping_add(v1);
        v1 = v1.rotate_left(17);
        v1 ^= v2;
        v2 = v2.rotate_left(32);
        self.v = [v0, v1, v2, v3];
    }
}

#[cfg(test)]
mod tests {
    use super::INIT;
    #[cfg(feature = "siphash-1-3")]
    use super::SipHash13;
    #[cfg(feature = "siphash-2-4")]
    use super::SipHash24;

    const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn initialization_constants_spell_somepseudorandomlygeneratedbytes() {
        let text = INIT
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect::<Vec<_>>();
        assert_eq!(text, b"somepseudorandomlygeneratedbytes");
    }

    /// Appendix A: the state after initialization, after the one full
    /// message word and the result, for key 00..0f and the 15-byte message
    /// 00..0e.
    #[cfg(feature = "siphash-2-4")]
    #[test]
    fn appendix_a_intermediate_states() {
        let mut state = SipHash24::new(&KEY);
        assert_eq!(
            state.v,
            [
                0x7469_6861_7371_6475,
                0x6b61_7f6d_656e_6665,
                0x6b7f_6261_6d67_7361,
                0x7b6b_696e_727e_6c7b,
            ]
        );
        let message = (0..15).collect::<Vec<u8>>();
        state.update(&message[..8]);
        assert_eq!(
            state.v,
            [
                0x4a01_7198_de0a_59e0,
                0x0d52_f6f6_2a4f_59a4,
                0x634c_b357_7b01_fd3d,
                0xa522_4d6f_55c7_d9c8,
            ]
        );
        state.update(&message[8..]);
        assert_eq!(state.finalize(), 0xa129_ca61_49be_45e5);
    }

    /// SipHash-1-3 starts from the same state as SipHash-2-4 (the round
    /// counts do not enter the initialization). For the key and the 15-byte
    /// message 00..0e of Appendix A it gives the value of the generated
    /// reference set (`tests/vectors/siphash-1-3/reference-lengths.tsv`,
    /// length 15).
    #[cfg(feature = "siphash-1-3")]
    #[test]
    fn siphash_1_3_appendix_a_message() {
        let mut state = SipHash13::new(&KEY);
        assert_eq!(
            state.v,
            [
                0x7469_6861_7371_6475,
                0x6b61_7f6d_656e_6665,
                0x6b7f_6261_6d67_7361,
                0x7b6b_696e_727e_6c7b,
            ]
        );
        let message = (0..15).collect::<Vec<u8>>();
        state.update(&message[..8]);
        state.update(&message[8..]);
        assert_eq!(
            state.finalize().to_le_bytes(),
            [0x56, 0x99, 0x51, 0x2a, 0x6d, 0xd8, 0x20, 0xd3]
        );
    }
}
