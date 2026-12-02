//! KT128, the KangarooTwelve instance of RFC 9861 section 3.2, with the empty
//! customization string: a Sakura-compatible tree hash mode over
//! TurboSHAKE128, the 168-byte-rate sponge on Keccak-p[1600, 12] (section
//! 2.2). See the implementation guide at repository path `docs/kt128.md`.
//!
//! The input string is S = M || C || length_encode(|C|), split into chunks of
//! 8,192 bytes. When S fits in one chunk the output is
//! TurboSHAKE128(S, `07`, L). Otherwise the final node is S_0 ||
//! `03 00 00 00 00 00 00 00` || CV_1 || .. || CV_(n-1) || length_encode(n-1)
//! || `FF FF`, with CV_i = TurboSHAKE128(S_i, `0B`, 32), and the output is
//! TurboSHAKE128(FinalNode, `06`, L).
//!
//! Streaming: the first chunk is absorbed into the final-node sponge as it
//! arrives, because the final node starts with S_0 in both cases. Whether S
//! is a single node is known only once a byte of S follows the first 8,192,
//! so a full chunk is closed only when more input arrives: then the marker
//! (after S_0) or the chaining value of the previous leaf (after S_i) is
//! absorbed into the final node. Leaf chunks go into a second sponge.

use crate::UpdateError;
use crate::keccak::Sponge;

/// The TurboSHAKE128 rate: 168 bytes, a capacity of 256 bits (RFC 9861
/// section 2.2, Table 1).
const RATE: usize = 168;

/// The number of rounds of Keccak-p[1600, n_r] in TurboSHAKE: the last 12.
const ROUNDS: usize = 12;

/// The chunk length of the tree: 8,192 bytes (section 3.2).
const CHUNK: usize = 8192;

/// The domain separation byte of a single node, the whole input in one chunk
/// (section 3.2, Table 2).
const SINGLE_NODE: u8 = 0x07;

/// The domain separation byte of an intermediate node, a leaf chunk S_1 to
/// S_(n-1).
const INTERMEDIATE_NODE: u8 = 0x0b;

/// The domain separation byte of the final node of a tree.
const FINAL_NODE: u8 = 0x06;

/// The bytes that follow S_0 in the final node of a tree.
const CHUNK_ZERO_MARKER: [u8; 8] = [0x03, 0, 0, 0, 0, 0, 0, 0];

/// The bytes that end the final node of a tree.
const FINAL_NODE_END: [u8; 2] = [0xff, 0xff];

/// The length of a chaining value CV_i in bytes.
const CV_LEN: usize = 32;

/// The KT128 output length in bytes when none is set: 256 bits, twice the
/// 128-bit security strength, as for SHAKE128.
pub(crate) const DEFAULT_OUTPUT_LEN: usize = 32;

/// The output lengths in bytes that `Hasher::with_params` accepts, inclusive,
/// with the same cap as SHAKE128.
pub(crate) const OUTPUT_LENS: (usize, usize) = (1, 65_536);

/// The most leaf chunks `update` lets the input start. One less than
/// `u64::MAX`, so the byte `length_encode(0)` that `finalize` appends can
/// still start one more leaf without overflowing the count.
const MAX_LEAVES: u64 = u64::MAX - 1;

/// TurboSHAKE128 with domain separation byte `D`.
type TurboShake128<const D: u8> = Sponge<RATE, D, ROUNDS>;

/// The KT128 state.
pub(crate) struct Kt128 {
    /// The final node: S_0, then (in a tree) the marker and the chaining
    /// values absorbed so far. Its suffix is that of a tree; `finalize`
    /// switches it to the single-node suffix when there is no leaf.
    final_node: TurboShake128<FINAL_NODE>,
    /// The leaf chunk S_`leaves` being absorbed, when `leaves` > 0.
    leaf: TurboShake128<INTERMEDIATE_NODE>,
    /// The number of leaf chunks started, n - 1 once the input is complete.
    leaves: u64,
    /// Bytes of S in the current chunk, S_0 while `leaves` is 0: 0 to
    /// 8,192. A full chunk is closed only when another byte follows.
    filled: usize,
    /// The output length in bytes, at most 65,536, which fits a `u32`.
    output_len: u32,
}

impl Kt128 {
    /// A state that produces `output_len` bytes, which the caller has checked
    /// against [`OUTPUT_LENS`].
    pub(crate) fn new(output_len: usize) -> Self {
        debug_assert!(output_len > 0);
        Self {
            final_node: Sponge::new(),
            leaf: Sponge::new(),
            leaves: 0,
            filled: 0,
            output_len: u32::try_from(output_len).expect("output length checked by the caller"),
        }
    }

    /// Absorbs message bytes. The format needs the number of leaf chunks,
    /// n - 1, in the final node, and that count is a `u64`: an input that
    /// would start more than `u64::MAX - 1` leaves (more than about 2^76
    /// bytes) is rejected with `UpdateError::InputTooLong` before any byte is
    /// absorbed, so the state is unchanged.
    pub(crate) fn update(&mut self, input: &[u8]) -> Result<(), UpdateError> {
        let chunk = CHUNK as u128;
        let end = u128::from(self.leaves) * chunk + self.filled as u128 + input.len() as u128;
        if end.saturating_sub(1) / chunk > u128::from(MAX_LEAVES) {
            return Err(UpdateError::InputTooLong);
        }
        self.absorb(input);
        Ok(())
    }

    /// Appends bytes of S, closing a full chunk whenever another byte
    /// follows it.
    fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.filled == CHUNK {
                if self.leaves == 0 {
                    self.final_node.absorb(&CHUNK_ZERO_MARKER);
                } else {
                    self.close_leaf();
                }
                self.leaves = self
                    .leaves
                    .checked_add(1)
                    .expect("update checks the leaf count");
                self.filled = 0;
            }
            let (now, rest) = input.split_at(input.len().min(CHUNK - self.filled));
            if self.leaves == 0 {
                self.final_node.absorb(now);
            } else {
                self.leaf.absorb(now);
            }
            self.filled += now.len();
            input = rest;
        }
    }

    /// Squeezes CV_i = TurboSHAKE128(S_i, `0B`, 32) from the current leaf into
    /// the final node and starts an empty leaf.
    fn close_leaf(&mut self) {
        let leaf = std::mem::replace(&mut self.leaf, Sponge::new());
        let mut cv = [0; CV_LEN];
        leaf.squeeze(&mut cv);
        self.final_node.absorb(&cv);
    }

    /// The first `output_len` bytes of KT128(M, ``, L).
    pub(crate) fn finalize(self) -> Vec<u8> {
        let mut out = vec![0; self.output_len as usize];
        self.finalize_custom(&[], &mut out);
        out
    }

    /// Appends C || length_encode(|C|), finishes the tree and fills `out` with
    /// KT128(M, C, `out.len()`). Hasher offers only the empty C; the unit
    /// tests pass others to check the RFC vectors that have one.
    fn finalize_custom(mut self, custom: &[u8], out: &mut [u8]) {
        self.absorb(custom);
        let (encoded, len) = length_encode(custom.len() as u64);
        self.absorb(&encoded[..len]);
        if self.leaves == 0 {
            self.final_node.with_suffix::<SINGLE_NODE>().squeeze(out);
        } else {
            self.close_leaf();
            let (encoded, len) = length_encode(self.leaves);
            self.final_node.absorb(&encoded[..len]);
            self.final_node.absorb(&FINAL_NODE_END);
            self.final_node.squeeze(out);
        }
    }
}

/// length_encode(x) of RFC 9861 section 3.3: x as big-endian bytes without
/// leading zero bytes (none for 0), followed by their count. Returns the
/// buffer and the number of bytes used, 1 to 9.
fn length_encode(x: u64) -> ([u8; 9], usize) {
    let n = (u64::BITS - x.leading_zeros()).div_ceil(8) as usize;
    let mut out = [0; 9];
    out[..n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    out[n] = n as u8;
    (out, n + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_KT128: &str = include_str!("../../../tests/vectors/kt128/rfc9861-kt128.tsv");
    const RFC_TURBOSHAKE128: &str =
        include_str!("../../../tests/vectors/kt128/rfc9861-turboshake128.tsv");

    /// ptn(n) of RFC 9861 section 5: `00 01 .. FA` repeated, truncated to n.
    fn ptn(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    /// A test input: `ptn(N)`, `ff*N` (N bytes `FF`) or `empty`.
    fn input(recipe: &str) -> Vec<u8> {
        if recipe == "empty" {
            Vec::new()
        } else if let Some(n) = recipe.strip_prefix("ptn(") {
            ptn(n.trim_end_matches(')').parse().unwrap())
        } else if let Some(n) = recipe.strip_prefix("ff*") {
            vec![0xff; n.parse().unwrap()]
        } else {
            panic!("unknown recipe {recipe}")
        }
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The data lines of a vector file, split on tabs.
    fn rows(text: &str) -> impl Iterator<Item = Vec<&str>> {
        text.lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split('\t').collect())
    }

    /// Checks `output` of length `len` against the expected bytes, which are
    /// the whole output or, when `last` is true, its last bytes.
    fn check(output: &[u8], expected: &[u8], last: bool, context: &str) {
        let tail = if last {
            &output[output.len() - expected.len()..]
        } else {
            output
        };
        assert_eq!(tail, expected, "{context}");
    }

    fn turboshake128<const D: u8>(message: &[u8], len: usize) -> Vec<u8> {
        let mut sponge = TurboShake128::<D>::new();
        sponge.absorb(message);
        let mut out = vec![0; len];
        sponge.squeeze(&mut out);
        out
    }

    fn kt128(message: &[u8], custom: &[u8], len: usize, split: usize) -> Vec<u8> {
        let mut state = Kt128::new(len);
        let (first, second) = message.split_at(split.min(message.len()));
        state.update(first).unwrap();
        state.update(second).unwrap();
        let mut out = vec![0; len];
        state.finalize_custom(custom, &mut out);
        out
    }

    /// All 16 TurboSHAKE128 vectors of RFC 9861 section 5, which isolate the
    /// 12-round permutation and the domain byte.
    #[test]
    fn kt128_turboshake128_rfc9861_vectors() {
        let mut count = 0;
        for row in rows(RFC_TURBOSHAKE128) {
            let [message, domain, len, part, expected, _source] = row[..] else {
                panic!("bad row {row:?}");
            };
            let message = input(message);
            let len: usize = len.parse().unwrap();
            let output = match domain {
                "1f" => turboshake128::<0x1f>(&message, len),
                "01" => turboshake128::<0x01>(&message, len),
                "06" => turboshake128::<0x06>(&message, len),
                "07" => turboshake128::<0x07>(&message, len),
                "0b" => turboshake128::<0x0b>(&message, len),
                "30" => turboshake128::<0x30>(&message, len),
                "7f" => turboshake128::<0x7f>(&message, len),
                _ => panic!("domain {domain}"),
            };
            check(
                &output,
                &decode_hex(expected),
                part == "last",
                &format!("{row:?}"),
            );
            count += 1;
        }
        assert_eq!(count, 16);
    }

    /// All 18 KT128 vectors of RFC 9861 section 5, including the 6 with a
    /// customization string, which the public API cannot express, each with
    /// the message in one update and, up to 100,000 bytes, split after 0, 1,
    /// 8,191 and 8,193 bytes.
    #[test]
    fn kt128_rfc9861_vectors_with_customization() {
        let mut count = 0;
        let mut custom_count = 0;
        for row in rows(RFC_KT128) {
            let [message, custom, len, part, expected, _source] = row[..] else {
                panic!("bad row {row:?}");
            };
            let (message, custom) = (input(message), input(custom));
            let len: usize = len.parse().unwrap();
            // Splits only for the shorter messages, so the debug build stays fast.
            let splits: &[usize] = if message.len() < 100_000 {
                &[usize::MAX, 0, 1, 8191, 8193]
            } else {
                &[usize::MAX]
            };
            for &split in splits {
                check(
                    &kt128(&message, &custom, len, split),
                    &decode_hex(expected),
                    part == "last",
                    &format!("{row:?}, split at {split}"),
                );
            }
            count += 1;
            custom_count += usize::from(!custom.is_empty());
        }
        assert_eq!((count, custom_count), (18, 6));
    }

    #[test]
    fn kt128_length_encode_follows_section_3_3() {
        let encode = |x| {
            let (bytes, len) = length_encode(x);
            bytes[..len].to_vec()
        };
        assert_eq!(encode(0), [0x00]);
        assert_eq!(encode(12), [0x0c, 0x01]);
        assert_eq!(encode(65538), [0x01, 0x00, 0x02, 0x03]);
        assert_eq!(encode(255), [0xff, 0x01]);
        assert_eq!(encode(256), [0x01, 0x00, 0x02]);
        assert_eq!(
            encode(u64::MAX),
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x08]
        );
    }

    /// A message of exactly 8,192 bytes makes S one byte longer than a chunk,
    /// so it is a tree with a one-byte leaf; 8,191 bytes are a single node.
    #[test]
    fn kt128_single_node_ends_at_8191_message_bytes() {
        let mut single = Kt128::new(32);
        single.update(&ptn(8191)).unwrap();
        assert_eq!((single.leaves, single.filled), (0, 8191));
        single.absorb(&[0]);
        assert_eq!((single.leaves, single.filled), (0, CHUNK));

        let mut tree = Kt128::new(32);
        tree.update(&ptn(8192)).unwrap();
        assert_eq!((tree.leaves, tree.filled), (0, CHUNK));
        tree.absorb(&[0]);
        assert_eq!((tree.leaves, tree.filled), (1, 1));
    }

    /// The leaf count cannot overflow: an update that would start more than
    /// `MAX_LEAVES` leaves fails and leaves the state unchanged.
    #[test]
    fn kt128_update_rejects_too_many_leaves() {
        let mut state = Kt128::new(32);
        state.leaves = MAX_LEAVES;
        state.filled = CHUNK - 1;
        assert_eq!(state.update(&[1]), Ok(()));
        assert_eq!((state.leaves, state.filled), (MAX_LEAVES, CHUNK));
        assert_eq!(state.update(&[2]), Err(UpdateError::InputTooLong));
        assert_eq!(state.update(&[2; 3]), Err(UpdateError::InputTooLong));
        assert_eq!((state.leaves, state.filled), (MAX_LEAVES, CHUNK));
        assert_eq!(state.update(&[]), Ok(()));
        // The trailing length_encode(0) byte still fits.
        let mut out = [0; 32];
        state.finalize_custom(&[], &mut out);
    }
}
