//! BLAKE2sp-256: the 8-way parallel tree mode of BLAKE2s from the BLAKE2 paper
//! (section 2.10) and the reference implementation `blake2sp-ref.c`, unkeyed,
//! with a 32-byte digest. See the implementation guide at repository path
//! `docs/blake2sp-256.md`.

use crate::UpdateError;
use crate::blake2s::{BLOCK, compress, initial_state};

/// Leaves of the tree, the fanout and `PARALLELISM_DEGREE` of `blake2sp-ref.c`.
const LEAVES: usize = 8;
/// Digest length of every leaf and of the root, and the inner hash length.
const OUT_LEN: u8 = 32;
/// Tree depth: the leaves and the root.
const DEPTH: u8 = 2;

/// The BLAKE2s parameter block (BLAKE2 paper, section 2.5, Table 2) of one node
/// of the BLAKE2sp tree, as eight little-endian words: digest length 32, no
/// key, fanout 8, depth 2, leaf length 0, the node offset, node depth 0 for a
/// leaf and 1 for the root, inner hash length 32, no salt and no
/// personalization.
const fn parameter(node_offset: u32, node_depth: u8) -> [u32; 8] {
    [
        u32::from_le_bytes([OUT_LEN, 0, LEAVES as u8, DEPTH]),
        0,
        node_offset,
        u32::from_le_bytes([0, 0, node_depth, OUT_LEN]),
        0,
        0,
        0,
        0,
    ]
}

/// One leaf: a BLAKE2s state that sees every eighth 64-byte block of the input.
#[derive(Clone, Copy)]
struct Leaf {
    state: [u32; 8],
    /// Bytes compressed into this leaf so far, a multiple of `BLOCK`.
    compressed: u64,
    /// Bytes of this leaf's latest block held in its buffer, 0 to `BLOCK`. A
    /// full block stays held until the leaf receives more input, because the
    /// leaf's last block is compressed with the final flag.
    used: usize,
}

pub(crate) struct Blake2sp256 {
    leaves: [Leaf; LEAVES],
    /// The held block of each leaf.
    buffers: [[u8; BLOCK]; LEAVES],
    /// The leaf that receives the next input byte: block `j` of the input
    /// goes to leaf `j % 8`.
    current: usize,
    /// Total input length in bytes.
    len: u64,
}

impl Blake2sp256 {
    pub(crate) fn new() -> Self {
        let mut leaves = [Leaf {
            state: [0; 8],
            compressed: 0,
            used: 0,
        }; LEAVES];
        for (offset, leaf) in (0u32..).zip(leaves.iter_mut()) {
            leaf.state = initial_state(parameter(offset, 0));
        }
        Self {
            leaves,
            buffers: [[0; BLOCK]; LEAVES],
            current: 0,
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(input.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.len = self
            .len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        while !input.is_empty() {
            let index = self.current;
            let leaf = &mut self.leaves[index];
            if leaf.used == BLOCK {
                // The leaf receives more input, so its held block is not its last.
                leaf.compressed += BLOCK as u64;
                compress(
                    &mut leaf.state,
                    &self.buffers[index],
                    leaf.compressed,
                    false,
                    false,
                );
                leaf.used = 0;
            }
            if leaf.used == 0 && input.len() > LEAVES * BLOCK {
                // More than eight blocks remain, so this leaf receives a later
                // block too and this one can be compressed without buffering.
                let (block, rest) = input.split_first_chunk::<BLOCK>().expect("one block");
                leaf.compressed += BLOCK as u64;
                compress(&mut leaf.state, block, leaf.compressed, false, false);
                input = rest;
                self.current = (index + 1) % LEAVES;
                continue;
            }
            let take = input.len().min(BLOCK - leaf.used);
            self.buffers[index][leaf.used..leaf.used + take].copy_from_slice(&input[..take]);
            leaf.used += take;
            input = &input[take..];
            if leaf.used == BLOCK {
                self.current = (index + 1) % LEAVES;
            }
        }
        Ok(())
    }

    /// `blake2sp_final`: every leaf finalizes, even one that received no input,
    /// its last block zero-padded and compressed with the final flag, leaf 7
    /// also with the last-node flag. The root, node depth 1, hashes the eight
    /// 32-byte leaf digests in leaf order, 256 bytes, its last block with both
    /// flags.
    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let mut digests = [0u8; LEAVES * OUT_LEN as usize];
        for (index, (leaf, buffer)) in self
            .leaves
            .iter_mut()
            .zip(self.buffers.iter_mut())
            .enumerate()
        {
            buffer[leaf.used..].fill(0);
            compress(
                &mut leaf.state,
                buffer,
                leaf.compressed + leaf.used as u64,
                true,
                index == LEAVES - 1,
            );
            let digest = &mut digests[index * OUT_LEN as usize..][..OUT_LEN as usize];
            for (bytes, word) in digest.chunks_exact_mut(4).zip(leaf.state) {
                bytes.copy_from_slice(&word.to_le_bytes());
            }
        }

        let mut root = initial_state(parameter(0, 1));
        let blocks = digests.len() / BLOCK;
        for (index, block) in digests.chunks_exact(BLOCK).enumerate() {
            let last = index + 1 == blocks;
            let block = block.try_into().expect("one block");
            compress(&mut root, block, ((index + 1) * BLOCK) as u64, last, last);
        }
        let mut out = [0; 32];
        for (bytes, word) in out.chunks_exact_mut(4).zip(root) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parameter block words of `blake2sp_init_leaf` and
    /// `blake2sp_init_root` in `blake2sp-ref.c`.
    #[test]
    fn parameter_blocks_match_the_reference_layout() {
        assert_eq!(
            parameter(0, 0),
            [0x0208_0020, 0, 0, 0x2000_0000, 0, 0, 0, 0]
        );
        assert_eq!(
            parameter(7, 0),
            [0x0208_0020, 0, 7, 0x2000_0000, 0, 0, 0, 0]
        );
        assert_eq!(
            parameter(0, 1),
            [0x0208_0020, 0, 0, 0x2001_0000, 0, 0, 0, 0]
        );
    }

    /// Blocks are dealt round-robin, and a full block is held until its leaf
    /// receives more input.
    #[test]
    fn deals_blocks_round_robin_and_holds_each_leafs_last_block() {
        let mut blake = Blake2sp256::new();
        let initial = blake.leaves.map(|leaf| leaf.state);
        blake.update(&[0x5a; 8 * BLOCK]).unwrap();
        assert_eq!(blake.current, 0);
        for leaf in &blake.leaves {
            assert_eq!((leaf.compressed, leaf.used), (0, BLOCK));
        }
        assert_eq!(blake.leaves.map(|leaf| leaf.state), initial);
        blake.update(b"x").unwrap();
        assert_eq!(blake.leaves[0].compressed, BLOCK as u64);
        assert_eq!(blake.leaves[0].used, 1);
        assert_ne!(blake.leaves[0].state, initial[0]);
        for leaf in &blake.leaves[1..] {
            assert_eq!((leaf.compressed, leaf.used), (0, BLOCK));
        }
    }

    #[test]
    fn rejects_an_overflowing_length_without_updating_state() {
        let mut blake = Blake2sp256::new();
        blake.len = u64::MAX - 1;
        assert_eq!(blake.update(b"a"), Ok(()));
        let state = blake.leaves.map(|leaf| leaf.state);
        assert_eq!(blake.update(b"bc"), Err(UpdateError::InputTooLong));
        assert_eq!(blake.len, u64::MAX);
        assert_eq!(blake.leaves[0].used, 1);
        assert_eq!(blake.leaves.map(|leaf| leaf.state), state);
    }
}
