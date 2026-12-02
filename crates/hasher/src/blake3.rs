//! BLAKE3 in its default hash mode with a 32-byte output, as specified in
//! "BLAKE3: one function, fast everywhere" (O'Connor, Aumasson, Neves and
//! Wilcox-O'Hearn). See the implementation guide at repository path `docs/blake3.md`.
//!
//! `Blake3::update` is sequential: chunks are compressed one after another
//! and merged into the tree as they complete. For multi-threaded hashing of one
//! stream, `subtree_cv` computes the chaining value of a complete power-of-two
//! subtree independently of the rest of the input (on any thread), and
//! `Blake3::push_subtree` merges it into the tree in input order. It offers no
//! keyed hash, key derivation or extended output.

use crate::UpdateError;

// The accelerated back end exists only with the `simd` feature on AArch64
// (NEON, `simd::blake3_aarch64`) and x86-64 (SSE2, `simd::blake3_x86_64`);
// each architecture's token is imported as `Vector`, and both compress four
// whole chunks at a time with `blake3_chunks4`. Without it, `Blake3` has no
// back-end field and every chunk goes through the portable `compress`.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Neon as Vector;
#[cfg(all(feature = "simd", target_arch = "x86_64"))]
use crate::simd::Sse2 as Vector;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) fn accelerated() -> bool {
    Vector::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) fn accelerated() -> bool {
    false
}

/// Digest length in bytes: the root chaining value, the default-length hash (section 2.1).
const OUT_LEN: usize = 32;
/// Block size in bytes (section 2.4).
pub(crate) const BLOCK_LEN: usize = 64;
/// Chunk size in bytes (section 2.1): 16 blocks.
pub(crate) const CHUNK_LEN: usize = 1024;
/// Chaining values the subtree stack can hold (section 5.4). Hash mode takes
/// inputs of at most 2^64 − 1 bytes (section 2.3), so at most 2^54 chunks and
/// at most 54 completed subtrees pending at once.
const MAX_DEPTH: usize = 54;

/// Domain-separation flags (section 2.2, Table 3). Hash mode uses only these four.
pub(crate) const CHUNK_START: u32 = 1 << 0;
pub(crate) const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

/// The constants IV_0 to IV_7 (section 2.2, Table 1), the same words as the BLAKE2s
/// IV and the SHA-256 initial hash value, defined once in `iv32.rs`. In hash mode
/// they are also the key words k_0 to k_7 (section 2.3).
pub(crate) use crate::iv32::IV;

/// The message word permutation applied after every round but the last (section 2.2, Table 2).
pub(crate) const MSG_PERMUTATION: [usize; 16] =
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Chunks per group of the back ends: one per 32-bit lane of a 128-bit
/// vector.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const LANES: usize = 4;

/// Bytes per group of the back ends.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const GROUP_LEN: usize = LANES * CHUNK_LEN;

/// The message word schedule the back ends use: `SCHEDULE[r][i]` is the
/// index of the original message word used as word `i` in round `r`, the
/// permutation of section 2.2 applied `r` times, so that a back end can
/// unroll the rounds with constant indices and never move message words.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SCHEDULE: [[usize; 16]; 7] = {
    let mut schedule = [[0; 16]; 7];
    let mut word = 0;
    while word < 16 {
        schedule[0][word] = word;
        word += 1;
    }
    let mut round = 1;
    while round < 7 {
        let mut word = 0;
        while word < 16 {
            schedule[round][word] = schedule[round - 1][MSG_PERMUTATION[word]];
            word += 1;
        }
        round += 1;
    }
    schedule
};

pub(crate) struct Blake3 {
    chunk: ChunkState,
    /// Chaining values of completed subtrees that still wait for a right
    /// sibling, smallest (most recent) last. Entries `stack_len..` are unused.
    stack: [[u32; 8]; MAX_DEPTH],
    stack_len: usize,
    /// Total input length in bytes; at most `u64::MAX`, the limit of section 2.3.
    len: u64,
    /// The four-chunk back end (NEON or SSE2), chosen once by `with_simd`;
    /// `None` runs the portable code.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    vector: Option<Vector>,
}

impl Blake3 {
    pub(crate) fn new() -> Self {
        Self {
            chunk: ChunkState::new(0),
            stack: [[0; 8]; MAX_DEPTH],
            stack_len: 0,
            len: 0,
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            vector: None,
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.vector = Vector::detect();
        }
        self
    }

    /// No accelerated back end is compiled in: the state keeps the portable code.
    #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    pub(crate) fn with_simd(self, _simd: bool) -> Self {
        self
    }

    /// Whether this state hashes with an accelerated back end.
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        return self.vector.is_some();
        #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
        return false;
    }

    /// `subtree_cv` with this state's back end, as a function the worker
    /// threads of `digest_reader_parallel` can share; it does not borrow the
    /// state.
    pub(crate) fn subtree_fn(&self) -> impl Fn(&[u8], u64) -> [u32; 8] + Sync + use<> {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        let vector = self.vector;
        move |bytes, first_chunk| {
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if let Some(vector) = vector {
                return subtree_cv_vector(vector, bytes, first_chunk);
            }
            subtree_cv(bytes, first_chunk)
        }
    }

    /// A state that has absorbed `len` bytes, `len` a multiple of
    /// `CHUNK_LEN`, with a consistent chunk counter and stack depth but
    /// meaningless chaining values. Only for tests of length limits.
    #[cfg(test)]
    pub(crate) fn with_len(len: u64) -> Self {
        let chunks = len / CHUNK_LEN as u64;
        assert_eq!(len % CHUNK_LEN as u64, 0);
        Self {
            chunk: ChunkState::new(chunks),
            stack: [[0; 8]; MAX_DEPTH],
            stack_len: chunks.count_ones() as usize,
            len,
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            vector: None,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(input.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.len = self
            .len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        while !input.is_empty() {
            // A full chunk is finished only once more input arrives, because the
            // last chunk of the message may need the ROOT flag in `finalize`.
            if self.chunk.len() == CHUNK_LEN {
                self.finish_chunk();
            }
            // With the back end, whole groups of four chunks that more input
            // follows go through it; the rest takes the portable path below.
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if input.len() > GROUP_LEN {
                if let (Some(vector), 0) = (self.vector, self.chunk.len()) {
                    input = self.update_groups(vector, input);
                    continue;
                }
            }
            let take = input.len().min(CHUNK_LEN - self.chunk.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
        Ok(())
    }

    /// Root finalization (sections 2.1 and 2.6): fold the current chunk's output into the
    /// pending subtrees from the smallest up, then compress the top node with ROOT.
    /// For an input of at most one chunk the top node is the chunk's last block.
    pub(crate) fn finalize(self) -> [u8; OUT_LEN] {
        let mut output = self.chunk.output();
        for left in self.stack[..self.stack_len].iter().rev() {
            output = parent_output(left, &output.chaining_value());
        }
        output.root_hash()
    }

    /// Total input length in bytes so far.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// Merges a complete subtree of `bytes` bytes, whose chaining value
    /// `subtree_cv` computed, into the tree as the next input.
    ///
    /// `bytes` is 2^k * `CHUNK_LEN` for some k >= 0 and the input so far is a
    /// multiple of `bytes` long, so the subtree is aligned to its own size. The
    /// caller guarantees that more input follows (at least one byte), because
    /// a subtree that turns out to be the whole tree, or its right edge, would
    /// need ROOT. Like `update`, an overflowing length is rejected without
    /// changing the state.
    pub(crate) fn push_subtree(&mut self, cv: [u32; 8], bytes: u64) -> Result<(), UpdateError> {
        let chunk_len = CHUNK_LEN as u64;
        debug_assert!(bytes >= chunk_len && (bytes / chunk_len).is_power_of_two());
        debug_assert_eq!(bytes % chunk_len, 0);
        debug_assert_eq!(self.len % bytes, 0);
        self.len = self
            .len
            .checked_add(bytes)
            .ok_or(UpdateError::InputTooLong)?;
        // An aligned length means the current chunk is either empty or full;
        // a full one waits for more input, which has now arrived.
        if self.chunk.len() == CHUNK_LEN {
            self.finish_chunk();
        }
        debug_assert_eq!(self.chunk.len(), 0);
        let total_chunks = self.len / chunk_len;
        // The subtree is one node at level k: only the merges above level k
        // remain, one per carry when its 2^k chunks are added to the count.
        let level = (bytes / chunk_len).trailing_zeros();
        push_merged(
            &mut self.stack,
            &mut self.stack_len,
            cv,
            total_chunks.trailing_zeros() - level,
        );
        self.chunk = ChunkState::new(total_chunks);
        Ok(())
    }

    /// Hashes whole groups of four chunks from the start of `input` with
    /// the back end, as long as more input follows the group, and pushes their
    /// chaining values in order. `self.chunk` is empty on entry and on
    /// return; returns the input not consumed, more than nothing.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    fn update_groups<'a>(&mut self, vector: Vector, mut input: &'a [u8]) -> &'a [u8] {
        debug_assert_eq!(self.chunk.len(), 0);
        let mut counter = self.chunk.counter;
        while input.len() > GROUP_LEN {
            let (group, rest) = input.split_first_chunk::<GROUP_LEN>().expect("a group");
            for cv in vector.blake3_chunks4(group, counter) {
                counter += 1;
                push_merged(
                    &mut self.stack,
                    &mut self.stack_len,
                    cv,
                    counter.trailing_zeros(),
                );
            }
            input = rest;
        }
        self.chunk = ChunkState::new(counter);
        input
    }

    /// Completes the full chunk waiting in `self.chunk`, pushes its chaining
    /// value and starts the next chunk.
    fn finish_chunk(&mut self) {
        let cv = self.chunk.output().chaining_value();
        let total_chunks = self.chunk.counter + 1;
        // A left subtree always holds a power-of-two number of chunks, so after
        // `total_chunks` chunks the number of trailing zero bits of
        // `total_chunks` is the number of merges (section 5.1).
        push_merged(
            &mut self.stack,
            &mut self.stack_len,
            cv,
            total_chunks.trailing_zeros(),
        );
        self.chunk = ChunkState::new(total_chunks);
    }
}

/// Merges `cv` with the top `merges` entries of the subtree stack, the most
/// recent first, then pushes the result (section 5.1).
fn push_merged(stack: &mut [[u32; 8]], stack_len: &mut usize, mut cv: [u32; 8], merges: u32) {
    for _ in 0..merges {
        *stack_len -= 1;
        cv = parent_output(&stack[*stack_len], &cv).chaining_value();
    }
    stack[*stack_len] = cv;
    *stack_len += 1;
}

/// The non-root chaining value of the complete subtree over `bytes`, which
/// holds 2^k whole chunks starting at chunk counter `first_chunk`, a multiple
/// of 2^k. ROOT is never set, so the result is only usable through
/// `Blake3::push_subtree`. Pure: it can run on any thread.
pub(crate) fn subtree_cv(bytes: &[u8], first_chunk: u64) -> [u32; 8] {
    let chunks = (bytes.len() / CHUNK_LEN) as u64;
    debug_assert!(bytes.len().is_multiple_of(CHUNK_LEN) && chunks.is_power_of_two());
    debug_assert_eq!(first_chunk % chunks, 0);
    let mut stack = [[0; 8]; MAX_DEPTH];
    let mut stack_len = 0;
    for (index, chunk) in (0u64..).zip(bytes.chunks_exact(CHUNK_LEN)) {
        let mut state = ChunkState::new(first_chunk + index);
        state.update(chunk);
        let cv = state.output().chaining_value();
        push_merged(&mut stack, &mut stack_len, cv, (index + 1).trailing_zeros());
    }
    debug_assert_eq!(stack_len, 1);
    stack[0]
}

/// `subtree_cv` with four chunks at a time through the back end. A subtree of
/// one or two chunks takes the portable path.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
fn subtree_cv_vector(vector: Vector, bytes: &[u8], first_chunk: u64) -> [u32; 8] {
    let chunks = (bytes.len() / CHUNK_LEN) as u64;
    debug_assert!(bytes.len().is_multiple_of(CHUNK_LEN) && chunks.is_power_of_two());
    debug_assert_eq!(first_chunk % chunks, 0);
    if bytes.len() < GROUP_LEN {
        return subtree_cv(bytes, first_chunk);
    }
    let mut stack = [[0; 8]; MAX_DEPTH];
    let mut stack_len = 0;
    let mut index = 0u64;
    for group in bytes.chunks_exact(GROUP_LEN) {
        let group = group.try_into().expect("a group");
        for cv in vector.blake3_chunks4(group, first_chunk + index) {
            index += 1;
            push_merged(&mut stack, &mut stack_len, cv, index.trailing_zeros());
        }
    }
    debug_assert_eq!(stack_len, 1);
    stack[0]
}

/// The state of the chunk being filled (section 2.4).
struct ChunkState {
    cv: [u32; 8],
    /// The chunk counter t: the index of this chunk in the input.
    counter: u64,
    block: [u8; BLOCK_LEN],
    /// Bytes held in `block`, 0 to `BLOCK_LEN`. A full block stays buffered until
    /// more input arrives, because the chunk's last block gets CHUNK_END.
    block_len: usize,
    blocks_compressed: usize,
}

impl ChunkState {
    fn new(counter: u64) -> Self {
        Self {
            cv: IV,
            counter,
            block: [0; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * self.blocks_compressed + self.block_len
    }

    /// CHUNK_START for the first block of the chunk, nothing for the others.
    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    /// Appends at most the rest of the chunk; the caller never passes more.
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len == BLOCK_LEN {
                let words = block_words(&self.block);
                self.cv = compress(
                    &self.cv,
                    &words,
                    self.counter,
                    BLOCK_LEN as u32,
                    self.start_flag(),
                );
                self.blocks_compressed += 1;
                self.block = [0; BLOCK_LEN];
                self.block_len = 0;
            }
            let take = input.len().min(BLOCK_LEN - self.block_len);
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    /// The chunk's final block, zero-padded, with CHUNK_END; ROOT is added later
    /// if this chunk is the whole input. The empty input is one empty block.
    fn output(&self) -> Output {
        Output {
            cv: self.cv,
            block: block_words(&self.block),
            counter: self.counter,
            block_len: self.block_len as u32,
            flags: self.start_flag() | CHUNK_END,
        }
    }
}

/// The inputs of a node's last compression, held back so that the caller can
/// compress it either as an inner node or with ROOT.
struct Output {
    cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        compress(
            &self.cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags,
        )
    }

    /// Sections 2.1 and 2.6: the root compression has ROOT set and counter 0
    /// (the chunk index of the only chunk, or a parent node's counter); its
    /// first eight words, little-endian, are the 32-byte hash.
    fn root_hash(&self) -> [u8; OUT_LEN] {
        let words = compress(&self.cv, &self.block, 0, self.block_len, self.flags | ROOT);
        let mut out = [0; OUT_LEN];
        for (bytes, word) in out.chunks_exact_mut(4).zip(words) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// A parent node (section 2.5): its block is the left child's chaining value
/// followed by the right child's, with counter 0, a full block length and PARENT.
fn parent_output(left: &[u32; 8], right: &[u32; 8]) -> Output {
    let mut block = [0; 16];
    block[..8].copy_from_slice(left);
    block[8..].copy_from_slice(right);
    Output {
        cv: IV,
        block,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

/// Sixteen little-endian message words from a 64-byte block.
fn block_words(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let mut words = [0; 16];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().expect("one BLAKE3 word"));
    }
    words
}

/// The compression function (section 2.2), truncated to the first eight output
/// words, which is all that hash mode with a 32-byte output uses.
fn compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(cv);
    v[8..12].copy_from_slice(&IV[..4]);
    v[12] = counter as u32;
    v[13] = (counter >> 32) as u32;
    v[14] = block_len;
    v[15] = flags;

    let mut m = *block;
    for round in 0..7 {
        if round > 0 {
            // A plain loop, not `MSG_PERMUTATION.map(..)`: the generic
            // `array::map` instance is not always inlined into this hot
            // function (see "One core" in `docs/benchmarks.md`).
            let mut permuted = [0; 16];
            for (word, &index) in permuted.iter_mut().zip(&MSG_PERMUTATION) {
                *word = m[index];
            }
            m = permuted;
        }
        // Columns, then diagonals.
        g(&mut v, 0, 4, 8, 12, m[0], m[1]);
        g(&mut v, 1, 5, 9, 13, m[2], m[3]);
        g(&mut v, 2, 6, 10, 14, m[4], m[5]);
        g(&mut v, 3, 7, 11, 15, m[6], m[7]);
        g(&mut v, 0, 5, 10, 15, m[8], m[9]);
        g(&mut v, 1, 6, 11, 12, m[10], m[11]);
        g(&mut v, 2, 7, 8, 13, m[12], m[13]);
        g(&mut v, 3, 4, 9, 14, m[14], m[15]);
    }

    let mut out = [0; 8];
    for (i, word) in out.iter_mut().enumerate() {
        *word = v[i] ^ v[i + 8];
    }
    out
}

/// The quarter-round function G (section 2.2) with rotations 16, 12, 8 and 7.
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_overflowing_length_without_updating_state() {
        let mut blake = Blake3::new();
        blake.len = u64::MAX - 1;
        assert_eq!(blake.update(b"a"), Ok(()));
        assert_eq!(blake.len, u64::MAX);
        let block = blake.chunk.block;
        assert_eq!(blake.chunk.block_len, 1);
        assert_eq!(blake.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(blake.len, u64::MAX);
        assert_eq!(blake.chunk.block_len, 1);
        assert_eq!(blake.chunk.block, block);
        assert_eq!(blake.chunk.cv, IV);
        assert_eq!(blake.stack_len, 0);
        assert_eq!(blake.update(&[]), Ok(()));
        assert_eq!(blake.len, u64::MAX);
    }

    #[test]
    fn the_largest_input_fits_the_chunk_counter_and_the_stack() {
        // u64::MAX bytes end in chunk 2^54 - 1, and the 2^54 - 1 chunks before it
        // leave 54 subtrees pending: exactly the stack capacity.
        let last_chunk = (u64::MAX - 1) / CHUNK_LEN as u64;
        assert_eq!(last_chunk, (1 << 54) - 1);
        assert_eq!(last_chunk.count_ones() as usize, MAX_DEPTH);
    }

    #[test]
    fn a_full_chunk_waits_for_more_input() {
        let mut blake = Blake3::new();
        blake.update(&[0; CHUNK_LEN]).unwrap();
        assert_eq!(blake.chunk.len(), CHUNK_LEN);
        assert_eq!(blake.chunk.block_len, BLOCK_LEN);
        assert_eq!(blake.stack_len, 0);
        blake.update(&[0]).unwrap();
        assert_eq!(blake.chunk.counter, 1);
        assert_eq!(blake.chunk.len(), 1);
        assert_eq!(blake.stack_len, 1);
    }

    #[test]
    fn completed_subtrees_merge_by_trailing_zero_bits() {
        let mut blake = Blake3::new();
        // The chunk being filled is never on the stack, so after `chunks` full
        // chunks `chunks - 1` are completed, and one subtree is pending per set
        // bit of that count.
        for chunks in 1..=17u64 {
            blake.update(&[0; CHUNK_LEN]).unwrap();
            assert_eq!(blake.chunk.counter, chunks - 1);
            assert_eq!(blake.stack_len, (chunks - 1).count_ones() as usize);
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn sequential(input: &[u8]) -> [u8; OUT_LEN] {
        let mut blake = Blake3::new();
        blake.update(input).unwrap();
        blake.finalize()
    }

    /// Feeds `input[..prefix]` with `update`, then aligned subtrees of
    /// `subtree` bytes through `subtree_cv` and `push_subtree` while more than
    /// one subtree's worth of input remains, then the rest with `update`.
    fn with_subtrees(input: &[u8], prefix: usize, subtree: usize) -> [u8; OUT_LEN] {
        let mut blake = Blake3::new();
        blake.update(&input[..prefix]).unwrap();
        let mut pos = prefix;
        assert_eq!(pos % subtree, 0);
        while input.len() - pos > subtree {
            let bytes = &input[pos..pos + subtree];
            let cv = subtree_cv(bytes, (pos / CHUNK_LEN) as u64);
            blake.push_subtree(cv, subtree as u64).unwrap();
            pos += subtree;
            assert_eq!(blake.len(), pos as u64);
        }
        blake.update(&input[pos..]).unwrap();
        blake.finalize()
    }

    #[test]
    fn pushed_subtrees_reproduce_the_sequential_digest() {
        for k in 0..4 {
            let subtree = CHUNK_LEN << k;
            for prefix_subtrees in 0..3 {
                // A prefix that is a whole number of subtrees leaves a full
                // chunk waiting in `self.chunk` (or nothing, for 0).
                let prefix = prefix_subtrees * subtree;
                for tail in [
                    1,
                    2,
                    CHUNK_LEN - 1,
                    CHUNK_LEN,
                    CHUNK_LEN + 1,
                    subtree,
                    subtree + 1,
                ] {
                    for subtrees in 0..6 {
                        let len = prefix + subtrees * subtree + tail;
                        let input = pattern(len);
                        assert_eq!(
                            with_subtrees(&input, prefix, subtree),
                            sequential(&input),
                            "k {k}, prefix {prefix}, len {len}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn push_subtree_flushes_a_waiting_full_chunk() {
        let input = pattern(4 * CHUNK_LEN + 5);
        let mut blake = Blake3::new();
        blake.update(&input[..2 * CHUNK_LEN]).unwrap();
        assert_eq!(blake.chunk.len(), CHUNK_LEN);
        assert_eq!(blake.stack_len, 1);
        let cv = subtree_cv(&input[2 * CHUNK_LEN..4 * CHUNK_LEN], 2);
        blake.push_subtree(cv, 2 * CHUNK_LEN as u64).unwrap();
        // Chunks 0 and 1 merged, then the pushed pair merged with them.
        assert_eq!(blake.stack_len, 1);
        assert_eq!(blake.chunk.counter, 4);
        assert_eq!(blake.chunk.len(), 0);
        blake.update(&input[4 * CHUNK_LEN..]).unwrap();
        assert_eq!(blake.finalize(), sequential(&input));
    }

    #[test]
    fn subtree_cv_of_one_chunk_is_the_chunk_chaining_value() {
        let input = pattern(CHUNK_LEN);
        let mut chunk = ChunkState::new(7);
        chunk.update(&input);
        assert_eq!(subtree_cv(&input, 7), chunk.output().chaining_value());
    }

    /// The back-end paths (NEON or SSE2) of `update` and `subtree_fn`
    /// against the portable code, and the invariants they must keep.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    mod vector {
        use super::*;

        fn accelerated() -> Blake3 {
            let blake = Blake3::new().with_simd(true);
            // Apple silicon has NEON and every x86-64 CPU has SSE2, so the
            // tests cannot pass vacuously there.
            if cfg!(any(target_os = "macos", target_arch = "x86_64")) {
                assert!(blake.is_accelerated(), "NEON or SSE2 is present");
            }
            blake
        }

        fn digest_in_pieces(input: &[u8], pieces: &[usize]) -> [u8; OUT_LEN] {
            let mut blake = accelerated();
            let mut pos = 0;
            for &piece in pieces.iter().cycle() {
                if pos == input.len() {
                    break;
                }
                let end = (pos + piece).min(input.len());
                blake.update(&input[pos..end]).unwrap();
                pos = end;
            }
            blake.finalize()
        }

        #[test]
        fn an_update_ending_on_a_group_boundary_leaves_the_last_chunk_waiting() {
            for chunks in [4, 5, 8, 9, 16, 17] {
                let mut blake = accelerated();
                blake.update(&pattern(chunks * CHUNK_LEN)).unwrap();
                let chunks = chunks as u64;
                assert_eq!(blake.chunk.counter, chunks - 1, "{chunks}");
                assert_eq!(blake.chunk.len(), CHUNK_LEN, "{chunks}");
                assert_eq!(blake.stack_len, (chunks - 1).count_ones() as usize);
                assert_eq!(blake.len(), chunks * CHUNK_LEN as u64);
            }
        }

        #[test]
        fn groups_keep_the_counter_and_the_stack_of_the_portable_code() {
            for len in [
                4097,
                5 * CHUNK_LEN + 1,
                8 * CHUNK_LEN + 1,
                33 * CHUNK_LEN - 1,
            ] {
                let input = pattern(len);
                let mut simd = accelerated();
                let mut plain = Blake3::new();
                simd.update(&input).unwrap();
                plain.update(&input).unwrap();
                assert_eq!(simd.chunk.counter, plain.chunk.counter, "{len}");
                assert_eq!(simd.chunk.len(), plain.chunk.len(), "{len}");
                assert_eq!(simd.chunk.cv, plain.chunk.cv, "{len}");
                assert_eq!(simd.stack_len, plain.stack_len, "{len}");
                assert_eq!(simd.stack, plain.stack, "{len}");
            }
        }

        #[test]
        fn groups_with_chunk_counters_above_two_to_the_32() {
            let input = pattern(9 * CHUNK_LEN + 5);
            for chunks in [(1u64 << 32) - 2, 1 << 32, (1 << 40) + 4] {
                let len = chunks * CHUNK_LEN as u64;
                let mut simd = Blake3::with_len(len);
                simd.vector = accelerated().vector;
                let mut plain = Blake3::with_len(len);
                simd.update(&input).unwrap();
                plain.update(&input).unwrap();
                assert_eq!(simd.chunk.counter, plain.chunk.counter, "{chunks}");
                assert_eq!(simd.stack_len, plain.stack_len, "{chunks}");
                assert_eq!(simd.stack, plain.stack, "{chunks}");
                assert_eq!(simd.finalize(), plain.finalize(), "{chunks}");
            }
        }

        #[test]
        fn lengths_around_group_boundaries_in_one_update() {
            let input = pattern(70 * CHUNK_LEN);
            for chunks in [1, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 32, 63, 64, 65] {
                for len in [
                    chunks * CHUNK_LEN - 1,
                    chunks * CHUNK_LEN,
                    chunks * CHUNK_LEN + 1,
                ] {
                    let mut blake = accelerated();
                    blake.update(&input[..len]).unwrap();
                    assert_eq!(blake.finalize(), sequential(&input[..len]), "{len}");
                }
            }
        }

        #[test]
        fn a_partial_chunk_before_a_large_update() {
            let input = pattern(20 * CHUNK_LEN + 3);
            for prior in [1, 63, 64, 1000, 1023, 1024, 1025, 2047, 4095, 4096, 4097] {
                let want = sequential(&input);
                let mut blake = accelerated();
                blake.update(&input[..prior]).unwrap();
                blake.update(&input[prior..]).unwrap();
                assert_eq!(blake.finalize(), want, "prior {prior}");
            }
        }

        #[test]
        fn many_small_and_odd_updates() {
            let input = pattern(13 * CHUNK_LEN + 77);
            let want = sequential(&input);
            for pieces in [
                &[1][..],
                &[63, 65],
                &[1024],
                &[4096],
                &[4097],
                &[5000, 1],
                &[8191, 3, 4096],
                &[CHUNK_LEN - 1, 3 * CHUNK_LEN + 2],
            ] {
                assert_eq!(digest_in_pieces(&input, pieces), want, "{pieces:?}");
            }
        }

        /// `with_subtrees` with the accelerated `subtree_fn` and updates.
        fn with_vector_subtrees(input: &[u8], prefix: usize, subtree: usize) -> [u8; OUT_LEN] {
            let mut blake = accelerated();
            let subtree_cv = blake.subtree_fn();
            blake.update(&input[..prefix]).unwrap();
            let mut pos = prefix;
            while input.len() - pos > subtree {
                let cv = subtree_cv(&input[pos..pos + subtree], (pos / CHUNK_LEN) as u64);
                blake.push_subtree(cv, subtree as u64).unwrap();
                pos += subtree;
            }
            blake.update(&input[pos..]).unwrap();
            blake.finalize()
        }

        #[test]
        fn vector_subtrees_and_updates_reproduce_the_sequential_digest() {
            for k in 0..6 {
                let subtree = CHUNK_LEN << k;
                assert_eq!(
                    accelerated().subtree_fn()(&pattern(subtree), 0),
                    subtree_cv(&pattern(subtree), 0),
                    "k {k}"
                );
                for prefix in [0, subtree, 2 * subtree] {
                    for tail in [1, CHUNK_LEN, 4 * CHUNK_LEN, 4 * CHUNK_LEN + 1, subtree + 1] {
                        for subtrees in [0, 1, 3] {
                            let len = prefix + subtrees * subtree + tail;
                            let input = pattern(len);
                            assert_eq!(
                                with_vector_subtrees(&input, prefix, subtree),
                                sequential(&input),
                                "k {k}, prefix {prefix}, len {len}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn push_subtree_rejects_an_overflowing_length_without_updating_state() {
        let mut blake = Blake3::new();
        blake.len = u64::MAX - (u64::MAX % 1024);
        let stack = blake.stack;
        assert_eq!(blake.push_subtree(IV, 1024), Err(UpdateError::InputTooLong));
        assert_eq!(blake.len, u64::MAX - (u64::MAX % 1024));
        assert_eq!(blake.stack_len, 0);
        assert_eq!(blake.stack, stack);
        assert_eq!(blake.chunk.counter, 0);
    }
}

/// Checks shared by the unit tests of the four-chunk back ends: their
/// `blake3_chunks4` against the portable chaining value of each chunk.
#[cfg(all(
    test,
    feature = "simd",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub(crate) mod back_end_tests {
    use super::{CHUNK_LEN, GROUP_LEN, LANES, MSG_PERMUTATION, SCHEDULE, subtree_cv};

    /// Deterministic pseudo-random bytes (xorshift64*).
    fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    }

    /// The portable chaining value of each chunk: `subtree_cv` of a single
    /// chunk is that chunk's chaining value.
    fn portable(group: &[u8], counter: u64) -> [[u32; 8]; LANES] {
        std::array::from_fn(|lane| {
            let chunk = &group[lane * CHUNK_LEN..(lane + 1) * CHUNK_LEN];
            subtree_cv(chunk, counter + lane as u64)
        })
    }

    #[test]
    fn schedule_is_the_permutation_applied_round_by_round() {
        assert_eq!(SCHEDULE[0], std::array::from_fn(|word| word));
        for round in 1..7 {
            for word in 0..16 {
                assert_eq!(
                    SCHEDULE[round][word],
                    SCHEDULE[round - 1][MSG_PERMUTATION[word]]
                );
            }
        }
        assert_eq!(GROUP_LEN, LANES * CHUNK_LEN);
    }

    /// `chunks4` on random groups, with chunk counters around the carry
    /// from the low into the high 32-bit counter word (the two words are
    /// separate vectors) and near the largest counters.
    pub(crate) fn check_random_groups(
        chunks4: impl Fn(&[u8; GROUP_LEN], u64) -> [[u32; 8]; LANES],
    ) {
        let counters = [
            0,
            1,
            4,
            1000,
            (1 << 32) - 4,
            (1 << 32) - 3,
            (1 << 32) - 2,
            (1 << 32) - 1,
            1 << 32,
            0x1234_5678_9abc_def0,
            (1 << 54) - 4,
            u64::MAX - 3,
        ];
        for (seed, &counter) in (1..).zip(&counters) {
            let input = random_bytes(seed, GROUP_LEN);
            let group: &[u8; GROUP_LEN] = input.as_slice().try_into().unwrap();
            assert_eq!(
                chunks4(group, counter),
                portable(&input, counter),
                "counter {counter:#x}"
            );
        }
    }

    /// Equal chunks with different counters must differ, and a change in
    /// one chunk changes only its lane.
    pub(crate) fn check_lanes_are_independent(
        chunks4: impl Fn(&[u8; GROUP_LEN], u64) -> [[u32; 8]; LANES],
    ) {
        let mut input = vec![0x5a; GROUP_LEN];
        let base = chunks4(input.as_slice().try_into().unwrap(), 8);
        assert_eq!(base, portable(&input, 8));
        for lane in 1..LANES {
            assert_ne!(base[lane], base[0]);
        }
        for lane in 0..LANES {
            for offset in [0, 1, 4, 15, 16, 63, 64, 512, CHUNK_LEN - 1] {
                let position = lane * CHUNK_LEN + offset;
                input[position] ^= 0x80;
                let changed = chunks4(input.as_slice().try_into().unwrap(), 8);
                assert_eq!(changed, portable(&input, 8), "lane {lane}, offset {offset}");
                for other in 0..LANES {
                    assert_eq!(changed[other] == base[other], other != lane);
                }
                input[position] ^= 0x80;
            }
        }
    }
}
