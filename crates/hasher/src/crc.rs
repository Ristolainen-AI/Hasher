//! Engines shared by the CRCs: the reflected 32-bit slicing-by-8 loop for
//! `crc32` and `crc32c`, the reflected 64-bit one for `crc64-nvme` and
//! `crc64-xz`, the most-significant-bit-first 32-bit one for
//! `crc32-cksum`, and the byte-at-a-time 16-bit loops, most significant bit
//! first for `crc16-xmodem` and reflected for `crc16-modbus`, with the lookup
//! tables generated at compile time from each polynomial, and the GF(2)
//! arithmetic that combines the CRCs of consecutive blocks.
//!
//! Bit order: a reflected register holds in bit `i` (least significant first)
//! the coefficient of `x^(W - 1 - i)` for a register of `W` bits. An
//! MSB-first register holds in bit `i` the coefficient of `x^i`, and takes
//! each input byte most significant bit first. The bitwise loops of the tests
//! feed one bit at a time; the table loops give the same register for any
//! input and any split of it.
//!
//! Combining: feeding `n` zero bytes into register `r` gives `r * x^(8n) mod P`,
//! and the register update is linear over GF(2). So the register after a block
//! `B` of `n` bytes, from register `r`, is
//! `mul_mod(r, x^(8n) mod P) ^ update(0, B)`.

// ----- 32-bit -----------------------------------------------------------

/// Slicing-by-8 tables for a 32-bit CRC of either bit order. `T[0]` is the
/// classic byte table; `T[k][i]` is the register after `T[k - 1][i]` is fed
/// one zero byte.
#[cfg(any(feature = "crc32", feature = "crc32c", feature = "crc32-cksum"))]
pub(crate) type Tables32 = [[u32; 256]; 8];

/// Builds the slicing-by-8 tables of the reflected 32-bit `polynomial`.
#[cfg(any(feature = "crc32", feature = "crc32c"))]
pub(crate) const fn tables32(polynomial: u32) -> Tables32 {
    let mut tables = [[0u32; 256]; 8];
    let mut index = 0;
    while index < 256 {
        let mut register = index as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
            bit += 1;
        }
        tables[0][index] = register;
        index += 1;
    }
    let mut table = 1;
    while table < 8 {
        let mut index = 0;
        while index < 256 {
            let previous = tables[table - 1][index];
            tables[table][index] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            index += 1;
        }
        table += 1;
    }
    tables
}

/// Feeds `bytes` through a reflected 32-bit CRC register, eight bytes per
/// step through `tables`, the rest one byte at a time through `tables[0]`.
#[cfg(any(feature = "crc32", feature = "crc32c"))]
pub(crate) fn update32(mut register: u32, tables: &Tables32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let mut word = [0; 8];
        word.copy_from_slice(chunk);
        let word = u64::from_le_bytes(word) ^ u64::from(register);
        register = tables[7][(word & 0xff) as usize]
            ^ tables[6][((word >> 8) & 0xff) as usize]
            ^ tables[5][((word >> 16) & 0xff) as usize]
            ^ tables[4][((word >> 24) & 0xff) as usize]
            ^ tables[3][((word >> 32) & 0xff) as usize]
            ^ tables[2][((word >> 40) & 0xff) as usize]
            ^ tables[1][((word >> 48) & 0xff) as usize]
            ^ tables[0][(word >> 56) as usize];
    }
    for &byte in chunks.remainder() {
        register = (register >> 8) ^ tables[0][((register ^ u32::from(byte)) & 0xff) as usize];
    }
    register
}

/// `a * b mod P` for reflected 32-bit operands and the reflected `polynomial`.
#[cfg(any(feature = "crc32", feature = "crc32c"))]
pub(crate) fn mul_mod32(mut a: u32, mut b: u32, polynomial: u32) -> u32 {
    let mut product = 0;
    // Bit 31 of `b` is the coefficient of x^0; each step moves to the next
    // power and multiplies `a` by x.
    for _ in 0..32 {
        product ^= a & 0u32.wrapping_sub(b >> 31);
        b <<= 1;
        a = (a >> 1) ^ (polynomial & 0u32.wrapping_sub(a & 1));
    }
    product
}

/// `x^(8 * bytes) mod P` for the reflected 32-bit `polynomial`, by square and
/// multiply over the bits of `bytes`.
#[cfg(any(feature = "crc32", feature = "crc32c"))]
pub(crate) fn x_pow_8n_mod32(mut bytes: u64, polynomial: u32) -> u32 {
    let mut result = 1 << 31; // x^0
    let mut power = 1 << (31 - 8); // x^8
    while bytes != 0 {
        if bytes & 1 != 0 {
            result = mul_mod32(result, power, polynomial);
        }
        power = mul_mod32(power, power, polynomial);
        bytes >>= 1;
    }
    result
}

/// Feed `bytes` through a reflected 32-bit CRC register, one bit at a time.
/// `polynomial` is the reflected (bit-reversed) generator polynomial. The
/// reference the tables are checked against.
#[cfg(all(test, any(feature = "crc32", feature = "crc32c")))]
pub(crate) fn update_reflected(mut register: u32, polynomial: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        register ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
        }
    }
    register
}

// ----- 32-bit, most significant bit first --------------------------------
//
// Only `crc32-cksum` uses these today. They mirror the reflected 32-bit items
// above with the shifts reversed and the input read big-endian.

/// Builds the slicing-by-8 tables of the MSB-first 32-bit `polynomial`, the
/// generator without its `x^32` term in the usual (not bit-reversed) form.
#[cfg(feature = "crc32-cksum")]
pub(crate) const fn tables32_msb(polynomial: u32) -> Tables32 {
    let mut tables = [[0u32; 256]; 8];
    let mut index = 0;
    while index < 256 {
        let mut register = (index as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(register >> 31);
            register = (register << 1) ^ (polynomial & mask);
            bit += 1;
        }
        tables[0][index] = register;
        index += 1;
    }
    let mut table = 1;
    while table < 8 {
        let mut index = 0;
        while index < 256 {
            let previous = tables[table - 1][index];
            tables[table][index] = (previous << 8) ^ tables[0][(previous >> 24) as usize];
            index += 1;
        }
        table += 1;
    }
    tables
}

/// Feeds `bytes` through an MSB-first 32-bit CRC register, eight bytes per
/// step through `tables`, the rest one byte at a time through `tables[0]`.
#[cfg(feature = "crc32-cksum")]
pub(crate) fn update32_msb(mut register: u32, tables: &Tables32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let mut word = [0; 8];
        word.copy_from_slice(chunk);
        // The first byte is the most significant and has the most zero bytes
        // after it within the word.
        let word = u64::from_be_bytes(word) ^ (u64::from(register) << 32);
        register = tables[7][(word >> 56) as usize]
            ^ tables[6][((word >> 48) & 0xff) as usize]
            ^ tables[5][((word >> 40) & 0xff) as usize]
            ^ tables[4][((word >> 32) & 0xff) as usize]
            ^ tables[3][((word >> 24) & 0xff) as usize]
            ^ tables[2][((word >> 16) & 0xff) as usize]
            ^ tables[1][((word >> 8) & 0xff) as usize]
            ^ tables[0][(word & 0xff) as usize];
    }
    for &byte in chunks.remainder() {
        register = (register << 8) ^ tables[0][((register >> 24) ^ u32::from(byte)) as usize];
    }
    register
}

/// `a * b mod P` for MSB-first 32-bit operands and the MSB-first `polynomial`.
#[cfg(feature = "crc32-cksum")]
pub(crate) fn mul_mod32_msb(mut a: u32, mut b: u32, polynomial: u32) -> u32 {
    let mut product = 0;
    // Bit 0 of `b` is the coefficient of x^0; each step moves to the next
    // power and multiplies `a` by x.
    for _ in 0..32 {
        product ^= a & 0u32.wrapping_sub(b & 1);
        b >>= 1;
        a = (a << 1) ^ (polynomial & 0u32.wrapping_sub(a >> 31));
    }
    product
}

/// `x^(8 * bytes) mod P` for the MSB-first 32-bit `polynomial`, by square and
/// multiply over the bits of `bytes`.
#[cfg(feature = "crc32-cksum")]
pub(crate) fn x_pow_8n_mod32_msb(mut bytes: u64, polynomial: u32) -> u32 {
    let mut result = 1; // x^0
    let mut power = 1 << 8; // x^8
    while bytes != 0 {
        if bytes & 1 != 0 {
            result = mul_mod32_msb(result, power, polynomial);
        }
        power = mul_mod32_msb(power, power, polynomial);
        bytes >>= 1;
    }
    result
}

/// Feed `bytes` through an MSB-first 32-bit CRC register, one bit at a time,
/// each byte most significant bit first. The reference the tables are checked
/// against.
#[cfg(all(test, feature = "crc32-cksum"))]
pub(crate) fn update_msb_first(mut register: u32, polynomial: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        register ^= u32::from(byte) << 24;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(register >> 31);
            register = (register << 1) ^ (polynomial & mask);
        }
    }
    register
}

// ----- 64-bit -----------------------------------------------------------
//
// Every reflected 64-bit CRC joins the `any` lists below.

/// Slicing-by-8 tables for a reflected 64-bit CRC, built as for `Tables32`.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) type Tables64 = [[u64; 256]; 8];

/// Builds the slicing-by-8 tables of the reflected 64-bit `polynomial`.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) const fn tables64(polynomial: u64) -> Tables64 {
    let mut tables = [[0u64; 256]; 8];
    let mut index = 0;
    while index < 256 {
        let mut register = index as u64;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u64.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
            bit += 1;
        }
        tables[0][index] = register;
        index += 1;
    }
    let mut table = 1;
    while table < 8 {
        let mut index = 0;
        while index < 256 {
            let previous = tables[table - 1][index];
            tables[table][index] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            index += 1;
        }
        table += 1;
    }
    tables
}

/// Feeds `bytes` through a reflected 64-bit CRC register, eight bytes per
/// step through `tables`, the rest one byte at a time through `tables[0]`.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) fn update64(mut register: u64, tables: &Tables64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let mut word = [0; 8];
        word.copy_from_slice(chunk);
        let word = u64::from_le_bytes(word) ^ register;
        register = tables[7][(word & 0xff) as usize]
            ^ tables[6][((word >> 8) & 0xff) as usize]
            ^ tables[5][((word >> 16) & 0xff) as usize]
            ^ tables[4][((word >> 24) & 0xff) as usize]
            ^ tables[3][((word >> 32) & 0xff) as usize]
            ^ tables[2][((word >> 40) & 0xff) as usize]
            ^ tables[1][((word >> 48) & 0xff) as usize]
            ^ tables[0][(word >> 56) as usize];
    }
    for &byte in chunks.remainder() {
        register = (register >> 8) ^ tables[0][((register ^ u64::from(byte)) & 0xff) as usize];
    }
    register
}

/// `a * b mod P` for reflected 64-bit operands and the reflected `polynomial`.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) fn mul_mod64(mut a: u64, mut b: u64, polynomial: u64) -> u64 {
    let mut product = 0;
    // Bit 63 of `b` is the coefficient of x^0.
    for _ in 0..64 {
        product ^= a & 0u64.wrapping_sub(b >> 63);
        b <<= 1;
        a = (a >> 1) ^ (polynomial & 0u64.wrapping_sub(a & 1));
    }
    product
}

/// `x^(8 * bytes) mod P` for the reflected 64-bit `polynomial`.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) fn x_pow_8n_mod64(mut bytes: u64, polynomial: u64) -> u64 {
    let mut result = 1 << 63; // x^0
    let mut power = 1 << (63 - 8); // x^8
    while bytes != 0 {
        if bytes & 1 != 0 {
            result = mul_mod64(result, power, polynomial);
        }
        power = mul_mod64(power, power, polynomial);
        bytes >>= 1;
    }
    result
}

/// Feed `bytes` through a reflected 64-bit CRC register, one bit at a time.
/// `polynomial` is the reflected (bit-reversed) generator polynomial. The
/// reference the tables are checked against.
#[cfg(all(test, any(feature = "crc64-nvme", feature = "crc64-xz")))]
pub(crate) fn update_reflected64(mut register: u64, polynomial: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        register ^= u64::from(byte);
        for _ in 0..8 {
            let mask = 0u64.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
        }
    }
    register
}

// ----- 16-bit ------------------------------------------------------------
//
// One 256-entry table and one byte per step: no slicing and no combine
// helpers. The MSB-first items serve `crc16-xmodem` and the reflected ones
// `crc16-modbus`; every 16-bit CRC of either bit order joins its gate.

/// The byte table of a 16-bit CRC of either bit order: entry `i` is the
/// register after the byte `i` is fed into a zero register.
#[cfg(any(feature = "crc16-xmodem", feature = "crc16-modbus"))]
pub(crate) type Table16 = [u16; 256];

/// Builds the byte table of the MSB-first 16-bit `polynomial`, the generator
/// without its `x^16` term in the usual (not bit-reversed) form.
#[cfg(feature = "crc16-xmodem")]
pub(crate) const fn table16_msb(polynomial: u16) -> Table16 {
    let mut table = [0u16; 256];
    let mut index = 0;
    while index < 256 {
        let mut register = (index as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u16.wrapping_sub(register >> 15);
            register = (register << 1) ^ (polynomial & mask);
            bit += 1;
        }
        table[index] = register;
        index += 1;
    }
    table
}

/// Feeds `bytes` through an MSB-first 16-bit CRC register, one byte at a
/// time through `table`.
#[cfg(feature = "crc16-xmodem")]
pub(crate) fn update16_msb(mut register: u16, table: &Table16, bytes: &[u8]) -> u16 {
    for &byte in bytes {
        register = (register << 8) ^ table[usize::from((register >> 8) as u8 ^ byte)];
    }
    register
}

/// Feed `bytes` through an MSB-first 16-bit CRC register, one bit at a time,
/// each byte most significant bit first. The reference the table is checked
/// against.
#[cfg(all(test, feature = "crc16-xmodem"))]
pub(crate) fn update_msb_first16(mut register: u16, polynomial: u16, bytes: &[u8]) -> u16 {
    for &byte in bytes {
        register ^= u16::from(byte) << 8;
        for _ in 0..8 {
            let mask = 0u16.wrapping_sub(register >> 15);
            register = (register << 1) ^ (polynomial & mask);
        }
    }
    register
}

/// Builds the byte table of the reflected 16-bit `polynomial`.
#[cfg(feature = "crc16-modbus")]
pub(crate) const fn table16(polynomial: u16) -> Table16 {
    let mut table = [0u16; 256];
    let mut index = 0;
    while index < 256 {
        let mut register = index as u16;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u16.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
            bit += 1;
        }
        table[index] = register;
        index += 1;
    }
    table
}

/// Feeds `bytes` through a reflected 16-bit CRC register, one byte at a time
/// through `table`.
#[cfg(feature = "crc16-modbus")]
pub(crate) fn update16(mut register: u16, table: &Table16, bytes: &[u8]) -> u16 {
    for &byte in bytes {
        register = (register >> 8) ^ table[usize::from(register as u8 ^ byte)];
    }
    register
}

/// Feed `bytes` through a reflected 16-bit CRC register, one bit at a time.
/// `polynomial` is the reflected (bit-reversed) generator polynomial. The
/// reference the table is checked against.
#[cfg(all(test, feature = "crc16-modbus"))]
pub(crate) fn update_reflected16(mut register: u16, polynomial: u16, bytes: &[u8]) -> u16 {
    for &byte in bytes {
        register ^= u16::from(byte);
        for _ in 0..8 {
            let mask = 0u16.wrapping_sub(register & 1);
            register = (register >> 1) ^ (polynomial & mask);
        }
    }
    register
}

#[cfg(test)]
pub(crate) mod tests {
    /// A small deterministic generator (SplitMix64) for test inputs.
    pub(crate) fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                (z ^ (z >> 31)) as u8
            })
            .collect()
    }

    pub(crate) fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    /// Parses a `reference-lengths.tsv` file into (length, value) pairs.
    pub(crate) fn reference_lengths(text: &str) -> Vec<(usize, u64)> {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let (len, hex) = line.split_once('\t').unwrap();
                (len.parse().unwrap(), u64::from_str_radix(hex, 16).unwrap())
            })
            .collect()
    }

    #[cfg(any(feature = "crc32c", feature = "crc64-nvme"))]
    pub(crate) fn decode_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Lengths of the random inputs, past several multiples of eight.
    pub(crate) const RANDOM_LENGTHS: [usize; 6] = [301, 1000, 4095, 4096, 4097, 65_543];

    /// Checks a table-driven `update` against the bitwise `reference` for one
    /// CRC width, widened to `u64`.
    pub(crate) fn check_update(
        update: impl Fn(u64, &[u8]) -> u64,
        reference: impl Fn(u64, &[u8]) -> u64,
        starts: &[u64],
    ) {
        let input = random_bytes(1, 300);
        for &start in starts {
            for len in 0..=300 {
                assert_eq!(
                    update(start, &input[..len]),
                    reference(start, &input[..len]),
                    "start {start:x}, len {len}"
                );
            }
        }
        for (seed, len) in RANDOM_LENGTHS.into_iter().enumerate() {
            let input = random_bytes(seed as u64 + 100, len);
            for &start in starts {
                assert_eq!(update(start, &input), reference(start, &input), "{len}");
            }
        }
        let input = random_bytes(7, 100);
        for &start in starts {
            let whole = reference(start, &input);
            for split in 0..=input.len() {
                let (head, tail) = input.split_at(split);
                assert_eq!(update(update(start, head), tail), whole, "split {split}");
            }
        }
    }

    /// Checks `update(r, B) == mul(r, x^(8n)) ^ update(0, B)` and the
    /// exponent identities for one CRC width, widened to `u64`.
    #[cfg(any(
        feature = "crc32",
        feature = "crc32c",
        feature = "crc64-nvme",
        feature = "crc32-cksum",
        feature = "crc64-xz"
    ))]
    pub(crate) fn check_combine(
        update: impl Fn(u64, &[u8]) -> u64,
        mul: impl Fn(u64, u64) -> u64,
        pow: impl Fn(u64) -> u64,
        one: u64,
    ) {
        assert_eq!(pow(0), one);
        for (index, len) in [0, 1, 7, 8, 9, 63, 64, 65, 255, 4096]
            .into_iter()
            .enumerate()
        {
            let block = random_bytes(index as u64 + 500, len);
            for start in [0, 1, one, 0xdead_beef, !0] {
                let start = start & (one | (one - 1));
                let shifted = mul(start, pow(len as u64)) ^ update(0, &block);
                assert_eq!(shifted, update(start, &block), "len {len}, start {start:x}");
            }
        }
        // x^(8(a+b)) = x^(8a) * x^(8b), including one large exponent.
        let large = 1u64 << 40;
        for (a, b) in [(1, 1), (7, 9), (4096, 4096), (large, 3), (large - 1, 1)] {
            assert_eq!(pow(a + b), mul(pow(a), pow(b)), "{a} + {b}");
        }
        // Squaring: x^(16 * 2^39) is the square of x^(8 * 2^39) and so on.
        assert_eq!(pow(large), mul(pow(large / 2), pow(large / 2)));
        assert_eq!(pow(u64::MAX), mul(pow(u64::MAX - 1), pow(1)));
        // Multiplication by x^0 is the identity, by zero is zero.
        for value in [0, 1, 0x1234_5678, one, one | (one - 1)] {
            assert_eq!(mul(value, one), value);
            assert_eq!(mul(value, 0), 0);
        }
    }

    #[cfg(any(feature = "crc32", feature = "crc32c"))]
    #[test]
    fn mul_mod32_is_commutative_and_distributive() {
        let polynomial = 0xedb8_8320;
        let values = random_bytes(9, 48);
        let words = values
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
            .collect::<Vec<_>>();
        for window in words.windows(3) {
            let [a, b, c] = window else { unreachable!() };
            let mul = |x, y| super::mul_mod32(x, y, polynomial);
            assert_eq!(mul(*a, *b), mul(*b, *a));
            assert_eq!(mul(*a, b ^ c), mul(*a, *b) ^ mul(*a, *c));
        }
    }
}
