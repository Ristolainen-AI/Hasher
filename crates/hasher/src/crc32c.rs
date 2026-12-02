//! CRC-32C (Castagnoli, CRC-32/ISCSI) as specified in RFC 3720 section 12.1. See `docs/crc32c.md`.
use crate::crc;

pub(crate) const POLYNOMIAL: u32 = 0x82f63b78;

/// The slicing-by-8 tables, generated at compile time from `POLYNOMIAL`.
pub(crate) static TABLES: crc::Tables32 = crc::tables32(POLYNOMIAL);

// The accelerated back end exists only with the `simd` feature on AArch64
// (the ARMv8 CRC32 instructions, and PMULL folding for long updates) and
// x86-64 (the SSE4.2 CRC32 instruction). Without it, `Crc32c` holds only the
// register and `update` and `partial` run the portable table loop directly.
#[cfg(all(feature = "simd", target_arch = "x86_64"))]
use crate::simd::Sse42 as Crc;
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::crc32_aarch64::Instructions as Crc;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) fn accelerated() -> bool {
    Crc::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) struct Crc32c {
    register: u32,
    /// The CRC32 instructions and the PMULL folding (ARMv8) or the CRC32
    /// instruction (SSE4.2), chosen once by `with_simd`; `None` runs the
    /// portable table loop.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    crc: Option<Crc>,
}

impl Crc32c {
    pub(crate) fn new() -> Self {
        Self {
            register: !0,
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            crc: None,
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.crc = Crc::detect();
        }
        self
    }

    /// No accelerated back end is compiled in: the state keeps the portable code.
    #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    pub(crate) fn with_simd(self, _simd: bool) -> Self {
        self
    }

    /// Whether this state updates with an accelerated back end.
    pub(crate) fn is_accelerated(&self) -> bool {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        return self.crc.is_some();
        #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
        return false;
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        // The accelerated back end takes the whole update in one call.
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        if let Some(crc) = self.crc {
            self.register = crc.crc32c(self.register, bytes);
            return;
        }
        self.register = crc::update32(self.register, &TABLES, bytes);
    }
    pub(crate) fn finalize(self) -> u32 {
        !self.register
    }
    /// The register `bytes` leave from a zero register: the part of a block
    /// that does not depend on the register before it.
    pub(crate) fn partial(bytes: &[u8]) -> u32 {
        crc::update32(0, &TABLES, bytes)
    }
    /// `partial` with this state's back end, as a function the worker
    /// threads of `digest_reader_parallel` can share; it does not borrow the
    /// state.
    pub(crate) fn partial_fn(&self) -> impl Fn(&[u8]) -> u32 + Sync + use<> {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        let crc = self.crc;
        move |bytes| {
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if let Some(crc) = crc {
                return crc.crc32c(0, bytes);
            }
            Self::partial(bytes)
        }
    }
    /// The factor `combine` takes for a block of `len` bytes.
    pub(crate) fn shift_factor(len: u64) -> u32 {
        crc::x_pow_8n_mod32(len, POLYNOMIAL)
    }
    /// Advances the register past a block whose `partial` is given, where
    /// `factor` is `shift_factor` of the block's length.
    pub(crate) fn combine(&mut self, partial: u32, factor: u32) {
        self.register = crc::mul_mod32(self.register, factor, POLYNOMIAL) ^ partial;
    }
}

#[cfg(test)]
mod tests {
    use super::{Crc32c, POLYNOMIAL, TABLES};
    use crate::crc::{self, tests as helpers};

    fn bitwise(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update_reflected(register as u32, POLYNOMIAL, bytes))
    }

    fn tables(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update32(register as u32, &TABLES, bytes))
    }

    #[test]
    fn every_table_entry_equals_the_bitwise_computation() {
        for (zeros, table) in TABLES.iter().enumerate() {
            for (index, &entry) in table.iter().enumerate() {
                let mut block = vec![0; zeros + 1];
                block[0] = index as u8;
                assert_eq!(u64::from(entry), bitwise(0, &block), "T[{zeros}][{index}]");
            }
        }
    }

    #[test]
    fn table_update_equals_the_bitwise_loop() {
        helpers::check_update(tables, bitwise, &[0, !0 >> 32, 0x1234_5678, 0x8000_0001]);
    }

    #[test]
    fn combine_equals_sequential_update() {
        helpers::check_combine(
            tables,
            |a, b| u64::from(crc::mul_mod32(a as u32, b as u32, POLYNOMIAL)),
            |n| u64::from(crc::x_pow_8n_mod32(n, POLYNOMIAL)),
            1 << 31,
        );
        let input = helpers::random_bytes(3, 5000);
        let mut whole = Crc32c::new();
        whole.update(&input);
        for split in [0, 1, 7, 8, 9, 1000, 4999, 5000] {
            let (head, tail) = input.split_at(split);
            let mut state = Crc32c::new();
            state.update(head);
            state.combine(
                Crc32c::partial(tail),
                Crc32c::shift_factor(tail.len() as u64),
            );
            assert_eq!(state.register, whole.register, "split {split}");
        }
    }

    #[test]
    fn reference_lengths_through_both_implementations() {
        let cases = helpers::reference_lengths(include_str!(
            "../../../tests/vectors/crc32c/reference-lengths.tsv"
        ));
        assert_eq!(cases.len(), 4161);
        let input = helpers::pattern(4160);
        for (len, expected) in cases {
            let full = u64::from(!0u32);
            assert_eq!(tables(full, &input[..len]) ^ full, expected, "{len}");
            assert_eq!(bitwise(full, &input[..len]) ^ full, expected, "{len}");
        }
    }

    #[test]
    fn rfc3720_examples_through_both_implementations() {
        let text = include_str!("../../../tests/vectors/crc32c/rfc3720-b4.tsv");
        let mut cases = 0;
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, message, crc] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            let message = helpers::decode_hex(message);
            let expected = u64::from_str_radix(crc, 16).unwrap();
            let full = u64::from(!0u32);
            assert_eq!(tables(full, &message) ^ full, expected, "{name}");
            assert_eq!(bitwise(full, &message) ^ full, expected, "{name}");
            cases += 1;
        }
        assert_eq!(cases, 4);
    }
}
