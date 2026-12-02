//! CRC-64/NVME, the 64-bit guard CRC of the NVM Express NVM Command Set
//! Specification (section 5.3.1.3 of revision 1.2) and the `CRC64NVME`
//! checksum of Amazon S3. See `docs/crc64-nvme.md`.
use crate::crc;

/// The catalogue's normal-form polynomial `0xad93d23594c93659`, bit-reversed
/// for the reflected (least significant bit first) register.
pub(crate) const POLYNOMIAL: u64 = 0xad93_d235_94c9_3659_u64.reverse_bits();

/// The slicing-by-8 tables, generated at compile time from `POLYNOMIAL`.
pub(crate) static TABLES: crc::Tables64 = crc::tables64(POLYNOMIAL);

// The accelerated back end exists only with the `simd` feature on AArch64
// (`PMULL`) and x86-64 (`PCLMULQDQ`). Without it, `Crc64Nvme` holds only the
// register and `update` and `partial` run the portable table loop directly.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Aes as Clmul;
#[cfg(all(feature = "simd", target_arch = "x86_64"))]
use crate::simd::Pclmulqdq as Clmul;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) fn accelerated() -> bool {
    Clmul::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) struct Crc64Nvme {
    register: u64,
    /// The carry-less multiply instructions (ARMv8 `PMULL` or x86
    /// `PCLMULQDQ`), chosen once by `with_simd`; `None` runs the portable
    /// table loop.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    clmul: Option<Clmul>,
}

impl Crc64Nvme {
    pub(crate) fn new() -> Self {
        Self {
            register: !0,
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            clmul: None,
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.clmul = Clmul::detect();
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
        return self.clmul.is_some();
        #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
        return false;
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        // The accelerated back end takes the whole update in one call.
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        if let Some(clmul) = self.clmul {
            self.register = clmul.crc64_nvme(self.register, bytes);
            return;
        }
        self.register = crc::update64(self.register, &TABLES, bytes);
    }
    pub(crate) fn finalize(self) -> u64 {
        !self.register
    }
    /// The register `bytes` leave from a zero register: the part of a block
    /// that does not depend on the register before it.
    pub(crate) fn partial(bytes: &[u8]) -> u64 {
        crc::update64(0, &TABLES, bytes)
    }
    /// `partial` with this state's back end, as a function the worker
    /// threads of `digest_reader_parallel` can share; it does not borrow the
    /// state.
    pub(crate) fn partial_fn(&self) -> impl Fn(&[u8]) -> u64 + Sync + use<> {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        let clmul = self.clmul;
        move |bytes| {
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            if let Some(clmul) = clmul {
                return clmul.crc64_nvme(0, bytes);
            }
            Self::partial(bytes)
        }
    }
    /// The factor `combine` takes for a block of `len` bytes.
    pub(crate) fn shift_factor(len: u64) -> u64 {
        crc::x_pow_8n_mod64(len, POLYNOMIAL)
    }
    /// Advances the register past a block whose `partial` is given, where
    /// `factor` is `shift_factor` of the block's length.
    pub(crate) fn combine(&mut self, partial: u64, factor: u64) {
        self.register = crc::mul_mod64(self.register, factor, POLYNOMIAL) ^ partial;
    }
}

#[cfg(test)]
mod tests {
    use super::{Crc64Nvme, POLYNOMIAL, TABLES};
    use crate::crc::{self, tests as helpers};

    fn bitwise(register: u64, bytes: &[u8]) -> u64 {
        crc::update_reflected64(register, POLYNOMIAL, bytes)
    }

    fn tables(register: u64, bytes: &[u8]) -> u64 {
        crc::update64(register, &TABLES, bytes)
    }

    #[test]
    fn reflected_polynomial_is_the_bit_reversed_normal_form() {
        assert_eq!(super::POLYNOMIAL, 0x9a6c_9329_ac4b_c9b5);
    }

    #[test]
    fn every_table_entry_equals_the_bitwise_computation() {
        for (zeros, table) in TABLES.iter().enumerate() {
            for (index, &entry) in table.iter().enumerate() {
                let mut block = vec![0; zeros + 1];
                block[0] = index as u8;
                assert_eq!(entry, bitwise(0, &block), "T[{zeros}][{index}]");
            }
        }
    }

    #[test]
    fn table_update_equals_the_bitwise_loop() {
        helpers::check_update(
            tables,
            bitwise,
            &[0, !0, 0x0123_4567_89ab_cdef, 0x8000_0000_0000_0001],
        );
    }

    #[test]
    fn combine_equals_sequential_update() {
        helpers::check_combine(
            tables,
            |a, b| crc::mul_mod64(a, b, POLYNOMIAL),
            |n| crc::x_pow_8n_mod64(n, POLYNOMIAL),
            1 << 63,
        );
        let input = helpers::random_bytes(3, 5000);
        let mut whole = Crc64Nvme::new();
        whole.update(&input);
        for split in [0, 1, 7, 8, 9, 1000, 4999, 5000] {
            let (head, tail) = input.split_at(split);
            let mut state = Crc64Nvme::new();
            state.update(head);
            state.combine(
                Crc64Nvme::partial(tail),
                Crc64Nvme::shift_factor(tail.len() as u64),
            );
            assert_eq!(state.register, whole.register, "split {split}");
        }
    }

    #[test]
    fn reference_lengths_through_both_implementations() {
        let cases = helpers::reference_lengths(include_str!(
            "../../../tests/vectors/crc64-nvme/reference-lengths.tsv"
        ));
        assert_eq!(cases.len(), 4161);
        let input = helpers::pattern(4160);
        for (len, expected) in cases {
            assert_eq!(!tables(!0, &input[..len]), expected, "{len}");
            assert_eq!(!bitwise(!0, &input[..len]), expected, "{len}");
        }
    }

    #[test]
    fn published_vectors_through_both_implementations() {
        let text = include_str!("../../../tests/vectors/crc64-nvme/published.tsv");
        let mut cases = 0;
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, input, len, crc, _source] = fields[..] else {
                panic!("invalid fixture line: {line:?}");
            };
            let len: usize = len.parse().unwrap();
            let message = if let Some(hex) = input.strip_prefix("hex:") {
                helpers::decode_hex(hex)
            } else if let Some(byte) = input.strip_prefix("fill:") {
                vec![u8::from_str_radix(byte, 16).unwrap(); len]
            } else if input == "increment" {
                (0..len).map(|i| (i % 256) as u8).collect()
            } else if input == "decrement" {
                (0..len).map(|i| 255 - (i % 256) as u8).collect()
            } else {
                panic!("unknown input form {input:?}");
            };
            assert_eq!(message.len(), len, "{name}");
            let expected = u64::from_str_radix(crc, 16).unwrap();
            assert_eq!(!tables(!0, &message), expected, "{name}");
            assert_eq!(!bitwise(!0, &message), expected, "{name}");
            cases += 1;
        }
        assert_eq!(cases, 6);
    }
}
