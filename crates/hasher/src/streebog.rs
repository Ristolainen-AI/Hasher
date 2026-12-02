//! Streebog, the hash function of GOST R 34.11-2012, as RFC 6986 specifies
//! it, with the 256-bit hash code. See the implementation guide at repository
//! path `docs/streebog-256.md`.
//!
//! Byte order. The standard writes every vector as a binary string
//! a_(n-1)..a_0 and prints it in hexadecimal most significant first. A
//! message is the byte string read so that its first byte is the lowest byte
//! a_0 (RFC 6986's message M1, "0123...2", is printed as `3231...30`), and
//! the 512-bit state is held as eight `u64` words, word i holding bytes 8i
//! to 8i + 7 little-endian. The hash code is likewise written lowest byte
//! first, which is what the OpenSSL GOST engine, rhash, the Linux kernel and
//! `gost12sum` print: the RFC's printed values with their bytes reversed.
//!
//! The module is written so that Streebog-512 could join it with the IV 0^512
//! and no truncation; only the 256-bit function is offered.

/// A 512-bit vector: eight 64-bit words, least significant first.
type V512 = [u64; 8];

/// The block length in bytes: 512 bits.
const BLOCK_LEN: usize = 64;

/// The initializing value of the 256-bit function, (00000001)^64 (RFC 6986
/// section 6.1): every byte `01`.
const IV_256: V512 = [0x0101_0101_0101_0101; 8];

/// The substitution Pi' of RFC 6986 section 6.2, Pi'(0) to Pi'(255).
const PI: [u8; 256] = [
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 233, 119, 240, 219,
    147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193, 249, 24, 101, 90, 226, 92, 239, 33, 129,
    28, 60, 66, 139, 1, 142, 79, 5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212,
    211, 31, 235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204, 181, 112,
    14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161, 150, 41, 16, 123, 154,
    199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198,
    128, 195, 189, 13, 87, 223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185,
    3, 224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 167, 151, 96, 115,
    30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 173, 69, 70, 146, 39, 94, 85, 47, 140, 163,
    165, 125, 105, 213, 149, 59, 7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217,
    231, 137, 225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 32, 113,
    103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 89, 166, 116, 210, 230, 244,
    180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
];

/// The rows A[0] to A[63] of the matrix A of RFC 6986 section 6.4, each the
/// 64-bit row Vec_4(a_(j, 15))||...||Vec_4(a_(j, 0)) as an integer.
const A: [u64; 64] = [
    0x8e20_faa7_2ba0_b470,
    0x4710_7ddd_9b50_5a38,
    0xad08_b0e0_c328_2d1c,
    0xd804_5870_ef14_980e,
    0x6c02_2c38_f90a_4c07,
    0x3601_161c_f205_268d,
    0x1b8e_0b0e_798c_13c8,
    0x8347_8b07_b246_8764,
    0xa011_d380_818e_8f40,
    0x5086_e740_ce47_c920,
    0x2843_fd20_67ad_ea10,
    0x14af_f010_bdd8_7508,
    0x0ad9_7808_d06c_b404,
    0x05e2_3c04_6836_5a02,
    0x8c71_1e02_341b_2d01,
    0x46b6_0f01_1a83_988e,
    0x90da_b52a_387a_e76f,
    0x486d_d415_1c3d_fdb9,
    0x24b8_6a84_0e90_f0d2,
    0x125c_3542_0748_7869,
    0x092e_9421_8d24_3cba,
    0x8a17_4a9e_c812_1e5d,
    0x4585_254f_6409_0fa0,
    0xaccc_9ca9_328a_8950,
    0x9d4d_f05d_5f66_1451,
    0xc0a8_78a0_a133_0aa6,
    0x6054_3c50_de97_0553,
    0x302a_1e28_6fc5_8ca7,
    0x1815_0f14_b9ec_46dd,
    0x0c84_890a_d276_23e0,
    0x0642_ca05_693b_9f70,
    0x0321_658c_ba93_c138,
    0x8627_5df0_9ce8_aaa8,
    0x439d_a078_4e74_5554,
    0xafc0_503c_273a_a42a,
    0xd960_281e_9d1d_5215,
    0xe230_140f_c080_2984,
    0x7118_0a89_6040_9a42,
    0xb60c_05ca_3020_4d21,
    0x5b06_8c65_1810_a89e,
    0x456c_3488_7a38_05b9,
    0xac36_1a44_3d1c_8cd2,
    0x561b_0d22_900e_4669,
    0x2b83_8811_4807_23ba,
    0x9bcf_4486_248d_9f5d,
    0xc3e9_2243_12c8_c1a0,
    0xeffa_11af_0964_ee50,
    0xf97d_86d9_8a32_7728,
    0xe4fa_2054_a80b_329c,
    0x727d_102a_548b_194e,
    0x39b0_0815_2acb_8227,
    0x9258_0484_15eb_419d,
    0x492c_0242_84fb_aec0,
    0xaa16_0121_42f3_5760,
    0x550b_8e9e_21f7_a530,
    0xa48b_474f_9ef5_dc18,
    0x70a6_a56e_2440_598e,
    0x3853_dc37_1220_a247,
    0x1ca7_6e95_0910_51ad,
    0x0edd_37c4_8a08_a6d8,
    0x07e0_9562_4504_536c,
    0x8d70_c431_ac02_a736,
    0xc838_6296_5601_dd1b,
    0x641c_314b_2b8e_e083,
];

/// The iteration constants C[1] to C[12] of RFC 6986 section 6.5, each as
/// eight 64-bit words, least significant first.
const C: [[u64; 8]; 12] = [
    [
        0xdd80_6559_f2a6_4507,
        0x0576_7436_cc74_4d23,
        0xa242_2a08_a460_d315,
        0x4b7c_e091_9267_6901,
        0x714e_b88d_7585_c4fc,
        0x2f6a_7643_2e45_d016,
        0xebcb_2f81_c065_7c1f,
        0xb108_5bda_1eca_dae9,
    ],
    [
        0xe679_0470_21b1_9bb7,
        0x55dd_a21b_d7cb_cd56,
        0x5cb5_61c2_db0a_a7ca,
        0x9ab5_176b_12d6_9958,
        0x61d5_5e0f_16b5_0131,
        0xf3fe_ea72_0a23_2b98,
        0x4fe3_9d46_0f70_b5d7,
        0x6fa3_b58a_a99d_2f1a,
    ],
    [
        0x991e_96f5_0aba_0ab2,
        0xc2b6_f443_867a_db31,
        0xc1c9_3a37_6062_db09,
        0xd3e2_0fe4_9035_9eb1,
        0xf2ea_7514_b129_7b7b,
        0x06f1_5e5f_529c_1f8b,
        0x0a39_fc28_6a3d_8435,
        0xf574_dcac_2bce_2fc7,
    ],
    [
        0x220c_bebc_84e3_d12e,
        0x3453_eaa1_93e8_37f1,
        0xd8b7_1333_9352_03be,
        0xa9d7_2c82_ed03_d675,
        0x9d72_1cad_685e_353f,
        0x488e_857e_335c_3c7d,
        0xf948_e1a0_5d71_e4dd,
        0xef1f_dfb3_e815_66d2,
    ],
    [
        0x6017_58fd_7c6c_fe57,
        0x7a56_a27e_a9ea_63f5,
        0xdfff_00b7_2327_1a16,
        0xbfcd_1747_253a_f5a3,
        0x359e_35d7_800f_ffbd,
        0x7f15_1c1f_1686_104a,
        0x9a3f_410c_6ca9_2363,
        0x4bea_6bac_ad47_4799,
    ],
    [
        0xfa68_407a_4664_7d6e,
        0xbf71_c572_3690_4f35,
        0x0af2_1f66_c2be_c6b6,
        0xcffa_a6b7_1c9a_b7b4,
        0x187f_9ab4_9af0_8ec6,
        0x2d66_c4f9_5142_a46c,
        0x6fa4_c33b_7a30_39c0,
        0xae4f_aeae_1d3a_d3d9,
    ],
    [
        0x8886_564d_3a14_d493,
        0x3517_454c_a23c_4af3,
        0x0647_6983_284a_0504,
        0x0992_abc5_2d82_2c37,
        0xd347_3e33_197a_93c9,
        0x399e_c6c7_e6bf_87c9,
        0x51ac_86fe_bf24_0954,
        0xf4c7_0e16_eeaa_c5ec,
    ],
    [
        0xa47f_0dd4_bf02_e71e,
        0x36ac_c235_5951_a8d9,
        0x69d1_8d2b_d1a5_c42f,
        0xf489_2bcb_929b_0690,
        0x89b4_443b_4ddb_c49a,
        0x4eb7_f871_9c36_de1e,
        0x03e7_aa02_0c6e_4141,
        0x9b1f_5b42_4d93_c9a7,
    ],
    [
        0x7261_4451_8323_5adb,
        0x0e38_dc92_cb1f_2a60,
        0x7b2b_8a9a_a607_9c54,
        0x800a_440b_dbb2_ceb1,
        0x3cd9_55b7_e00d_0984,
        0x3a7d_3a1b_2589_4224,
        0x944c_9ad8_ec16_5fde,
        0x378f_5a54_1631_229b,
    ],
    [
        0x74b4_c7fb_9845_9ced,
        0x3698_fad1_153b_b6c3,
        0x7a1e_6c30_3b76_52f4,
        0x9fe7_6702_af69_334b,
        0x1fff_e18a_1b33_6103,
        0x8941_e71c_ff8a_78db,
        0x382a_e548_b2e4_f3f3,
        0xabbe_dea6_8005_6f52,
    ],
    [
        0x6bca_a4cd_81f3_2d1b,
        0xdea2_594a_c06f_d85d,
        0xefba_cd1d_7d47_6e98,
        0x8a1d_71ef_ea48_b9ca,
        0x2001_8021_1484_6679,
        0xd8fa_6bbb_ebab_0761,
        0x3002_c6cd_635a_fe94,
        0x7bcd_9ed0_efc8_89fb,
    ],
    [
        0x48bc_924a_f11b_d720,
        0xfaf4_17d5_d9b2_1b99,
        0xe71d_a4aa_88e1_2852,
        0x5d80_ef9d_1891_cc86,
        0xf820_12d4_3021_9f9b,
        0xcda4_3c32_bcdf_1d77,
        0xd213_80b0_0449_b17a,
        0x378e_e767_f116_31ba,
    ],
];

/// l(x) of RFC 6986 section 6.4: the product of the 64-bit vector x with the
/// matrix A, the XOR of the rows A[63 - i] for every set bit i of x.
const fn linear(x: u64) -> u64 {
    let mut out = 0;
    let mut i = 0;
    while i < 64 {
        if (x >> i) & 1 == 1 {
            out ^= A[63 - i];
        }
        i += 1;
    }
    out
}

/// The transformations S, P and L combined (`LPS`), as eight tables:
/// `LPS_TABLES[b][x]` is l(Pi'(x) << 8b). After S and P, byte b of output
/// word w is Pi'(byte 8b + w of the input) (P is the transposition Tau of
/// section 6.3, Tau(8b + w) = 8w + b), and l is linear, so output word w is
/// the XOR over b of `LPS_TABLES[b][input byte 8b + w]`. Built at compile
/// time from PI and A.
static LPS_TABLES: [[u64; 256]; 8] = {
    let mut tables = [[0u64; 256]; 8];
    let mut b = 0;
    while b < 8 {
        let mut x = 0;
        while x < 256 {
            tables[b][x] = linear((PI[x] as u64) << (8 * b));
            x += 1;
        }
        b += 1;
    }
    tables
};

/// LPS(a) of RFC 6986 section 8.
fn lps(a: &V512) -> V512 {
    let mut out = [0u64; 8];
    for (w, word) in out.iter_mut().enumerate() {
        let mut value = 0;
        for (b, table) in LPS_TABLES.iter().enumerate() {
            value ^= table[((a[b] >> (8 * w)) & 0xff) as usize];
        }
        *word = value;
    }
    out
}

fn xor(a: &V512, b: &V512) -> V512 {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// a + b modulo 2^512.
fn add(a: &mut V512, b: &V512) {
    let mut carry = false;
    for (x, &y) in a.iter_mut().zip(b) {
        let (sum, c1) = x.overflowing_add(y);
        let (sum, c2) = sum.overflowing_add(u64::from(carry));
        *x = sum;
        carry = c1 | c2;
    }
}

/// The round function g_N(h, m) = E(LPS(h xor N), m) xor h xor m of section
/// 8, with E(K, m) = X[K_13] LPSX[K_12] .. LPSX[K_1](m) and
/// K_i = LPS(K_(i-1) xor C[i-1]).
fn g(n: &V512, h: &V512, m: &V512) -> V512 {
    let mut k = lps(&xor(h, n));
    let mut state = *m;
    for c in &C {
        state = lps(&xor(&state, &k));
        k = lps(&xor(&k, c));
    }
    std::array::from_fn(|i| state[i] ^ k[i] ^ h[i] ^ m[i])
}

/// Reads a 64-byte block as a 512-bit vector, its first byte lowest.
fn block_vector(block: &[u8; BLOCK_LEN]) -> V512 {
    std::array::from_fn(|i| {
        u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().expect("8 bytes"))
    })
}

/// The procedure of RFC 6986 section 9 for either hash-code length, given
/// its initializing value. N (the number of bits processed) and EPSILON (the
/// sum of the blocks) are 512-bit values that the standard defines modulo
/// 2^512, so neither can overflow in a way the standard leaves undefined; a
/// message is limited to |M| < 2^512 bits, far beyond any `u64` byte count.
struct Streebog {
    h: V512,
    n: V512,
    sigma: V512,
    /// The bytes of the current block, `used` of them valid.
    block: [u8; BLOCK_LEN],
    used: usize,
}

impl Streebog {
    fn new(iv: V512) -> Self {
        Self {
            h: iv,
            n: [0; 8],
            sigma: [0; 8],
            block: [0; BLOCK_LEN],
            used: 0,
        }
    }

    /// Step 2 for one full block: h := g_N(h, m), N := N + 512,
    /// EPSILON := EPSILON + m. A block is compressed as soon as it is full,
    /// because step 2 runs whenever 512 or more bits remain.
    fn compress(&mut self, block: &[u8; BLOCK_LEN]) {
        let m = block_vector(block);
        self.h = g(&self.n, &self.h, &m);
        add(&mut self.n, &[512, 0, 0, 0, 0, 0, 0, 0]);
        add(&mut self.sigma, &m);
    }

    fn update(&mut self, mut input: &[u8]) {
        if self.used > 0 {
            let take = input.len().min(BLOCK_LEN - self.used);
            self.block[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];
            if self.used < BLOCK_LEN {
                return;
            }
            let block = self.block;
            self.compress(&block);
            self.used = 0;
        }
        while let Some((block, rest)) = input.split_first_chunk::<BLOCK_LEN>() {
            self.compress(block);
            input = rest;
        }
        self.block[..input.len()].copy_from_slice(input);
        self.used = input.len();
    }

    /// Step 3: pads the remaining bits as 0^(511-|M|) || 1 || M, so the byte
    /// after the last message byte is `01`, compresses, adds |M| bits to N,
    /// then h := g_0(h, N) and h := g_0(h, EPSILON). Returns the whole h.
    fn finalize(mut self) -> V512 {
        let mut last = [0; BLOCK_LEN];
        last[..self.used].copy_from_slice(&self.block[..self.used]);
        last[self.used] = 0x01;
        let m = block_vector(&last);
        self.h = g(&self.n, &self.h, &m);
        add(&mut self.n, &[8 * self.used as u64, 0, 0, 0, 0, 0, 0, 0]);
        add(&mut self.sigma, &m);
        let zero = [0; 8];
        let h = g(&zero, &self.h, &self.n);
        g(&zero, &h, &self.sigma)
    }
}

/// Streebog-256: the procedure with IV (00000001)^64, keeping MSB_256 of the
/// result (step 3.6), the upper four words.
pub(crate) struct Streebog256(Streebog);

impl Streebog256 {
    pub(crate) fn new() -> Self {
        Self(Streebog::new(IV_256))
    }

    /// N and EPSILON wrap modulo 2^512 as the standard defines, so the update
    /// cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    /// MSB_256(h), written lowest byte first: bytes 32 to 63 of h.
    pub(crate) fn finalize(self) -> [u8; 32] {
        let h = self.0.finalize();
        let mut out = [0; 32];
        for (bytes, word) in out.chunks_exact_mut(8).zip(&h[4..]) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The iteration constants exactly as RFC 6986 section 6.5 prints them.
    const C_HEX: [&str; 12] = [
        "b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507",
        "6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7",
        "f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2",
        "ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e",
        "4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57",
        "ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e",
        "f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493",
        "9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e",
        "378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb",
        "abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced",
        "7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b",
        "378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720",
    ];

    /// A hex string in the RFC's notation (most significant first) as bytes
    /// lowest first, the order of the message and of the output.
    fn rfc_bytes(hex: &str) -> Vec<u8> {
        let mut bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        bytes.reverse();
        bytes
    }

    #[test]
    fn streebog_256_round_constants_are_the_rfc_values() {
        for (index, (constant, hex)) in C.iter().zip(C_HEX).enumerate() {
            let bytes = rfc_bytes(hex);
            let words: V512 = std::array::from_fn(|i| {
                u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap())
            });
            assert_eq!(constant, &words, "C[{}]", index + 1);
        }
    }

    #[test]
    fn streebog_256_pi_is_a_permutation_and_a_matches_the_rfc() {
        let mut seen = [false; 256];
        for &value in &PI {
            assert!(!seen[value as usize]);
            seen[value as usize] = true;
        }
        assert_eq!((PI[0], PI[1], PI[255]), (252, 238, 182));
        assert_eq!(A[0], 0x8e20_faa7_2ba0_b470);
        assert_eq!(A[63], 0x641c_314b_2b8e_e083);
    }

    /// The combined tables equal S, then P with the RFC's Tau, then L.
    #[test]
    fn streebog_256_lps_tables_equal_s_p_l() {
        const TAU: [usize; 64] = [
            0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57, 2, 10, 18, 26, 34, 42, 50,
            58, 3, 11, 19, 27, 35, 43, 51, 59, 4, 12, 20, 28, 36, 44, 52, 60, 5, 13, 21, 29, 37,
            45, 53, 61, 6, 14, 22, 30, 38, 46, 54, 62, 7, 15, 23, 31, 39, 47, 55, 63,
        ];
        let mut a = [0u8; 64];
        for (i, byte) in a.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        // S, then P: a_(Tau(63)) || .. || a_(Tau(0)), so byte i is byte Tau(i).
        let s = a.map(|byte| PI[byte as usize]);
        let p: [u8; 64] = std::array::from_fn(|i| s[TAU[i]]);
        let l: V512 = std::array::from_fn(|w| {
            linear(u64::from_le_bytes(p[8 * w..8 * w + 8].try_into().unwrap()))
        });
        let input: V512 =
            std::array::from_fn(|i| u64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap()));
        assert_eq!(lps(&input), l);
    }

    fn hash_512(message: &[u8]) -> Vec<u8> {
        let mut state = Streebog::new([0; 8]);
        state.update(message);
        state
            .finalize()
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    fn hash_256(message: &[u8]) -> Vec<u8> {
        let mut state = Streebog256::new();
        state.update(message);
        state.finalize().to_vec()
    }

    /// RFC 6986 section 10: M1 (63 bytes) and M2 (72 bytes) for both
    /// hash-code lengths, in the RFC's notation reversed. The 512-bit
    /// function, which Hasher does not offer, checks the shared procedure
    /// with the other IV and no truncation.
    #[test]
    fn streebog_256_rfc6986_examples_for_both_lengths() {
        let m1 = rfc_bytes(
            "323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130",
        );
        assert_eq!(
            m1,
            b"012345678901234567890123456789012345678901234567890123456789012"
        );
        let m2 = rfc_bytes(
            "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1",
        );
        assert_eq!(m2.len(), 72);
        assert_eq!(
            hash_512(&m1),
            rfc_bytes(
                "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b"
            )
        );
        assert_eq!(
            hash_512(&m2),
            rfc_bytes(
                "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e"
            )
        );
        assert_eq!(
            hash_256(&m1),
            rfc_bytes("00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d")
        );
        assert_eq!(
            hash_256(&m2),
            rfc_bytes("508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d")
        );
    }

    #[test]
    fn streebog_256_addition_wraps_modulo_2_512() {
        let mut a = [u64::MAX; 8];
        add(&mut a, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(a, [0; 8]);
        let mut b = [u64::MAX, 0, 0, 0, 0, 0, 0, 0];
        add(&mut b, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(b, [0, 1, 0, 0, 0, 0, 0, 0]);
    }
}
