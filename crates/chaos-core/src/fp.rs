use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

/// Deterministic Q16.48 signed fixed-point number.
///
/// Represents `raw / 2^48` in `[-32768, 32768 - 2^-48]` using strictly
/// integer `i64`/`i128` arithmetic (zero floating-point operations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Zeroize)]
pub struct Fp64(i64);

impl ConstantTimeEq for Fp64 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Internal Q16.60 shift used during polynomial evaluation.
const POLY_SHIFT: u32 = 60;
/// Difference between internal Q16.60 and public Q16.48 precision.
const EXTRA_BITS: u32 = POLY_SHIFT - Fp64::FRAC_BITS;

const HALF_PI_RAW: i128 = 442_139_859_501_778;
const QUARTER_PI_RAW: i128 = 221_069_929_750_889;
const THREE_QUARTER_PI_RAW: i128 = 663_209_789_252_666;
const FIVE_QUARTER_PI_RAW: i128 = 1_105_349_648_754_444;
const SEVEN_QUARTER_PI_RAW: i128 = 1_547_489_508_256_221;
const THREE_HALF_PI_RAW: i128 = 1_326_419_578_505_333;

// Exact telescoping deltas for branchless quadrant reduction in `sin_cos`
// (preserving 0-ULP parity with `HALF_PI_RAW`, `Fp64::PI`, `THREE_HALF_PI_RAW`, and `Fp64::TWO_PI`).
const SIN_D1: u64 = HALF_PI_RAW as u64;
const SIN_D2: u64 = (Fp64::PI.0 as u64) - (HALF_PI_RAW as u64);
const SIN_D3: u64 = (THREE_HALF_PI_RAW as u64) - (Fp64::PI.0 as u64);
const SIN_D4: u64 = TWO_PI_U64 - (THREE_HALF_PI_RAW as u64);

// Odd polynomial coefficients for sin(r) on [-pi/4, pi/4] in Q16.60.
const S01: i128 = 1_152_921_504_606_846_976;
const S03: i128 = -192_153_584_101_141_163;
const S05: i128 = 9_607_679_205_057_058;
const S07: i128 = -228_754_266_787_073;
const S09: i128 = 3_177_142_594_265;
const S11: i128 = -28_883_114_493;
const S13: i128 = 185_148_170;
const S15: i128 = -881_658;

// Even polynomial coefficients for cos(r) on [-pi/4, pi/4] in Q16.60.
const C00: i128 = 1_152_921_504_606_846_976;
const C02: i128 = -576_460_752_303_423_488;
const C04: i128 = 48_038_396_025_285_291;
const C06: i128 = -1_601_279_867_509_510;
const C08: i128 = 28_594_283_348_384;
const C10: i128 = -317_714_259_426;
const C12: i128 = 2_406_926_208;
const C14: i128 = -13_224_869;

/// Exact `TWO_PI` raw magnitude as `u64` (`1_768_559_438_007_110`).
const TWO_PI_U64: u64 = 1_768_559_438_007_110;
/// Exact Barrett reciprocal multiplier `floor(2^114 / TWO_PI_U64)`.
const TWO_PI_BARRETT_MUL: u64 = 11_743_562_013_128_005_363;
/// Minimax linear reciprocal seed constants in Q2.62 for `[0.5, 1.0)`:
/// `NR_C1 = floor((48 << 62) / 17)`, `NR_C2 = floor((32 << 62) / 17)`.
const NR_C1: u64 = 13_021_231_110_853_801_140;
const NR_C2: u64 = 8_680_820_740_569_200_760;

#[inline]
const fn nr_step_q62(d_norm: u128, x: u64) -> u64 {
    let x128 = x as u128;
    let ux = (d_norm * x128) >> 64;
    let err = (1_u128 << 63).wrapping_sub(ux);
    ((x128 * err) >> 62) as u64
}

#[inline]
const fn ct_lt_i128(a: i128, b: i128) -> u64 {
    const SIGN: u128 = 1_u128 << 127;
    let au = (a as u128) ^ SIGN;
    let bu = (b as u128) ^ SIGN;
    let (_, borrow) = au.overflowing_sub(bu);
    borrow as u64
}

#[inline]
const fn saturate_i128_to_i64(value: i128) -> i64 {
    let hi_mask = 0_u64.wrapping_sub(ct_lt_i128(i64::MAX as i128, value));
    let lo_mask = 0_u64.wrapping_sub(ct_lt_i128(value, i64::MIN as i128));
    let raw = value as i64 as u64;
    let clamped_hi = (raw & !hi_mask) | ((i64::MAX as u64) & hi_mask);
    let clamped = (clamped_hi & !lo_mask) | ((i64::MIN as u64) & lo_mask);
    clamped as i64
}

#[inline]
const fn mul_q60(a: i128, b: i128) -> i128 {
    (a * b) >> POLY_SHIFT
}

/// Pure, division-free, source-level branchless 128-bit binary shift-subtract division and remainder.
///
/// Executes a fixed 128 iterations using bitwise masks with zero `/` or `%` operators.
/// Returns `(0, num)` when `den == 0` without panicking.
/// Note: without `unsafe` inline assembly or opaque compiler barriers, LLVM's
/// `X86CmovConverter` may still lower 128-bit `const fn` masks to conditional branches on x86_64.
#[inline]
const fn ct_udivrem_u128(num: u128, den: u128) -> (u128, u128) {
    let mut quot: u128 = 0;
    let mut rem: u128 = 0;
    let mut bit: u32 = 128;

    // FP bend: fixed 128-iteration constant-time shift-subtract accumulator loop
    // required in `const fn` to avoid CPU `idiv` instructions and secret-dependent branches.
    while bit > 0 {
        bit -= 1;
        let top_carry = rem >> 127;
        let shifted_rem = (rem << 1) | ((num >> bit) & 1);
        let (diff, borrow) = shifted_rem.overflowing_sub(den);
        let take = top_carry | (1_u128 ^ (borrow as u128));
        let mask = 0_u128.wrapping_sub(take);
        rem = (diff & mask) | (shifted_rem & !mask);
        quot = (quot << 1) | take;
    }

    let den_nonzero = ((den | den.wrapping_neg()) >> 127) & 1;
    let nz_mask = 0_u128.wrapping_sub(den_nonzero);
    let final_quot = quot & nz_mask;
    let final_rem = (rem & nz_mask) | (num & !nz_mask);
    (final_quot, final_rem)
}

/// Division-free, source-level branchless Euclidean remainder of signed `val` modulo positive `modulus`.
#[inline]
const fn ct_rem_euclid_i128(val: i128, modulus: u128) -> i128 {
    let is_neg = ((val >> 127) as u128) & 1;
    let neg_mask = 0_u128.wrapping_sub(is_neg);
    let abs_val = ((val as u128) ^ neg_mask).wrapping_sub(neg_mask);
    let (_, abs_rem) = ct_udivrem_u128(abs_val, modulus);
    let rem_nonzero = ((abs_rem | abs_rem.wrapping_neg()) >> 127) & 1;
    let flip_mask = neg_mask & 0_u128.wrapping_sub(rem_nonzero);
    let euclid_rem = (modulus.wrapping_sub(abs_rem) & flip_mask) | (abs_rem & !flip_mask);
    euclid_rem as i128
}

impl Fp64 {
    /// Number of fractional bits in Q16.48 representation.
    pub const FRAC_BITS: u32 = 48;

    /// Exact Q16.48 representation of `1`.
    pub const ONE: Fp64 = Fp64(1_i64 << Self::FRAC_BITS);

    /// Rounded Q16.48 representation of `pi`.
    pub const PI: Fp64 = Fp64(884_279_719_003_555);

    /// Rounded Q16.48 representation of `2 * pi`.
    pub const TWO_PI: Fp64 = Fp64(1_768_559_438_007_110);

    /// Construct from a raw Q16.48 `i64`.
    #[inline]
    pub const fn from_raw(raw: i64) -> Self {
        Self(raw)
    }

    /// Return the underlying raw Q16.48 `i64`.
    #[inline]
    pub const fn raw(self) -> i64 {
        self.0
    }

    /// Construct from an exact rational `num / den`.
    ///
    /// Returns `0` when `den == 0` and saturates to `i64` bounds on overflow.
    #[inline]
    pub const fn from_ratio(num: i64, den: i64) -> Self {
        if den == 0 {
            return Self(0);
        }
        let scaled = (num as i128) << Self::FRAC_BITS;
        Self(saturate_i128_to_i64(scaled / (den as i128)))
    }

    /// Saturating Q16.48 addition.
    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// Saturating Q16.48 subtraction.
    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }

    /// Q16.48 multiplication with `i128` intermediate product and saturation.
    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        let prod = ((self.0 as i128) * (rhs.0 as i128)) >> Self::FRAC_BITS;
        Self(saturate_i128_to_i64(prod))
    }

    /// Q16.48 division by a positive denominator, clamping `pos_den` to raw `>= 1`.
    ///
    /// Uses 5 unrolled Q2.62 Newton-Raphson reciprocal steps with 4 fixed
    /// arithmetic-masked adjustments for 0-ULP exact parity with truncating
    /// integer division and zero `/` or `%` instructions.
    #[inline]
    pub const fn div_pos(self, pos_den: Self) -> Self {
        let is_pos = (pos_den.0 > 0) as u64;
        let pos_mask = 0_u64.wrapping_sub(is_pos);
        let den = 1_u64.wrapping_add((pos_den.0 as u64).wrapping_sub(1) & pos_mask);

        let is_neg = ((self.0 >> 63) as u64) & 1;
        let neg_mask = 0_u64.wrapping_sub(is_neg);
        let abs_self = ((self.0 as u64) ^ neg_mask).wrapping_sub(neg_mask);
        let abs_scaled = (abs_self as u128) << Self::FRAC_BITS;

        let den_u128 = den as u128;
        let den_lim = den_u128 << 63;
        let (_, sat_borrow) = abs_scaled.overflowing_sub(den_lim);
        let sat = 1_u64 ^ (sat_borrow as u64);
        let sat_mask128 = 0_u128.wrapping_sub(sat as u128);
        let clamped_num = abs_scaled
            .wrapping_add(den_lim.wrapping_sub(1).wrapping_sub(abs_scaled) & sat_mask128);

        let s = den.leading_zeros();
        let d_norm = (den << s) as u128;
        let x0 = NR_C1.wrapping_sub((((NR_C2 as u128) * d_norm) >> 64) as u64);
        let x1 = nr_step_q62(d_norm, x0);
        let x2 = nr_step_q62(d_norm, x1);
        let x3 = nr_step_q62(d_norm, x2);
        let x4 = nr_step_q62(d_norm, x3);
        let x5 = nr_step_q62(d_norm, x4);

        let num_lo = clamped_num as u64 as u128;
        let num_hi = clamped_num >> 64;
        let x128 = x5 as u128;
        let prod_lo = num_lo * x128;
        let prod_hi = (num_hi * x128).wrapping_add(prod_lo >> 64);
        let w_lo = ((prod_hi as u64) << 1) | (((prod_lo >> 63) as u64) & 1);
        let w_hi = (prod_hi >> 63) as u64;
        let q0 = ((w_hi << s) << 1) | (w_lo >> (63 - s));

        let (_, under_borrow1) = clamped_num.overflowing_sub((q0 as u128) * den_u128);
        let q1 = q0.wrapping_sub(under_borrow1 as u64);
        let (_, under_borrow2) = clamped_num.overflowing_sub((q1 as u128) * den_u128);
        let q2 = q1.wrapping_sub(under_borrow2 as u64);
        let (_, over_borrow1) = clamped_num.overflowing_sub(((q2 as u128) + 1) * den_u128);
        let q3 = q2.wrapping_add(1_u64 ^ (over_borrow1 as u64));
        let (_, over_borrow2) = clamped_num.overflowing_sub(((q3 as u128) + 1) * den_u128);
        let q4 = q3.wrapping_add(1_u64 ^ (over_borrow2 as u64));

        let sat_mask64 = 0_u64.wrapping_sub(sat);
        let abs_q = q4.wrapping_add((1_u64 << 63).wrapping_sub(q4) & sat_mask64);
        let max_mag = ((1_u64 << 63) - 1).wrapping_add(is_neg);
        let (_, cap_borrow) = max_mag.overflowing_sub(abs_q);
        let cap_mask = 0_u64.wrapping_sub(cap_borrow as u64);
        let clamped_mag = abs_q.wrapping_add(max_mag.wrapping_sub(abs_q) & cap_mask);
        let signed = (clamped_mag ^ neg_mask).wrapping_sub(neg_mask) as i64;
        Self(signed)
    }

    /// Deterministic symmetric basin folding into `[-bound, bound)`.
    ///
    /// Values already in `[-bound, bound)` are returned unchanged.
    /// Returns `0` if `bound <= 0`. Uses a 1-cycle bitmask when `2 * bound`
    /// is a power of two (all built-in map bounds).
    #[inline]
    pub const fn fold_symmetric(self, bound: Self) -> Self {
        if bound.0 <= 0 {
            return Self(0);
        }
        let b = bound.0 as i128;
        let period = (b as u128) << 1;
        let shifted = (self.0 as i128) + b;
        let rem = if period.is_power_of_two() {
            ((shifted as u128) & (period - 1)) as i128
        } else {
            ct_rem_euclid_i128(shifted, period)
        };
        Self((rem - b) as i64)
    }

    /// Reduce an angle modulo `TWO_PI` into `[0, TWO_PI)`.
    ///
    /// Uses single-multiply 64-bit Barrett reduction (`floor(2^114 / TWO_PI)`)
    /// with 0-ULP exact parity across the entire `i64` range.
    #[inline]
    pub const fn wrap_two_pi(self) -> Self {
        let is_neg = ((self.0 >> 63) as u64) & 1;
        let neg_mask = 0_u64.wrapping_sub(is_neg);
        let abs_x = ((self.0 as u64) ^ neg_mask).wrapping_sub(neg_mask);

        let q_hat = (((abs_x as u128) * (TWO_PI_BARRETT_MUL as u128)) >> 114) as u64;
        let r0 = abs_x.wrapping_sub(q_hat.wrapping_mul(TWO_PI_U64));
        let (_, ge_borrow) = r0.overflowing_sub(TWO_PI_U64);
        let ge_mask = 0_u64.wrapping_sub(1_u64 ^ (ge_borrow as u64));
        let r = r0.wrapping_sub(TWO_PI_U64 & ge_mask);

        let r_nz = ((r | r.wrapping_neg()) >> 63) & 1;
        let flip_mask = neg_mask & 0_u64.wrapping_sub(r_nz);
        let wrapped = r.wrapping_add(TWO_PI_U64.wrapping_sub(r).wrapping_sub(r) & flip_mask);
        Self(wrapped as i64)
    }

    /// Table-free pure-integer `(sin(self), cos(self))` in Q16.48.
    ///
    /// Reduces `self` modulo `TWO_PI` into `[0, 2*pi)`, folds to `[-pi/4, pi/4]`
    /// via branchless quadrant masks, and evaluates truncated degree-15/14 odd/even
    /// Maclaurin polynomials in Q16.60 `i128` arithmetic (faithfully rounded to `<= 1.13 ULP`
    /// on `[0, TWO_PI)`).
    #[inline]
    pub const fn sin_cos(self) -> (Self, Self) {
        let x_u64 = self.wrap_two_pi().0 as u64;
        let ge1 = 1_u64 ^ (x_u64.overflowing_sub(QUARTER_PI_RAW as u64).1 as u64);
        let ge2 = 1_u64 ^ (x_u64.overflowing_sub(THREE_QUARTER_PI_RAW as u64).1 as u64);
        let ge3 = 1_u64 ^ (x_u64.overflowing_sub(FIVE_QUARTER_PI_RAW as u64).1 as u64);
        let ge4 = 1_u64 ^ (x_u64.overflowing_sub(SEVEN_QUARTER_PI_RAW as u64).1 as u64);

        let m1 = 0_u64.wrapping_sub(ge1);
        let m2 = 0_u64.wrapping_sub(ge2);
        let m3 = 0_u64.wrapping_sub(ge3);
        let m4 = 0_u64.wrapping_sub(ge4);

        let offset = (SIN_D1 & m1)
            .wrapping_add(SIN_D2 & m2)
            .wrapping_add(SIN_D3 & m3)
            .wrapping_add(SIN_D4 & m4);
        let r48 = (x_u64 as i128) - (offset as i128);

        let r60 = r48 << EXTRA_BITS;
        let r2 = mul_q60(r60, r60);

        let sin_poly = S01
            + mul_q60(
                r2,
                S03 + mul_q60(
                    r2,
                    S05 + mul_q60(
                        r2,
                        S07 + mul_q60(
                            r2,
                            S09 + mul_q60(r2, S11 + mul_q60(r2, S13 + mul_q60(r2, S15))),
                        ),
                    ),
                ),
            );
        let s60 = mul_q60(r60, sin_poly);

        let c60 = C00
            + mul_q60(
                r2,
                C02 + mul_q60(
                    r2,
                    C04 + mul_q60(
                        r2,
                        C06 + mul_q60(
                            r2,
                            C08 + mul_q60(r2, C10 + mul_q60(r2, C12 + mul_q60(r2, C14))),
                        ),
                    ),
                ),
            );

        let round_half = 1_i128 << (EXTRA_BITS - 1);
        let s_u64 = (((s60 + round_half) >> EXTRA_BITS) as i64) as u64;
        let c_u64 = (((c60 + round_half) >> EXTRA_BITS) as i64) as u64;

        let swap_mask = (m1 ^ m2) | (m3 ^ m4);
        let neg_sin_mask = m2 ^ m4;
        let neg_cos_mask = m1 ^ m3;

        let sin_base = (s_u64 & !swap_mask) | (c_u64 & swap_mask);
        let cos_base = (c_u64 & !swap_mask) | (s_u64 & swap_mask);

        let out_sin = ((sin_base ^ neg_sin_mask).wrapping_sub(neg_sin_mask)) as i64;
        let out_cos = ((cos_base ^ neg_cos_mask).wrapping_sub(neg_cos_mask)) as i64;
        (Self(out_sin), Self(out_cos))
    }

    /// Extract a bijectively mixed 64-bit entropy word from the fixed-point state.
    #[inline]
    pub const fn extract_entropy_word(self) -> u64 {
        let z = (self.0 as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
