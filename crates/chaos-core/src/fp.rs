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

/// Closed quadrant classification for angle reduction in `sin_cos`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quadrant {
    Zero,
    HalfPi,
    Pi,
    ThreeHalfPi,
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

#[inline]
const fn saturate_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[inline]
const fn mul_q60(a: i128, b: i128) -> i128 {
    (a * b) >> POLY_SHIFT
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
    #[inline]
    pub const fn div_pos(self, pos_den: Self) -> Self {
        let den = if pos_den.0 < 1 { 1_i128 } else { pos_den.0 as i128 };
        let scaled = (self.0 as i128) << Self::FRAC_BITS;
        Self(saturate_i128_to_i64(scaled / den))
    }

    /// Deterministic symmetric basin folding into `[-bound, bound)`.
    ///
    /// Values already in `[-bound, bound)` are returned unchanged.
    /// Returns `0` if `bound <= 0`.
    #[inline]
    pub const fn fold_symmetric(self, bound: Self) -> Self {
        if bound.0 <= 0 {
            return Self(0);
        }
        let b = bound.0 as i128;
        let period = b << 1;
        let shifted = (self.0 as i128) + b;
        let wrapped = shifted.rem_euclid(period) - b;
        Self(wrapped as i64)
    }

    /// Reduce an angle modulo `TWO_PI` into `[0, TWO_PI)`.
    #[inline]
    pub const fn wrap_two_pi(self) -> Self {
        let period = Self::TWO_PI.0 as i128;
        let wrapped = (self.0 as i128).rem_euclid(period);
        Self(wrapped as i64)
    }

    /// Table-free pure-integer `(sin(self), cos(self))` in Q16.48.
    ///
    /// Reduces `self` modulo `TWO_PI` into `[0, 2*pi)`, folds to `[-pi/4, pi/4]`
    /// via exhaustive quadrant matching, and evaluates high-precision odd/even
    /// polynomials in Q16.60 `i128` arithmetic (max error `<= 1 ULP` in Q16.48).
    #[inline]
    pub const fn sin_cos(self) -> (Self, Self) {
        let x = self.wrap_two_pi().0 as i128;
        let (quadrant, r48) = if x < QUARTER_PI_RAW {
            (Quadrant::Zero, x)
        } else if x < THREE_QUARTER_PI_RAW {
            (Quadrant::HalfPi, x - HALF_PI_RAW)
        } else if x < FIVE_QUARTER_PI_RAW {
            (Quadrant::Pi, x - (Self::PI.0 as i128))
        } else if x < SEVEN_QUARTER_PI_RAW {
            (Quadrant::ThreeHalfPi, x - THREE_HALF_PI_RAW)
        } else {
            (Quadrant::Zero, x - (Self::TWO_PI.0 as i128))
        };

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
        let s = Self(((s60 + round_half) >> EXTRA_BITS) as i64);
        let c = Self(((c60 + round_half) >> EXTRA_BITS) as i64);
        let neg_s = Self(s.0.saturating_neg());
        let neg_c = Self(c.0.saturating_neg());

        match quadrant {
            Quadrant::Zero => (s, c),
            Quadrant::HalfPi => (c, neg_s),
            Quadrant::Pi => (neg_s, neg_c),
            Quadrant::ThreeHalfPi => (neg_c, s),
        }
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
