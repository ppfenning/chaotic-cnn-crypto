use chaos_core::{CoreError, Fp64};

#[test]
fn fp64_arithmetic_folding_and_sincos_contract() {
    let half = Fp64::from_ratio(1, 2);
    let three_halves = Fp64::from_ratio(3, 2);
    assert_eq!(half.mul(three_halves), Fp64::from_ratio(3, 4));
    assert_eq!(three_halves.div_pos(half), Fp64::from_ratio(3, 1));

    // Basin folding: inside [-2, 2) unchanged; outside wraps deterministically into [-2, 2)
    let bound = Fp64::from_ratio(2, 1);
    assert_eq!(three_halves.fold_symmetric(bound), three_halves);
    let outside = Fp64::from_ratio(11, 2);
    let folded = outside.fold_symmetric(bound);
    assert!(folded >= Fp64::from_ratio(-2, 1) && folded < bound);

    // Table-free Maclaurin sin_cos across all 4 quadrants: sin^2 + cos^2 == 1 within 2^-43
    let tol = 1_i64 << 5; // 2^-43 in Q16.48
    for k in -16_i64..=16_i64 {
        let theta = Fp64::from_ratio(k, 5);
        let (s, c) = theta.sin_cos();
        let norm = s.mul(s).add(c.mul(c));
        assert!((norm.raw() - Fp64::ONE.raw()).abs() <= tol);
        assert_eq!(theta.add(Fp64::TWO_PI).sin_cos(), (s, c));
    }
}

#[test]
fn fp64_constants_raw_and_edge_cases() {
    assert_eq!(Fp64::FRAC_BITS, 48);
    assert_eq!(Fp64::ONE.raw(), 1_i64 << 48);
    assert_eq!(Fp64::from_raw(42).raw(), 42);
    assert_eq!(Fp64::default().raw(), 0);

    // add / sub exact on in-range literals
    let a = Fp64::from_ratio(5, 4);
    let b = Fp64::from_ratio(3, 4);
    assert_eq!(a.add(b), Fp64::from_ratio(2, 1));
    assert_eq!(a.sub(b), Fp64::from_ratio(1, 2));

    // div_pos clamps non-positive denominator to raw 1 without panicking
    let clamped = Fp64::from_raw(1).div_pos(Fp64::from_raw(0));
    assert_eq!(clamped, Fp64::ONE);
    let clamped_neg = Fp64::from_raw(1).div_pos(Fp64::from_raw(-100));
    assert_eq!(clamped_neg, Fp64::ONE);

    // from_ratio with zero denominator does not panic
    assert_eq!(Fp64::from_ratio(7, 0), Fp64::from_raw(0));

    // fold_symmetric handles boundary and negative overflow
    let bound = Fp64::from_ratio(2, 1);
    assert_eq!(Fp64::from_ratio(-2, 1).fold_symmetric(bound), Fp64::from_ratio(-2, 1));
    assert_eq!(bound.fold_symmetric(bound), Fp64::from_ratio(-2, 1));
    let neg_outside = Fp64::from_ratio(-11, 2);
    let neg_folded = neg_outside.fold_symmetric(bound);
    assert!(neg_folded >= Fp64::from_ratio(-2, 1) && neg_folded < bound);
    assert_eq!(neg_folded, Fp64::from_ratio(-3, 2));

    // wrap_two_pi maps into [0, TWO_PI)
    let neg_angle = Fp64::from_ratio(-1, 2);
    let wrapped = neg_angle.wrap_two_pi();
    assert!(wrapped >= Fp64::from_raw(0) && wrapped < Fp64::TWO_PI);
    assert_eq!(Fp64::TWO_PI.wrap_two_pi(), Fp64::from_raw(0));
}

#[test]
fn fp64_sincos_cardinal_points_and_symmetry() {
    let tol = 1_i64 << 4; // 2^-44 in Q16.48

    // theta = 0 -> (0, 1)
    let (s0, c0) = Fp64::from_raw(0).sin_cos();
    assert!(s0.raw().abs() <= tol);
    assert!((c0.raw() - Fp64::ONE.raw()).abs() <= tol);

    // theta = pi/2 -> (1, 0)
    let half_pi = Fp64::from_raw(Fp64::PI.raw() / 2);
    let (s1, c1) = half_pi.sin_cos();
    assert!((s1.raw() - Fp64::ONE.raw()).abs() <= tol);
    assert!(c1.raw().abs() <= tol);

    // theta = pi -> (0, -1)
    let (s2, c2) = Fp64::PI.sin_cos();
    assert!(s2.raw().abs() <= tol);
    assert!((c2.raw() + Fp64::ONE.raw()).abs() <= tol);

    // theta = 3*pi/2 -> (-1, 0)
    let three_half_pi = Fp64::PI.add(half_pi);
    let (s3, c3) = three_half_pi.sin_cos();
    assert!((s3.raw() + Fp64::ONE.raw()).abs() <= tol);
    assert!(c3.raw().abs() <= tol);

    // Odd/even symmetry: sin(-x) == -sin(x), cos(-x) == cos(x) within 2^-44
    for k in 1_i64..=12_i64 {
        let theta = Fp64::from_ratio(k, 7);
        let neg_theta = Fp64::from_raw(-theta.raw());
        let (sp, cp) = theta.sin_cos();
        let (sn, cn) = neg_theta.sin_cos();
        assert!((sp.raw() + sn.raw()).abs() <= tol);
        assert!((cp.raw() - cn.raw()).abs() <= tol);
    }
}

#[test]
fn fp64_extract_entropy_word_deterministic_and_sensitive() {
    let x = Fp64::from_ratio(3, 7);
    let w1 = x.extract_entropy_word();
    let w2 = x.extract_entropy_word();
    assert_eq!(w1, w2);

    // 1-ULP perturbation must produce a distinct entropy word
    let x_plus_ulp = Fp64::from_raw(x.raw() + 1);
    let w_perturbed = x_plus_ulp.extract_entropy_word();
    assert_ne!(w1, w_perturbed);
    assert!((w1 ^ w_perturbed).count_ones() >= 16);
}

#[test]
fn core_error_variants_and_display() {
    let errors = [
        CoreError::InvalidRecipe,
        CoreError::UnknownMapId(99),
        CoreError::InvalidHeader,
        CoreError::AuthFailed,
        CoreError::TruncatedStream,
        CoreError::TrailingBytes,
        CoreError::InvalidChunkLength,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.clone(), *err);
    }
    assert_ne!(CoreError::UnknownMapId(1), CoreError::UnknownMapId(2));
}

#[test]
fn fp64_branchless_zero_ulp_parity_contract() {
    // 1. div_pos 0-ULP parity against exact i128 truncating division (including den=1, s=63, saturation)
    let ref_div_pos = |a: Fp64, b: Fp64| -> Fp64 {
        let den = if b.raw() <= 0 { 1_i128 } else { b.raw() as i128 };
        let scaled = (a.raw() as i128) << Fp64::FRAC_BITS;
        let q = scaled / den;
        let sat = if q > i64::MAX as i128 {
            i64::MAX
        } else if q < i64::MIN as i128 {
            i64::MIN
        } else {
            q as i64
        };
        Fp64::from_raw(sat)
    };

    let edge_nums = [
        i64::MIN,
        i64::MIN + 1,
        -(1_i64 << 48),
        -1,
        0,
        1,
        1_i64 << 48,
        i64::MAX - 1,
        i64::MAX,
    ];
    let edge_dens = [
        i64::MIN,
        -1,
        0,
        1,
        2,
        3,
        1_i64 << 31,
        1_i64 << 48,
        (1_i64 << 62) + 12345,
        i64::MAX,
    ];
    for &n in &edge_nums {
        for &d in &edge_dens {
            let a = Fp64::from_raw(n);
            let b = Fp64::from_raw(d);
            assert_eq!(a.div_pos(b), ref_div_pos(a, b), "div_pos mismatch for ({n}, {d})");
        }
    }

    // 2. mul saturation parity against exact i128 shift + clamp
    for &n in &edge_nums {
        for &m in &edge_nums {
            let prod = ((n as i128) * (m as i128)) >> Fp64::FRAC_BITS;
            let expected = if prod > i64::MAX as i128 {
                i64::MAX
            } else if prod < i64::MIN as i128 {
                i64::MIN
            } else {
                prod as i64
            };
            assert_eq!(
                Fp64::from_raw(n).mul(Fp64::from_raw(m)).raw(),
                expected,
                "mul mismatch for ({n}, {m})"
            );
        }
    }

    // 3. sin_cos boundary & deterministic PRNG sweep (quadrant thresholds +/- 2 ULP + 100k inputs)
    let boundaries = [
        0_i64,
        221_069_929_750_889,
        442_139_859_501_778,
        663_209_789_252_666,
        884_279_719_003_555,
        1_105_349_648_754_444,
        1_326_419_578_505_333,
        1_547_489_508_256_221,
        1_768_559_438_007_110,
    ];
    let check_sin_cos_invariants = |raw: i64| {
        let theta = Fp64::from_raw(raw);
        let (s, c) = theta.sin_cos();
        let norm = s.mul(s).add(c.mul(c));
        assert!(
            (norm.raw() - Fp64::ONE.raw()).abs() <= (1_i64 << 5),
            "unit circle error too large at raw={raw}: norm={}",
            norm.raw()
        );
        // Exact periodicity under wrap_two_pi
        assert_eq!(theta.sin_cos(), theta.wrap_two_pi().sin_cos());
    };
    for &b in &boundaries {
        for delta in -2_i64..=2_i64 {
            check_sin_cos_invariants(b.wrapping_add(delta));
        }
    }
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    for _ in 0..100_000 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let a = Fp64::from_raw(state as i64);
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = Fp64::from_raw(((state >> 1) | 1) as i64);
        assert_eq!(a.div_pos(b), ref_div_pos(a, b));
        check_sin_cos_invariants(a.raw());
    }
}
