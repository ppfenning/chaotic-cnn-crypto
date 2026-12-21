use chaos_core::{
    AeadSession, CHUNK_SIZE, CoreError, DEFAULT_RECIPE, FAST_RECIPE, Fp64, MapRegistry,
    MemHardParams, TAG_LEN, cnn_kdf_memhard, open_payload, seal_payload,
};

const FRAME_HEADER_LEN: usize = 5;

const TEST_KEY: [u8; 32] = [
    0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F, 0x10,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9A,
];

const TEST_NONCE: [u8; 24] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
];

const TEST_AAD: &[u8] = b"ergodic-hardening-core-contract-aad";

fn ref_saturate_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

fn ref_div_pos(num: Fp64, pos_den: Fp64) -> Fp64 {
    let den = if pos_den.raw() < 1 {
        1_i128
    } else {
        pos_den.raw() as i128
    };
    let scaled = (num.raw() as i128) << Fp64::FRAC_BITS;
    Fp64::from_raw(ref_saturate_i128_to_i64(scaled / den))
}

fn ref_fold_symmetric(val: Fp64, bound: Fp64) -> Fp64 {
    if bound.raw() <= 0 {
        return Fp64::from_raw(0);
    }
    let b = bound.raw() as i128;
    let period = b << 1;
    let shifted = (val.raw() as i128) + b;
    let wrapped = shifted.rem_euclid(period) - b;
    Fp64::from_raw(wrapped as i64)
}

fn ref_wrap_two_pi(val: Fp64) -> Fp64 {
    let period = Fp64::TWO_PI.raw() as i128;
    let wrapped = (val.raw() as i128).rem_euclid(period);
    Fp64::from_raw(wrapped as i64)
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(173).wrapping_add(37)) & 0xFF) as u8)
        .collect()
}

#[test]
fn fp64_division_free_zero_ulp_parity_across_edge_cases() {
    // Compile-time const fn compatibility check
    const CONST_DIV: Fp64 = Fp64::from_ratio(-7, 3).div_pos(Fp64::from_ratio(5, 4));
    const CONST_FOLD: Fp64 = Fp64::from_ratio(-11, 2).fold_symmetric(Fp64::from_ratio(2, 1));
    const CONST_WRAP: Fp64 = Fp64::from_ratio(-13, 3).wrap_two_pi();
    assert_eq!(
        CONST_DIV,
        ref_div_pos(Fp64::from_ratio(-7, 3), Fp64::from_ratio(5, 4))
    );
    assert_eq!(
        CONST_FOLD,
        ref_fold_symmetric(Fp64::from_ratio(-11, 2), Fp64::from_ratio(2, 1))
    );
    assert_eq!(CONST_WRAP, ref_wrap_two_pi(Fp64::from_ratio(-13, 3)));

    let numerators: [i64; 18] = [
        0,
        1,
        -1,
        2,
        -2,
        42,
        -42,
        Fp64::ONE.raw(),
        -Fp64::ONE.raw(),
        Fp64::PI.raw(),
        -Fp64::PI.raw(),
        Fp64::TWO_PI.raw(),
        -Fp64::TWO_PI.raw(),
        0x5555_5555_5555_5555_u64 as i64,
        -0x5555_5555_5555_5555_i64,
        i64::MAX - 1,
        i64::MAX,
        i64::MIN,
    ];

    let denominators: [i64; 14] = [
        i64::MIN,
        -100,
        -1,
        0,
        1,
        2,
        3,
        17,
        1_i64 << 32,
        Fp64::ONE.raw(),
        Fp64::PI.raw(),
        Fp64::TWO_PI.raw(),
        0x3FFF_FFFF_FFFF_FFFF,
        i64::MAX,
    ];

    for &n in &numerators {
        let num = Fp64::from_raw(n);
        assert_eq!(
            num.wrap_two_pi(),
            ref_wrap_two_pi(num),
            "wrap_two_pi mismatch for raw={n}"
        );

        for &d in &denominators {
            let den = Fp64::from_raw(d);
            assert_eq!(
                num.div_pos(den),
                ref_div_pos(num, den),
                "div_pos mismatch for num={n}, den={d}"
            );
            assert_eq!(
                num.fold_symmetric(den),
                ref_fold_symmetric(num, den),
                "fold_symmetric mismatch for val={n}, bound={d}"
            );
        }
    }

    // Sweep pseudo-random 64-bit patterns for 0-ULP parity
    let mut state = 0xD1B5_4A32_D192_ED03_u64;
    for _ in 0..512 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let a = Fp64::from_raw(state as i64);
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let b = Fp64::from_raw((state >> 1) as i64);
        assert_eq!(a.div_pos(b), ref_div_pos(a, b));
        assert_eq!(a.fold_symmetric(b), ref_fold_symmetric(a, b));
        assert_eq!(a.wrap_two_pi(), ref_wrap_two_pi(a));
    }
}

#[test]
fn fp_rs_source_has_no_runtime_div_or_mod_operators() {
    let src = include_str!("../src/fp.rs");
    assert!(
        src.contains("const fn ct_udivrem_u128"),
        "fp.rs must define const fn ct_udivrem_u128"
    );

    let mut in_from_ratio = false;
    let mut brace_depth: usize = 0;

    for (line_no, raw_line) in src.lines().enumerate() {
        let code = match raw_line.find("//") {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };

        if !in_from_ratio && code.contains("fn from_ratio") {
            in_from_ratio = true;
            brace_depth = 0;
        }

        if in_from_ratio {
            for ch in code.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth = brace_depth.saturating_sub(1);
                    if brace_depth == 0 {
                        in_from_ratio = false;
                    }
                }
            }
            continue;
        }

        assert!(
            !code.contains('/'),
            "unexpected `/` operator in fp.rs outside from_ratio at line {}: {}",
            line_no + 1,
            raw_line
        );
        assert!(
            !code.contains('%'),
            "unexpected `%` operator in fp.rs outside from_ratio at line {}: {}",
            line_no + 1,
            raw_line
        );
        assert!(
            !code.contains(".rem_euclid("),
            "unexpected `.rem_euclid(` call in fp.rs at line {}: {}",
            line_no + 1,
            raw_line
        );
    }
}

#[test]
fn multi_chunk_ratcheted_aead_round_trip_and_tamper_rejection() {
    let registry = MapRegistry::default();
    // 200,000 bytes > 192 KiB (196,608 B): 4 chunks (65536 + 65536 + 65536 + 3392)
    let plaintext = deterministic_payload(200_000);

    for recipe in [&DEFAULT_RECIPE[..], &FAST_RECIPE[..]] {
        let framed = seal_payload(
            &TEST_KEY,
            &TEST_NONCE,
            TEST_AAD,
            recipe,
            &registry,
            &plaintext,
        )
        .expect("multi-chunk seal_payload should succeed");

        let recovered = open_payload(
            &TEST_KEY,
            &TEST_NONCE,
            TEST_AAD,
            recipe,
            &registry,
            &framed,
        )
        .expect("multi-chunk open_payload should succeed");
        assert_eq!(recovered, plaintext);
    }

    let framed = seal_payload(
        &TEST_KEY,
        &TEST_NONCE,
        TEST_AAD,
        &FAST_RECIPE,
        &registry,
        &plaintext,
    )
    .expect("seal should succeed");

    let full_frame_len = FRAME_HEADER_LEN + CHUNK_SIZE + TAG_LEN;
    let chunk0_ct_offset = FRAME_HEADER_LEN + 100;
    let chunk0_tag_offset = full_frame_len - 1;
    let chunk1_ct_offset = full_frame_len + FRAME_HEADER_LEN + 100;
    let chunk1_tag_offset = (2 * full_frame_len) - 1;
    let final_ct_offset = (3 * full_frame_len) + FRAME_HEADER_LEN + 10;
    let final_tag_offset = framed.len() - 1;

    for (label, offset) in [
        ("chunk0_ct", chunk0_ct_offset),
        ("chunk0_tag", chunk0_tag_offset),
        ("chunk1_ct", chunk1_ct_offset),
        ("chunk1_tag", chunk1_tag_offset),
        ("final_ct", final_ct_offset),
        ("final_tag", final_tag_offset),
    ] {
        let mut tampered = framed.clone();
        tampered[offset] ^= 0x01;
        assert_eq!(
            open_payload(
                &TEST_KEY,
                &TEST_NONCE,
                TEST_AAD,
                &FAST_RECIPE,
                &registry,
                &tampered,
            ),
            Err(CoreError::AuthFailed),
            "tamper at {label} (offset {offset}) must fail authentication"
        );
    }

    // Session-level forward-ratchet verification: identical chunk plaintexts produce distinct ciphertexts
    // and replaying chunk 0 in chunk 1's slot fails auth.
    let enc = AeadSession::new(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry)
        .expect("session init");
    let (enc, c0) = enc
        .seal_chunk(0, false, b"identical-block-payload")
        .expect("seal c0");
    let (_, c1) = enc
        .seal_chunk(1, true, b"identical-block-payload")
        .expect("seal c1");
    assert_ne!(c0.ciphertext, c1.ciphertext);
    assert_ne!(c0.tag, c1.tag);

    let dec = AeadSession::new(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry)
        .expect("session init");
    let (dec, pt0) = dec.open_chunk(0, &c0).expect("open c0");
    assert_eq!(pt0, b"identical-block-payload");
    assert_eq!(dec.open_chunk(1, &c0).err(), Some(CoreError::AuthFailed));
}

#[test]
fn cnn_kdf_memhard_determinism_sensitivity_and_param_validation() {
    assert_eq!(
        MemHardParams::DEFAULT_INTERACTIVE,
        MemHardParams {
            m_cost_kib: 65_536,
            t_cost: 2
        }
    );
    assert_eq!(
        MemHardParams::MIN_TEST,
        MemHardParams {
            m_cost_kib: 64,
            t_cost: 1
        }
    );
    assert!(!CoreError::InvalidKdfParams.to_string().is_empty());

    let salt = [0x42u8; 32];
    let mut salt_flipped = salt;
    salt_flipped[17] ^= 0x01;

    let k1 = cnn_kdf_memhard(b"correct horse battery staple", &salt, MemHardParams::MIN_TEST)
        .expect("MIN_TEST should succeed");
    let k2 = cnn_kdf_memhard(b"correct horse battery staple", &salt, MemHardParams::MIN_TEST)
        .expect("MIN_TEST repeat should succeed");
    assert_eq!(k1, k2);
    assert_ne!(k1, [0u8; 32]);

    // Passphrase sensitivity
    let k_pass = cnn_kdf_memhard(
        b"correct horse battery staplf",
        &salt,
        MemHardParams::MIN_TEST,
    )
    .expect("passphrase variant should succeed");
    assert_ne!(k1, k_pass);

    // Salt sensitivity
    let k_salt = cnn_kdf_memhard(
        b"correct horse battery staple",
        &salt_flipped,
        MemHardParams::MIN_TEST,
    )
    .expect("salt variant should succeed");
    assert_ne!(k1, k_salt);

    // Parameter sensitivity (m_cost_kib and t_cost)
    let k_m = cnn_kdf_memhard(
        b"correct horse battery staple",
        &salt,
        MemHardParams {
            m_cost_kib: 128,
            t_cost: 1,
        },
    )
    .expect("m_cost variant should succeed");
    let k_t = cnn_kdf_memhard(
        b"correct horse battery staple",
        &salt,
        MemHardParams {
            m_cost_kib: 64,
            t_cost: 2,
        },
    )
    .expect("t_cost variant should succeed");
    assert_ne!(k1, k_m);
    assert_ne!(k1, k_t);
    assert_ne!(k_m, k_t);

    // Invalid parameters must return Err(CoreError::InvalidKdfParams)
    let invalid_cases = [
        MemHardParams {
            m_cost_kib: 0,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 32,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 63,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 96,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 1_048_577,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 2_097_152,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 64,
            t_cost: 0,
        },
        MemHardParams {
            m_cost_kib: 64,
            t_cost: 17,
        },
    ];
    for params in invalid_cases {
        assert_eq!(
            cnn_kdf_memhard(b"pass", &salt, params),
            Err(CoreError::InvalidKdfParams),
            "expected InvalidKdfParams for {params:?}"
        );
    }
}


#[test]
fn fp64_fast_div_fold_wrap_100k_zero_ulp_parity() {
    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*state ^ (*state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    let mut rng = 0xD1B5_4A32_D192_ED03_u64;
    let two_pi = Fp64::TWO_PI.raw() as i128;

    // 1. 100,000 div_pos cases across sparse powers of two, full random denominators, and saturation.
    for i in 0..100_000_usize {
        let a_raw = next_u64(&mut rng) as i64;
        let d_raw = match i % 5 {
            0 => (1_i64) << ((next_u64(&mut rng) % 63) as u32),
            1 => (next_u64(&mut rng) & (i64::MAX as u64)).max(1) as i64,
            2 => ((next_u64(&mut rng) & 0x000F_FFFF_FFFF_FFFF).max(1)) as i64,
            3 => -((next_u64(&mut rng) >> 1) as i64),
            _ => ((next_u64(&mut rng) & 0x00FF_FFFF_FFFF_FFFF) | (1_u64 << 48)) as i64,
        };
        let got = Fp64::from_raw(a_raw).div_pos(Fp64::from_raw(d_raw)).raw();
        let den = if d_raw <= 0 { 1_i128 } else { d_raw as i128 };
        let want = (((a_raw as i128) << Fp64::FRAC_BITS) / den)
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        assert_eq!(got, want, "div_pos mismatch at i={i}, a={a_raw}, d={d_raw}");
    }

    // 2. 100,000 wrap_two_pi cases including exact multiples of TWO_PI and i64 extrema.
    for k in [0_i128, 1, 2, 100, 2607, 5214, 5215] {
        for delta in [-2_i128, -1, 0, 1, 2] {
            for sign in [1_i128, -1] {
                let v = sign * (k * two_pi + delta);
                if v >= i64::MIN as i128 && v <= i64::MAX as i128 {
                    let got = Fp64::from_raw(v as i64).wrap_two_pi().raw();
                    let want = v.rem_euclid(two_pi) as i64;
                    assert_eq!(got, want, "wrap_two_pi boundary mismatch at v={v}");
                }
            }
        }
    }
    for i in 0..100_000_usize {
        let x_raw = next_u64(&mut rng) as i64;
        let got = Fp64::from_raw(x_raw).wrap_two_pi().raw();
        let want = (x_raw as i128).rem_euclid(two_pi) as i64;
        assert_eq!(got, want, "wrap_two_pi mismatch at i={i}, x={x_raw}");
    }

    // 3. Power-of-two and non-power-of-two fold_symmetric parity.
    let bounds = [
        Fp64::from_ratio(2, 1),
        Fp64::from_ratio(4, 1),
        Fp64::from_ratio(128, 1),
        Fp64::from_ratio(3, 1),
        Fp64::from_ratio(7, 2),
    ];
    for i in 0..20_000_usize {
        let x_raw = next_u64(&mut rng) as i64;
        let b = bounds[i % bounds.len()];
        let got = Fp64::from_raw(x_raw).fold_symmetric(b).raw();
        let b128 = b.raw() as i128;
        let want = (((x_raw as i128) + b128).rem_euclid(b128 * 2) - b128) as i64;
        assert_eq!(got, want, "fold_symmetric mismatch at i={i}, x={x_raw}");
    }
}
