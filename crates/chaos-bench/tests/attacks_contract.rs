use chaos_bench::attacks::{
    attack_bergamo_f64_chebyshev, attack_chebyshev_quadratic_twist,
    attack_cnn_differential_and_linear_bias, attack_known_plaintext_v1_vs_v2,
    attack_lwe_toy_vs_production, attack_malleability_and_reduced_bruteforce,
    attack_scaled_bit_asymmetric_race, attack_shielded_resilience_and_ct_gate,
    attack_timing_side_channel_audit, estimate_mlwe_core_svp,
};

#[test]
fn attack_1_bergamo_f64_chebyshev_recovers_shared_secret() {
    let report = attack_bergamo_f64_chebyshev(0.73, 12_345, 67_890);
    assert!(report.cracked, "Bergamo attack must crack f64 Chebyshev: {report:?}");
    assert!(
        report.abs_error < 1e-9,
        "recovered shared secret error must be < 1e-9, got {}",
        report.abs_error
    );
    assert!(report.iterations > 0);
}

#[test]
fn attack_2_chebyshev_quadratic_twist_leaks_unvalidated_and_rejects_validated() {
    let report = attack_chebyshev_quadratic_twist();
    assert!(
        report.unvalidated_leaked,
        "unvalidated Chebyshev oracle must leak secret residue mod smooth (p+1) factor: {report:?}"
    );
    assert!(
        report.validated_rejected,
        "ChebyshevFp must reject quadratic twist element: {report:?}"
    );
    assert!(report.smooth_modulus > 1);
    assert!(report.oracle_queries > 0);
}

#[test]
fn attack_3_scaled_bit_asymmetric_race_solves_all_and_scales_monotonically() {
    let points = attack_scaled_bit_asymmetric_race(&[20, 24, 28]);
    assert_eq!(points.len(), 3);

    for pt in &points {
        assert!(pt.chebyshev_solved, "chebyshev unsolved at {} bits", pt.bit_size);
        assert!(pt.lattes_solved, "lattes unsolved at {} bits", pt.bit_size);
        assert!(pt.ecc_solved, "ecc unsolved at {} bits", pt.bit_size);
        assert!(pt.rsa_solved, "rsa unsolved at {} bits", pt.bit_size);
        assert!(pt.chebyshev_ops > 0);
        assert!(pt.lattes_ops > 0);
        assert!(pt.ecc_ops > 0);
        assert!(pt.rsa_ops > 0);
    }

    for pair in points.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            b.chebyshev_ops > a.chebyshev_ops,
            "chebyshev_ops must increase monotonically: {} -> {}",
            a.chebyshev_ops,
            b.chebyshev_ops
        );
        assert!(
            b.lattes_ops > a.lattes_ops,
            "lattes_ops must increase monotonically: {} -> {}",
            a.lattes_ops,
            b.lattes_ops
        );
        assert!(
            b.ecc_ops > a.ecc_ops,
            "ecc_ops must increase monotonically: {} -> {}",
            a.ecc_ops,
            b.ecc_ops
        );
        assert!(
            b.rsa_ops > a.rsa_ops,
            "rsa_ops must increase monotonically: {} -> {}",
            a.rsa_ops,
            b.rsa_ops
        );
    }
}

#[test]
fn attack_4_known_plaintext_breaks_v1_and_fails_on_v2() {
    let report = attack_known_plaintext_v1_vs_v2();
    assert_eq!(
        report.v1_recovered_ratio, 1.0,
        "v1 must suffer 100% known-plaintext recovery: {report:?}"
    );
    assert!(
        (0.45..=0.55).contains(&report.v2_bit_match_ratio),
        "v2 bit match ratio must lie in [0.45, 0.55], got {}",
        report.v2_bit_match_ratio
    );
    assert_eq!(report.wav_header_bytes, 44);
}

#[test]
fn attack_5_malleability_and_reduced_bit_bruteforce() {
    let report = attack_malleability_and_reduced_bruteforce(&[8, 12]);
    assert!(report.v1_malleable, "v1 must be malleable");
    assert!(report.v2_tamper_rejected, "v2 must reject tampered ciphertext");
    assert_eq!(report.brute_force.len(), 2);

    for pt in &report.brute_force {
        assert!(
            pt.all_recovered,
            "reduced-bit brute force must succeed at {} bits",
            pt.key_bits
        );
        let expected = f64::from(1u32 << (pt.key_bits - 1));
        assert!(
            (pt.mean_attempts - expected).abs() < expected * 0.5,
            "mean attempts at {} bits should be near ~2^(b-1) ({expected}), got {}",
            pt.key_bits,
            pt.mean_attempts
        );
    }
}

#[test]
fn attack_6_cnn_differential_linear_bias_and_ratcheting() {
    let report = attack_cnn_differential_and_linear_bias(512);
    assert_eq!(report.rounds.len(), 5);
    assert_eq!(
        report.rounds.iter().map(|r| r.rounds).collect::<Vec<_>>(),
        vec![0, 1, 2, 4, 6]
    );

    // 0-round baseline has near-zero diffusion and high linear bias.
    let r0 = &report.rounds[0];
    assert!(
        r0.diff_bit_flip_ratio < 0.05,
        "0-round diff_bit_flip_ratio should be near 0, got {}",
        r0.diff_bit_flip_ratio
    );
    assert!(
        r0.max_linear_bias > 0.45,
        "0-round max_linear_bias should be near 0.5, got {}",
        r0.max_linear_bias
    );

    // Full 6-round production CNN achieves ~0.50 avalanche and negligible linear bias.
    assert!(
        (0.45..=0.55).contains(&report.full_round_diff_ratio),
        "6-round diff_bit_flip_ratio must be in [0.45, 0.55], got {}",
        report.full_round_diff_ratio
    );
    assert!(
        report.full_round_max_linear_bias < 0.10,
        "6-round max_linear_bias must be < 0.10, got {}",
        report.full_round_max_linear_bias
    );
    assert!(
        report.chunk_0_vs_chunk_1_corr.abs() < 0.05,
        "ratcheted chunk 0 vs chunk 1 correlation must be near 0, got {}",
        report.chunk_0_vs_chunk_1_corr
    );
    assert!(
        report.ratcheting_independent,
        "multi-chunk ratcheting independence check must pass: {report:?}"
    );
    assert_eq!(report.ablation_modes.len(), 3);
    assert_eq!(report.ablation_modes[0].mode, "Coupled-Chaos+ARX");
    assert_eq!(report.ablation_modes[1].mode, "Chaos-Neurons-Only");
    assert_eq!(report.ablation_modes[2].mode, "ARX-Only");
    assert!(report.ablation_modes[0].stream_64k_entropy > 7.99);
}

#[test]
fn attack_7_timing_side_channel_and_lattes_blinding() {
    let report = attack_timing_side_channel_audit(200);
    assert_eq!(report.samples_per_class, 200);
    assert!(report.sparse_mean_ns > 0.0);
    assert!(report.dense_mean_ns > 0.0);
    assert!(report.welch_t_statistic.is_finite());
    assert!(
        report.blinding_invariant,
        "LattesFp projective blinding must preserve exact shared secret: {report:?}"
    );
    assert_eq!(report.blinding_trials, 16);
    assert_eq!(report.distinct_blind_factors, 16);
}

#[test]
fn attack_8_lwe_toy_cracked_and_production_fo_verified() {
    let report = attack_lwe_toy_vs_production();
    assert_eq!(report.toy_dim, 6);
    assert_eq!(report.toy_q, 3329);
    assert_eq!(report.toy_eta, 2);
    assert!(
        report.toy_cracked,
        "toy 6-dim LWE instance must be cracked via short-error search: {report:?}"
    );
    assert!(report.toy_candidates_checked > 0);
    assert_eq!(report.prod_dim, 768);
    assert_eq!(report.prod_q, 3329);
    assert_eq!(report.prod_eta, 2);
    assert_eq!(report.prod_bkz_beta, 624);
    assert_eq!(report.prod_optimal_samples, 658);
    let (beta768, m768, cl768, qu768) = estimate_mlwe_core_svp(768, 768, 3329, 2);
    assert_eq!((beta768, m768), (624, 658));
    assert!((cl768 - 182.2).abs() < 0.2);
    assert!((qu768 - 165.4).abs() < 0.2);
    assert!(
        report.prod_classical_log2_ops >= 180.0,
        "CnnLwe-768 classical Core-SVP work must be >= 2^180, got 2^{}",
        report.prod_classical_log2_ops
    );
    assert!(
        report.prod_quantum_log2_ops >= 160.0,
        "CnnLwe-768 quantum Core-SVP work must be >= 2^160, got 2^{}",
        report.prod_quantum_log2_ops
    );
    assert!(
        report.fo_implicit_reject_verified,
        "CnnLwe-768 FO implicit rejection must be verified: {report:?}"
    );
}

#[test]
fn attack_9_shielded_resilience_and_ct_gate() {
    let report = attack_shielded_resilience_and_ct_gate(200);
    assert!(
        report.quad_rail_resilience_verified,
        "Quad-KEM 3-of-4 rail compromise resilience + validation must pass: {report:?}"
    );
    assert!(
        (0.40..=0.60).contains(&report.quad_min_rail_avalanche),
        "Quad-KEM minimum surviving rail avalanche must be near 0.50, got {}",
        report.quad_min_rail_avalanche
    );
    assert!(
        report.fast_stream_chaos_ratchet_verified,
        "FastChaCha per-chunk chaotic ratchet verification must pass: {report:?}"
    );
    assert!(
        report.fast_stream_chunk0_chunk1_corr.abs() < 0.05,
        "FastChaCha chunk 0 vs chunk 1 correlation must be near 0, got {}",
        report.fast_stream_chunk0_chunk1_corr
    );
    assert!(
        (0.40..=0.60).contains(&report.quad_max_rail_avalanche),
        "Quad-KEM maximum surviving rail avalanche must be near 0.50, got {}",
        report.quad_max_rail_avalanche
    );
    assert!(
        report.quad_low_order_x25519_rejected,
        "Quad-KEM must reject low-order X25519 keys/capsules: {report:?}"
    );
    assert!(
        report.quad_fo_implicit_reject_verified,
        "Quad-KEM must preserve ML-KEM/CnnLwe FO implicit rejection: {report:?}"
    );
    assert!(
        report.outer_rejects_before_inner_cnn,
        "Cascade outer Poly1305 must reject forged ciphertext before inner CNN-v2 runs: {report:?}"
    );
    assert_eq!(report.outer_forgery_samples, 200);
    assert!(report.outer_sparse_mean_ns > 0.0);
    assert!(report.outer_dense_mean_ns > 0.0);
    assert!(report.outer_forgery_welch_t.is_finite());
    assert!(
        report.dual_kdf_resilience_verified,
        "Dual-KDF half-collapse test must preserve ~0.50 avalanche from either surviving half: {report:?}"
    );
    assert!(
        (0.40..=0.60).contains(&report.dual_kdf_argon_surviving_avalanche),
        "Dual-KDF Argon2id surviving half avalanche must be near 0.50, got {}",
        report.dual_kdf_argon_surviving_avalanche
    );
    assert!(
        (0.40..=0.60).contains(&report.dual_kdf_chaos_surviving_avalanche),
        "Dual-KDF cnn_kdf_memhard surviving half avalanche must be near 0.50, got {}",
        report.dual_kdf_chaos_surviving_avalanche
    );
}
