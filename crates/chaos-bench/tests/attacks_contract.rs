use chaos_bench::attacks::{
    attack_bergamo_f64_chebyshev, attack_chebyshev_quadratic_twist,
    attack_known_plaintext_v1_vs_v2, attack_malleability_and_reduced_bruteforce,
    attack_scaled_bit_asymmetric_race,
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
