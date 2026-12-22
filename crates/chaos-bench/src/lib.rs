//! Pure baselines, 2023 Chaos v1 legacy port, NIST SP 800-22 statistical battery,
//! and 9 executable active cryptanalysis harnesses.

#![forbid(unsafe_code)]

pub mod attacks;
pub mod baselines;
pub mod stats;
pub mod v1_legacy;

pub use attacks::{
    AblationModeSummary, BergamoReport, BruteForcePoint, DifferentialAuditReport,
    KnownPlaintextReport, LweAttackReport, MalleabilityReport, RoundBiasPoint, ScalingPoint,
    ShieldAuditReport, TimingAuditReport, TwistAttackReport, attack_bergamo_f64_chebyshev,
    attack_chebyshev_quadratic_twist, attack_cnn_differential_and_linear_bias,
    attack_known_plaintext_v1_vs_v2, attack_lwe_toy_vs_production,
    attack_malleability_and_reduced_bruteforce, attack_scaled_bit_asymmetric_race,
    attack_shielded_resilience_and_ct_gate, attack_timing_side_channel_audit,
    estimate_mlwe_core_svp,
};
pub use baselines::{
    BaselineError, aes256_gcm_roundtrip, chacha20_poly1305_roundtrip, ecc_p256_roundtrip,
    ecc_x25519_roundtrip, rsa_kem_roundtrip,
};
pub use stats::{
    NistReport, chi_square_p_value, run_nist_battery, serial_autocorr, shannon_entropy,
    stereo_cross_channel_corr, strict_avalanche_ratio,
};
pub use v1_legacy::{V1_FILE_TIMES_CSV, V1Key, v1_encrypt_bytes, v1_encrypt_pcm16_stereo};
