//! Pure baselines, 2023 Chaos v1 legacy port, and NIST SP 800-22 statistical battery.

#![forbid(unsafe_code)]

pub mod baselines;
pub mod stats;
pub mod v1_legacy;

pub use baselines::{
    BaselineError, aes256_gcm_roundtrip, chacha20_poly1305_roundtrip, ecc_p256_roundtrip,
    ecc_x25519_roundtrip, rsa_kem_roundtrip,
};
pub use stats::{
    NistReport, chi_square_p_value, run_nist_battery, serial_autocorr, shannon_entropy,
    stereo_cross_channel_corr, strict_avalanche_ratio,
};
pub use v1_legacy::{V1_FILE_TIMES_CSV, V1Key, v1_encrypt_bytes, v1_encrypt_pcm16_stereo};
