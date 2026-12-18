use chaos_bench::baselines::{
    aes256_gcm_roundtrip, chacha20_poly1305_roundtrip, ecc_p256_roundtrip, ecc_x25519_roundtrip,
    rsa_kem_roundtrip,
};
use chaos_bench::stats::{
    NistReport, chi_square_p_value, run_nist_battery, serial_autocorr, shannon_entropy,
    stereo_cross_channel_corr, strict_avalanche_ratio,
};
use chaos_bench::v1_legacy::{
    V1_FILE_TIMES_CSV, V1Key, v1_encrypt_bytes, v1_encrypt_pcm16_stereo,
};
use chaos_core::{AeadSession, CHUNK_SIZE, DEFAULT_RECIPE, MapRegistry};

fn encrypt_cnn_v2_raw_ciphertext(plaintext: &[u8], key: &[u8; 32], nonce: &[u8; 24]) -> Vec<u8> {
    let registry = MapRegistry::default();
    let mut session = AeadSession::new(key, nonce, b"bench-aad", &DEFAULT_RECIPE, &registry)
        .expect("valid builtin recipe");
    let total_chunks = plaintext.len().div_ceil(CHUNK_SIZE).max(1);
    let mut out = Vec::with_capacity(plaintext.len());

    for (idx, slice) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let is_final = idx + 1 == total_chunks;
        let (next_session, chunk) = session
            .seal_chunk(idx as u64, is_final, slice)
            .expect("chunk encryption succeeds");
        session = next_session;
        out.extend_from_slice(&chunk.ciphertext);
    }

    out
}

#[test]
fn v1_legacy_roundtrips_and_exhibits_exact_2023_stereo_leak_vs_cnn_v2() {
    assert_eq!(V1_FILE_TIMES_CSV.len(), 13);
    assert_eq!(V1_FILE_TIMES_CSV[0].0, "WAV_1MG.wav");
    assert_eq!(V1_FILE_TIMES_CSV[12].0, "rainfall_1_hour.wav");

    let key = V1Key::default();

    // Byte round-trip
    let byte_plain: Vec<u8> = (0..2048).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let byte_enc = v1_encrypt_bytes(&byte_plain, &key);
    assert_ne!(byte_enc, byte_plain);
    let byte_dec = v1_encrypt_bytes(&byte_enc, &key);
    assert_eq!(byte_dec, byte_plain);

    // Arbitrary stereo PCM16 round-trip and exact XOR leak invariant
    let stereo_mixed: Vec<[i16; 2]> = (0..4096_i32)
        .map(|i| {
            let l = ((i * 53) % 30_000 - 15_000) as i16;
            let r = ((i * 97 + 1234) % 30_000 - 15_000) as i16;
            [l, r]
        })
        .collect();
    let stereo_enc = v1_encrypt_pcm16_stereo(&stereo_mixed, &key);
    assert_ne!(stereo_enc, stereo_mixed);
    for (p, c) in stereo_mixed.iter().zip(stereo_enc.iter()) {
        assert_eq!(
            c[0] ^ c[1],
            p[0] ^ p[1],
            "v1 must exhibit the exact 2023 identical-keystream stereo XOR leak"
        );
    }
    let stereo_dec = v1_encrypt_pcm16_stereo(&stereo_enc, &key);
    assert_eq!(stereo_dec, stereo_mixed);

    // Identical L/R audio: v1 cross-channel correlation > 0.99, CNN v2 |corr| < 0.05
    let identical_lr: Vec<[i16; 2]> = (0..8192)
        .map(|i| {
            let sample = ((i as f64 * 0.05).sin() * 20_000.0) as i16;
            [sample, sample]
        })
        .collect();

    let v1_lr_enc = v1_encrypt_pcm16_stereo(&identical_lr, &key);
    let v1_corr = stereo_cross_channel_corr(&v1_lr_enc);
    assert!(
        v1_corr > 0.99,
        "expected v1 stereo_cross_channel_corr > 0.99, got {v1_corr}"
    );

    let mut pcm_bytes = Vec::with_capacity(identical_lr.len() * 4);
    for [l, r] in &identical_lr {
        pcm_bytes.extend_from_slice(&l.to_le_bytes());
        pcm_bytes.extend_from_slice(&r.to_le_bytes());
    }
    let v2_ct = encrypt_cnn_v2_raw_ciphertext(&pcm_bytes, &[0x42u8; 32], &[0x24u8; 24]);
    let v2_samples: Vec<[i16; 2]> = v2_ct
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| {
            [
                i16::from_le_bytes([c[0], c[1]]),
                i16::from_le_bytes([c[2], c[3]]),
            ]
        })
        .collect();
    let v2_corr = stereo_cross_channel_corr(&v2_samples);
    assert!(
        v2_corr.abs() < 0.05,
        "expected CNN v2 |stereo_cross_channel_corr| < 0.05, got {v2_corr}"
    );
}

#[test]
fn cnn_v2_1mib_all_zero_passes_entropy_avalanche_and_nist_battery() {
    let plaintext = vec![0u8; 1_048_576];
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 24];
    let ct = encrypt_cnn_v2_raw_ciphertext(&plaintext, &key, &nonce);

    let entropy = shannon_entropy(&ct);
    assert!(
        entropy >= 7.999,
        "expected shannon_entropy >= 7.999, got {entropy}"
    );

    let chi_p = chi_square_p_value(&ct);
    assert!(chi_p >= 0.01, "expected chi_square_p_value >= 0.01, got {chi_p}");

    let autocorr = serial_autocorr(&ct, 1);
    assert!(
        autocorr.abs() < 0.02,
        "expected |serial_autocorr(lag=1)| < 0.02, got {autocorr}"
    );

    let sac = strict_avalanche_ratio(200);
    assert!(
        (0.48..=0.52).contains(&sac),
        "expected strict_avalanche_ratio(200) in [0.48, 0.52], got {sac}"
    );

    let report: NistReport = run_nist_battery(&ct);
    assert!(
        report.monobit_p >= 0.01,
        "monobit_p failed: {}",
        report.monobit_p
    );
    assert!(
        report.block_freq_p >= 0.01,
        "block_freq_p failed: {}",
        report.block_freq_p
    );
    assert!(report.runs_p >= 0.01, "runs_p failed: {}", report.runs_p);
    assert!(
        report.longest_run_p >= 0.01,
        "longest_run_p failed: {}",
        report.longest_run_p
    );
    assert!(report.cusum_p >= 0.01, "cusum_p failed: {}", report.cusum_p);
    assert!(
        report.approx_entropy_p >= 0.01,
        "approx_entropy_p failed: {}",
        report.approx_entropy_p
    );
    assert!(
        report.dft_spectral_p >= 0.01,
        "dft_spectral_p failed: {}",
        report.dft_spectral_p
    );
}

#[test]
fn external_baselines_roundtrip_deterministically() {
    let seed = [0xA5u8; 32];

    let (rsa_a1, rsa_b1) = rsa_kem_roundtrip(2048, seed).expect("RSA-2048 roundtrip");
    let (rsa_a2, rsa_b2) = rsa_kem_roundtrip(2048, seed).expect("RSA-2048 deterministic");
    assert_eq!(rsa_a1, rsa_b1);
    assert_eq!(rsa_a1, rsa_a2);
    assert_eq!(rsa_b1, rsa_b2);

    let (p256_a1, p256_b1) = ecc_p256_roundtrip(seed).expect("P-256 roundtrip");
    let (p256_a2, p256_b2) = ecc_p256_roundtrip(seed).expect("P-256 deterministic");
    assert_eq!(p256_a1, p256_b1);
    assert_eq!(p256_a1, p256_a2);
    assert_eq!(p256_b1, p256_b2);

    let (x_a1, x_b1) = ecc_x25519_roundtrip(seed).expect("X25519 roundtrip");
    let (x_a2, x_b2) = ecc_x25519_roundtrip(seed).expect("X25519 deterministic");
    assert_eq!(x_a1, x_b1);
    assert_eq!(x_a1, x_a2);
    assert_eq!(x_b1, x_b2);

    let sym_key = [0x33u8; 32];
    let sym_nonce = [0x77u8; 12];
    let plain = b"deterministic baseline roundtrip payload 0123456789";

    let (aes_ct1, aes_pt1) =
        aes256_gcm_roundtrip(&sym_key, &sym_nonce, plain).expect("AES-256-GCM roundtrip");
    let (aes_ct2, aes_pt2) =
        aes256_gcm_roundtrip(&sym_key, &sym_nonce, plain).expect("AES-256-GCM deterministic");
    assert_eq!(aes_pt1, plain);
    assert_eq!(aes_ct1, aes_ct2);
    assert_eq!(aes_pt1, aes_pt2);

    let (cc_ct1, cc_pt1) =
        chacha20_poly1305_roundtrip(&sym_key, &sym_nonce, plain).expect("ChaCha20-Poly1305");
    let (cc_ct2, cc_pt2) =
        chacha20_poly1305_roundtrip(&sym_key, &sym_nonce, plain).expect("ChaCha20 deterministic");
    assert_eq!(cc_pt1, plain);
    assert_eq!(cc_ct1, cc_ct2);
    assert_eq!(cc_pt1, cc_pt2);
}
