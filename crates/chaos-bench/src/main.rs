//! Thin imperative CLI report generator for `chaos-bench`.
//!
//! Runs asymmetric KEM timings, symmetric & cascade AEAD throughput benchmarks, memory-hard
//! KDF benchmarks, NIST SP 800-22 statistical checks, 2023 `v1` CSV comparison, and all 9 active
//! crackability & hardening audit harnesses, emitting `summary.json`, `asymmetric.csv`,
//! `throughput.csv`, `end_to_end_files.csv`, `crackability.csv`, and `REPORT.md`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use chaos_bench::{
    BergamoReport, DifferentialAuditReport, KnownPlaintextReport, LweAttackReport,
    MalleabilityReport, NistReport, ScalingPoint, ShieldAuditReport, TimingAuditReport,
    TwistAttackReport, V1_FILE_TIMES_CSV, V1Key, attack_bergamo_f64_chebyshev,
    attack_chebyshev_quadratic_twist, attack_cnn_differential_and_linear_bias,
    attack_known_plaintext_v1_vs_v2, attack_lwe_toy_vs_production,
    attack_malleability_and_reduced_bruteforce, attack_scaled_bit_asymmetric_race,
    attack_shielded_resilience_and_ct_gate, attack_timing_side_channel_audit, chi_square_p_value,
    run_nist_battery, serial_autocorr, shannon_entropy, stereo_cross_channel_corr,
    strict_avalanche_ratio, v1_encrypt_pcm16_stereo,
};
use chaos_core::{
    DEFAULT_RECIPE, FAST_RECIPE, MapRegistry, MemHardParams, cnn_kdf_memhard, open_payload,
    seal_payload,
};
use chaos_kem::{
    CHEB_ELEM_LEN, KemMode, LATTES_ELEM_LEN, LWE_CAPSULE_LEN, LWE_PK_LEN, decaps,
    encaps_with_seed, keygen_from_seed,
};
use chaos_shield::{
    QUAD_CAPSULE_LEN, QUAD_PK_LEN, ShieldStreamProfile, argon2id_only_kdf, quad_decaps,
    quad_encaps_with_seed, quad_keygen_from_seed, shield_kdf_passphrase, shield_open_payload,
    shield_seal_payload,
};
use clap::Parser;
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _};
use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use rsa::sha2::Sha256;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

#[derive(Parser, Debug)]
#[command(
    name = "chaos-bench",
    about = "Run pure-chaos + Shielded v3 vs RSA/ECC/ML-KEM/AES/ChaCha20 benchmarks and 9 active cryptanalysis harnesses"
)]
struct Args {
    /// Directory where summary.json, CSVs, and REPORT.md will be written.
    #[arg(long, default_value = "docs/benchmarks")]
    out_dir: PathBuf,

    /// Maximum bit length for Attack 3 scaled-bit asymmetric cryptanalysis race (e.g. 28..=40).
    #[arg(long, default_value_t = 32)]
    max_attack_bits: u32,
}

#[derive(Clone, Debug, Serialize)]
struct AsymmetricRow {
    algorithm: String,
    keygen_ms: f64,
    encaps_ms: f64,
    decaps_ms: f64,
    public_key_bytes: usize,
    capsule_bytes: usize,
}

#[derive(Clone, Debug, Serialize)]
struct ThroughputRow {
    cipher: String,
    size_bytes: usize,
    mib_per_sec: f64,
    elapsed_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
struct V1ComparisonRow {
    filename: String,
    size_mb: f64,
    v1_python_sec: f64,
    v1_python_mb_per_sec: f64,
    projected_v2_6map_sec: f64,
    projected_v2_2map_sec: f64,
    speedup_6map: f64,
    speedup_2map: f64,
}

#[derive(Clone, Debug, Serialize)]
struct StatsSummary {
    shannon_entropy: f64,
    chi_square_p: f64,
    serial_autocorr_lag1: f64,
    sac_ratio: f64,
    v1_stereo_corr: f64,
    v2_stereo_corr: f64,
    nist: NistReport,
}

#[derive(Clone, Debug, Serialize)]
struct KdfMemHardRow {
    algorithm: String,
    label: String,
    m_cost_mib: u32,
    m_cost_kib: u32,
    t_cost: u32,
    elapsed_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
struct EndToEndFileRow {
    algorithm: String,
    size_bytes: usize,
    encrypt_ms: f64,
    decrypt_ms: f64,
    effective_enc_mib_per_sec: f64,
    kem_share_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
struct BenchmarkSummary {
    asymmetric: Vec<AsymmetricRow>,
    throughput: Vec<ThroughputRow>,
    kdf_memhard: Vec<KdfMemHardRow>,
    end_to_end_files: Vec<EndToEndFileRow>,
    v1_comparison: Vec<V1ComparisonRow>,
    stats: StatsSummary,
    attack_1_bergamo: BergamoReport,
    attack_2_twist: TwistAttackReport,
    attack_3_scaling: Vec<ScalingPoint>,
    attack_4_known_plaintext: KnownPlaintextReport,
    attack_5_malleability: MalleabilityReport,
    attack_6_differential: DifferentialAuditReport,
    attack_7_timing: TimingAuditReport,
    attack_8_lwe: LweAttackReport,
    attack_9_shield: ShieldAuditReport,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    fs::create_dir_all(&args.out_dir)?;

    let asymmetric = measure_asymmetric()?;
    let throughput = measure_throughput()?;
    let kdf_memhard = measure_kdf_memhard()?;
    let end_to_end_files = measure_end_to_end_files()?;
    let v1_comparison = build_v1_comparison(&throughput);
    let stats = measure_stats()?;

    let attack_1_bergamo = attack_bergamo_f64_chebyshev(0.73, 12_345, 67_890);
    let attack_2_twist = attack_chebyshev_quadratic_twist();

    let max_bits = args.max_attack_bits.clamp(20, 44);
    let bit_sizes: Vec<u32> = (20..=max_bits).step_by(4).collect();
    let attack_3_scaling = attack_scaled_bit_asymmetric_race(&bit_sizes);
    let attack_4_known_plaintext = attack_known_plaintext_v1_vs_v2();
    let attack_5_malleability = attack_malleability_and_reduced_bruteforce(&[8, 12]);
    let attack_6_differential = attack_cnn_differential_and_linear_bias(1024);
    let attack_7_timing = attack_timing_side_channel_audit(500);
    let attack_8_lwe = attack_lwe_toy_vs_production();
    let attack_9_shield = attack_shielded_resilience_and_ct_gate(500);

    let summary = BenchmarkSummary {
        asymmetric,
        throughput,
        kdf_memhard,
        end_to_end_files,
        v1_comparison,
        stats,
        attack_1_bergamo,
        attack_2_twist,
        attack_3_scaling,
        attack_4_known_plaintext,
        attack_5_malleability,
        attack_6_differential,
        attack_7_timing,
        attack_8_lwe,
        attack_9_shield,
    };

    fs::write(
        args.out_dir.join("summary.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;
    fs::write(
        args.out_dir.join("asymmetric.csv"),
        format_asymmetric_csv(&summary.asymmetric),
    )?;
    fs::write(
        args.out_dir.join("throughput.csv"),
        format_throughput_csv(&summary.throughput),
    )?;
    fs::write(
        args.out_dir.join("end_to_end_files.csv"),
        format_end_to_end_csv(&summary.end_to_end_files),
    )?;
    fs::write(
        args.out_dir.join("crackability.csv"),
        format_crackability_csv(&summary),
    )?;
    fs::write(args.out_dir.join("REPORT.md"), format_markdown_report(&summary))?;

    println!("Wrote benchmark artifacts to {}", args.out_dir.display());
    Ok(())
}

fn measure_asymmetric() -> Result<Vec<AsymmetricRow>, Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    let seed = [0x11u8; 64];
    let eph_seed = [0x22u8; 64];

    for (name, mode, pk_bytes, cap_bytes, iters) in [
        ("ChebyshevFp", KemMode::Chebyshev, CHEB_ELEM_LEN, CHEB_ELEM_LEN, 3u32),
        ("LattesFp", KemMode::Lattes, LATTES_ELEM_LEN, LATTES_ELEM_LEN, 20u32),
        (
            "HybridChaos",
            KemMode::HybridChaos,
            CHEB_ELEM_LEN + LATTES_ELEM_LEN,
            CHEB_ELEM_LEN + LATTES_ELEM_LEN,
            3u32,
        ),
        ("CnnLwe", KemMode::CnnLwe, LWE_PK_LEN, LWE_CAPSULE_LEN, 5u32),
        (
            "PqHybridChaos",
            KemMode::PqHybridChaos,
            CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_PK_LEN,
            CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN,
            3u32,
        ),
    ] {
        let t0 = Instant::now();
        let (pk, sk) = {
            let mut last = black_box(keygen_from_seed(mode, black_box(&seed)));
            for _ in 1..iters {
                last = black_box(keygen_from_seed(mode, black_box(&seed)));
            }
            last
        };
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

        let t1 = Instant::now();
        let mut last_cap = Vec::new();
        for _ in 0..iters {
            let (cap, ss) = encaps_with_seed(black_box(&pk), black_box(&eph_seed))?;
            let _ = black_box(ss);
            last_cap = black_box(cap);
        }
        let encaps_ms = t1.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

        let t2 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(decaps(black_box(&sk), black_box(&last_cap))?);
        }
        let decaps_ms = t2.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

        rows.push(AsymmetricRow {
            algorithm: name.to_string(),
            keygen_ms,
            encaps_ms,
            decaps_ms,
            public_key_bytes: pk_bytes,
            capsule_bytes: cap_bytes,
        });
    }

    // Standalone ML-KEM-768 (FIPS 203)
    let mlkem_iters = 50u32;
    let mlkem_d = [0x12u8; 32];
    let mlkem_z = [0x13u8; 32];
    let mlkem_m = [0x14u8; 32];
    let t_ml_kg = Instant::now();
    let (ml_ek, ml_dk) = {
        let mut last = black_box(ml_kem_768::KG::keygen_from_seed(
            black_box(mlkem_d),
            black_box(mlkem_z),
        ));
        for _ in 1..mlkem_iters {
            last = black_box(ml_kem_768::KG::keygen_from_seed(
                black_box(mlkem_d),
                black_box(mlkem_z),
            ));
        }
        last
    };
    let ml_kg_ms = t_ml_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(mlkem_iters);

    let t_ml_enc = Instant::now();
    let mut last_ml_ct = {
        let (ssk, ct) = ml_ek.encaps_from_seed(black_box(&mlkem_m));
        let _ = black_box(ssk);
        black_box(ct)
    };
    for _ in 1..mlkem_iters {
        let (ssk, ct) = ml_ek.encaps_from_seed(black_box(&mlkem_m));
        let _ = black_box(ssk);
        last_ml_ct = black_box(ct);
    }
    let ml_enc_ms = t_ml_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(mlkem_iters);

    let t_ml_dec = Instant::now();
    for _ in 0..mlkem_iters {
        let _ = black_box(
            ml_dk
                .try_decaps(black_box(&last_ml_ct))
                .map_err(|_| "ML-KEM-768 decaps failed")?,
        );
    }
    let ml_dec_ms = t_ml_dec.elapsed().as_secs_f64() * 1000.0 / f64::from(mlkem_iters);

    rows.push(AsymmetricRow {
        algorithm: "ML-KEM-768".to_string(),
        keygen_ms: ml_kg_ms,
        encaps_ms: ml_enc_ms,
        decaps_ms: ml_dec_ms,
        public_key_bytes: ml_kem_768::EK_LEN,
        capsule_bytes: ml_kem_768::CT_LEN,
    });

    // Shielded-Quad-KEM (X25519 + ML-KEM-768 + LattesFp + CnnLwe-768)
    let quad_iters = 5u32;
    let t_q_kg = Instant::now();
    let (q_pk, q_sk) = {
        let mut last = black_box(quad_keygen_from_seed(black_box(&seed)));
        for _ in 1..quad_iters {
            last = black_box(quad_keygen_from_seed(black_box(&seed)));
        }
        last
    };
    let q_kg_ms = t_q_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(quad_iters);

    let t_q_enc = Instant::now();
    let mut last_q_cap = [0u8; QUAD_CAPSULE_LEN];
    for _ in 0..quad_iters {
        let (cap, ss) = quad_encaps_with_seed(black_box(&q_pk), black_box(&eph_seed))?;
        let _ = black_box(ss);
        last_q_cap = black_box(cap);
    }
    let q_enc_ms = t_q_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(quad_iters);

    let t_q_dec = Instant::now();
    for _ in 0..quad_iters {
        let _ = black_box(quad_decaps(black_box(&q_sk), black_box(&last_q_cap))?);
    }
    let q_dec_ms = t_q_dec.elapsed().as_secs_f64() * 1000.0 / f64::from(quad_iters);

    rows.push(AsymmetricRow {
        algorithm: "Shielded-Quad-KEM".to_string(),
        keygen_ms: q_kg_ms,
        encaps_ms: q_enc_ms,
        decaps_ms: q_dec_ms,
        public_key_bytes: QUAD_PK_LEN,
        capsule_bytes: QUAD_CAPSULE_LEN,
    });

    // ECC-P256: measure keygen (random + public_key), decaps (diffie_hellman), and encaps (random + public_key + diffie_hellman).
    let ecc_iters = 20u32;
    let mut rng_p = ChaCha20Rng::from_seed([0x33u8; 32]);
    let peer_sk = P256EphemeralSecret::random(&mut rng_p);
    let peer_pk = peer_sk.public_key();

    let t_p256_kg = Instant::now();
    let mut last_p256_sk = P256EphemeralSecret::random(&mut rng_p);
    let _ = black_box(last_p256_sk.public_key());
    for _ in 1..ecc_iters {
        last_p256_sk = P256EphemeralSecret::random(&mut rng_p);
        let _ = black_box(last_p256_sk.public_key());
    }
    let p256_kg_ms = t_p256_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(ecc_iters);

    let t_p256_enc = Instant::now();
    for _ in 0..ecc_iters {
        let eph_sk = P256EphemeralSecret::random(&mut rng_p);
        let _ = black_box(eph_sk.public_key());
        let _ = black_box(eph_sk.diffie_hellman(black_box(&peer_pk)));
    }
    let p256_enc_ms = t_p256_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(ecc_iters);

    let t_p256_dec = Instant::now();
    for _ in 0..ecc_iters {
        let _ = black_box(last_p256_sk.diffie_hellman(black_box(&peer_pk)));
    }
    let p256_dec_ms = t_p256_dec.elapsed().as_secs_f64() * 1000.0 / f64::from(ecc_iters);

    rows.push(AsymmetricRow {
        algorithm: "ECC-P256".to_string(),
        keygen_ms: p256_kg_ms,
        encaps_ms: p256_enc_ms,
        decaps_ms: p256_dec_ms,
        public_key_bytes: 33,
        capsule_bytes: 33,
    });

    // ECC-X25519
    let x_iters = 50u32;
    let mut rng_x = ChaCha20Rng::from_seed([0x44u8; 32]);
    let x_peer_sk = X25519StaticSecret::random_from_rng(&mut rng_x);
    let x_peer_pk = X25519PublicKey::from(&x_peer_sk);
    let t_x_kg = Instant::now();
    let mut last_x_sk = X25519StaticSecret::random_from_rng(&mut rng_x);
    let _ = black_box(X25519PublicKey::from(&last_x_sk));
    for _ in 1..x_iters {
        last_x_sk = X25519StaticSecret::random_from_rng(&mut rng_x);
        let _ = black_box(X25519PublicKey::from(&last_x_sk));
    }
    let x_kg_ms = t_x_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(x_iters);
    let t_x_dh = Instant::now();
    for _ in 0..x_iters {
        let _ = black_box(last_x_sk.diffie_hellman(black_box(&x_peer_pk)));
    }
    let x_dh_ms = t_x_dh.elapsed().as_secs_f64() * 1000.0 / f64::from(x_iters);
    rows.push(AsymmetricRow {
        algorithm: "ECC-X25519".to_string(),
        keygen_ms: x_kg_ms,
        encaps_ms: x_kg_ms + x_dh_ms,
        decaps_ms: x_dh_ms,
        public_key_bytes: 32,
        capsule_bytes: 32,
    });

    // RSA-2048 and RSA-3072
    let secret_msg = [0x55u8; 32];
    for (label, bits) in [("RSA-2048", 2048usize), ("RSA-3072", 3072usize)] {
        let mut rng_r = ChaCha20Rng::from_seed([0x66u8; 32]);
        let t_kg = Instant::now();
        let priv_key = black_box(RsaPrivateKey::new(&mut rng_r, bits)?);
        let keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;
        let pub_key = RsaPublicKey::from(&priv_key);

        let rsa_iters = 5u32;
        let t_enc = Instant::now();
        let mut last_ct = Vec::new();
        for _ in 0..rsa_iters {
            last_ct = black_box(pub_key.encrypt(
                &mut rng_r,
                Oaep::new::<Sha256>(),
                black_box(&secret_msg),
            )?);
        }
        let encaps_ms = t_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(rsa_iters);

        let t_dec = Instant::now();
        for _ in 0..rsa_iters {
            let _ = black_box(priv_key.decrypt(Oaep::new::<Sha256>(), black_box(&last_ct))?);
        }
        let decaps_ms = t_dec.elapsed().as_secs_f64() * 1000.0 / f64::from(rsa_iters);

        rows.push(AsymmetricRow {
            algorithm: label.to_string(),
            keygen_ms,
            encaps_ms,
            decaps_ms,
            public_key_bytes: bits / 8,
            capsule_bytes: bits / 8,
        });
    }

    Ok(rows)
}

fn measure_throughput() -> Result<Vec<ThroughputRow>, Box<dyn std::error::Error>> {
    let registry = MapRegistry::default();
    let key = [0xAAu8; 32];
    let nonce24 = [0xBBu8; 24];
    let nonce12 = [0xCCu8; 12];
    let aad = b"bench-aad";

    let aes = Aes256Gcm::new((&key).into());
    let chacha = ChaCha20Poly1305::new((&key).into());
    let aes_nonce = AesNonce::from_slice(&nonce12);
    let chacha_nonce = ChaChaNonce::from_slice(&nonce12);

    let mut rows = Vec::new();
    for (size, iters) in [
        (1_024usize, 50u32),
        (65_536usize, 10u32),
        (1_048_576usize, 2u32),
        (10_485_760usize, 1u32),
        (67_108_864usize, 1u32),
    ] {
        let payload = vec![0x5Au8; size];
        let total_mib = (size as f64 * f64::from(iters)) / (1024.0 * 1024.0);

        let t0 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(seal_payload(
                black_box(&key),
                black_box(&nonce24),
                black_box(aad),
                &DEFAULT_RECIPE,
                &registry,
                black_box(&payload),
            )?);
        }
        let d0 = t0.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "CNN-v2-6map".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / d0.max(1e-9),
            elapsed_ms: d0 * 1000.0 / f64::from(iters),
        });

        let t1 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(seal_payload(
                black_box(&key),
                black_box(&nonce24),
                black_box(aad),
                &FAST_RECIPE,
                &registry,
                black_box(&payload),
            )?);
        }
        let d1 = t1.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "CNN-v2-2map".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / d1.max(1e-9),
            elapsed_ms: d1 * 1000.0 / f64::from(iters),
        });

        let ts1 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(shield_seal_payload(
                ShieldStreamProfile::Cascade,
                black_box(&key),
                black_box(&nonce24),
                black_box(aad),
                &DEFAULT_RECIPE,
                &registry,
                black_box(&payload),
            )?);
        }
        let ds1 = ts1.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "Shield-Cascade-6map".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / ds1.max(1e-9),
            elapsed_ms: ds1 * 1000.0 / f64::from(iters),
        });

        let ts2 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(shield_seal_payload(
                ShieldStreamProfile::Cascade,
                black_box(&key),
                black_box(&nonce24),
                black_box(aad),
                &FAST_RECIPE,
                &registry,
                black_box(&payload),
            )?);
        }
        let ds2 = ts2.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "Shield-Cascade-2map".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / ds2.max(1e-9),
            elapsed_ms: ds2 * 1000.0 / f64::from(iters),
        });

        let ts3 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(shield_seal_payload(
                ShieldStreamProfile::FastChaCha,
                black_box(&key),
                black_box(&nonce24),
                black_box(aad),
                &FAST_RECIPE,
                &registry,
                black_box(&payload),
            )?);
        }
        let ds3 = ts3.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "Shield-Fast-ChaCha".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / ds3.max(1e-9),
            elapsed_ms: ds3 * 1000.0 / f64::from(iters),
        });

        let t2 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(
                aes.encrypt(aes_nonce, black_box(payload.as_slice()))
                    .map_err(|_| "AES-256-GCM encrypt failed")?,
            );
        }
        let d2 = t2.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "AES-256-GCM".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / d2.max(1e-9),
            elapsed_ms: d2 * 1000.0 / f64::from(iters),
        });

        let t3 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(
                chacha
                    .encrypt(chacha_nonce, black_box(payload.as_slice()))
                    .map_err(|_| "ChaCha20-Poly1305 encrypt failed")?,
            );
        }
        let d3 = t3.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "ChaCha20-Poly1305".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / d3.max(1e-9),
            elapsed_ms: d3 * 1000.0 / f64::from(iters),
        });
    }

    Ok(rows)
}

fn measure_kdf_memhard() -> Result<Vec<KdfMemHardRow>, Box<dyn std::error::Error>> {
    let passphrase = b"ergodic-benchmark-passphrase";
    let salt = [0xD4u8; 32];
    let mut rows = Vec::new();

    for (label, m_cost_mib, iters) in [("1 MiB", 1u32, 3u32), ("16 MiB", 16u32, 2u32), ("64 MiB", 64u32, 1u32)] {
        let m_cost_kib = m_cost_mib * 1024;
        let params = MemHardParams {
            m_cost_kib,
            t_cost: 2,
        };

        let t_argon = Instant::now();
        for _ in 0..iters {
            let _ = black_box(argon2id_only_kdf(
                black_box(passphrase),
                black_box(&salt),
                black_box(params),
            )?);
        }
        let argon_ms = t_argon.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);
        rows.push(KdfMemHardRow {
            algorithm: "Argon2id".to_string(),
            label: label.to_string(),
            m_cost_mib,
            m_cost_kib,
            t_cost: params.t_cost,
            elapsed_ms: argon_ms,
        });

        let t_cnn = Instant::now();
        for _ in 0..iters {
            let _ = black_box(cnn_kdf_memhard(
                black_box(passphrase),
                black_box(&salt),
                black_box(params),
            )?);
        }
        let cnn_ms = t_cnn.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);
        rows.push(KdfMemHardRow {
            algorithm: "cnn_kdf_memhard".to_string(),
            label: label.to_string(),
            m_cost_mib,
            m_cost_kib,
            t_cost: params.t_cost,
            elapsed_ms: cnn_ms,
        });

        let t_dual = Instant::now();
        for _ in 0..iters {
            let _ = black_box(shield_kdf_passphrase(
                black_box(passphrase),
                black_box(&salt),
                black_box(params),
            )?);
        }
        let dual_ms = t_dual.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);
        rows.push(KdfMemHardRow {
            algorithm: "Shield-Dual-KDF".to_string(),
            label: label.to_string(),
            m_cost_mib,
            m_cost_kib,
            t_cost: params.t_cost,
            elapsed_ms: dual_ms,
        });
    }

    Ok(rows)
}

fn measure_end_to_end_files() -> Result<Vec<EndToEndFileRow>, Box<dyn std::error::Error>> {
    let registry = MapRegistry::default();
    let seed = [0x19u8; 64];
    let eph_seed = [0x29u8; 64];
    let nonce24 = [0x39u8; 24];
    let nonce12 = [0x49u8; 12];
    let aad = b"e2e-file-bench";

    // Pre-generate deterministic recipient keypairs for each end-to-end stack.
    let (pq_pk, pq_sk) = keygen_from_seed(KemMode::PqHybridChaos, &seed);
    let (lat_pk, lat_sk) = keygen_from_seed(KemMode::Lattes, &seed);
    let (quad_pk, quad_sk) = quad_keygen_from_seed(&seed);

    let mut rsa_rng = ChaCha20Rng::from_seed([0x59u8; 32]);
    let rsa_sk = RsaPrivateKey::new(&mut rsa_rng, 3072)?;
    let rsa_pk = RsaPublicKey::from(&rsa_sk);

    let mut x_rng = ChaCha20Rng::from_seed([0x69u8; 32]);
    let x_recip_sk = X25519StaticSecret::random_from_rng(&mut x_rng);
    let x_recip_pk = X25519PublicKey::from(&x_recip_sk);

    let sizes: &[usize] = &[1_024, 65_536, 1_048_576, 10_485_760, 67_108_864];
    let mut rows = Vec::with_capacity(sizes.len() * 6);

    for &size in sizes {
        let payload = vec![0x5Au8; size];
        let size_mib = (size as f64) / (1024.0 * 1024.0);

        // 1. PqHybridChaos + CNN-v2-6map
        let t_enc = Instant::now();
        let (pq_cap, pq_ss) = encaps_with_seed(black_box(&pq_pk), black_box(&eph_seed))?;
        let pq_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let pq_ct = black_box(seal_payload(
            black_box(&pq_ss),
            black_box(&nonce24),
            black_box(aad),
            &DEFAULT_RECIPE,
            &registry,
            black_box(&payload),
        )?);
        let pq_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let pq_dec_ss = decaps(black_box(&pq_sk), black_box(&pq_cap))?;
        let _ = black_box(open_payload(
            black_box(&pq_dec_ss),
            black_box(&nonce24),
            black_box(aad),
            &DEFAULT_RECIPE,
            &registry,
            black_box(&pq_ct),
        )?);
        let pq_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "PqHybridChaos + CNN-v2-6map".to_string(),
            size_bytes: size,
            encrypt_ms: pq_enc_ms,
            decrypt_ms: pq_dec_ms,
            effective_enc_mib_per_sec: size_mib / (pq_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * pq_kem_ms / pq_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });

        // 2. LattesFp + CNN-v2-2map
        let t_enc = Instant::now();
        let (lat_cap, lat_ss) = encaps_with_seed(black_box(&lat_pk), black_box(&eph_seed))?;
        let lat_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let lat_ct = black_box(seal_payload(
            black_box(&lat_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&payload),
        )?);
        let lat_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let lat_dec_ss = decaps(black_box(&lat_sk), black_box(&lat_cap))?;
        let _ = black_box(open_payload(
            black_box(&lat_dec_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&lat_ct),
        )?);
        let lat_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "LattesFp + CNN-v2-2map".to_string(),
            size_bytes: size,
            encrypt_ms: lat_enc_ms,
            decrypt_ms: lat_dec_ms,
            effective_enc_mib_per_sec: size_mib / (lat_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * lat_kem_ms / lat_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });

        // 2b. Shielded-Quad-KEM + Shield-Cascade-2map
        let t_enc = Instant::now();
        let (qc_cap, qc_ss) = quad_encaps_with_seed(black_box(&quad_pk), black_box(&eph_seed))?;
        let qc_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let qc_ct = black_box(shield_seal_payload(
            ShieldStreamProfile::Cascade,
            black_box(&qc_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&payload),
        )?);
        let qc_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let qc_dec_ss = quad_decaps(black_box(&quad_sk), black_box(&qc_cap))?;
        let _ = black_box(shield_open_payload(
            ShieldStreamProfile::Cascade,
            black_box(&qc_dec_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&qc_ct),
        )?);
        let qc_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "Shielded-Quad-KEM + Shield-Cascade-2map".to_string(),
            size_bytes: size,
            encrypt_ms: qc_enc_ms,
            decrypt_ms: qc_dec_ms,
            effective_enc_mib_per_sec: size_mib / (qc_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * qc_kem_ms / qc_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });

        // 2c. Shielded-Quad-KEM + Shield-Fast-ChaCha
        let t_enc = Instant::now();
        let (qf_cap, qf_ss) = quad_encaps_with_seed(black_box(&quad_pk), black_box(&eph_seed))?;
        let qf_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let qf_ct = black_box(shield_seal_payload(
            ShieldStreamProfile::FastChaCha,
            black_box(&qf_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&payload),
        )?);
        let qf_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let qf_dec_ss = quad_decaps(black_box(&quad_sk), black_box(&qf_cap))?;
        let _ = black_box(shield_open_payload(
            ShieldStreamProfile::FastChaCha,
            black_box(&qf_dec_ss),
            black_box(&nonce24),
            black_box(aad),
            &FAST_RECIPE,
            &registry,
            black_box(&qf_ct),
        )?);
        let qf_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "Shielded-Quad-KEM + Shield-Fast-ChaCha".to_string(),
            size_bytes: size,
            encrypt_ms: qf_enc_ms,
            decrypt_ms: qf_dec_ms,
            effective_enc_mib_per_sec: size_mib / (qf_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * qf_kem_ms / qf_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });

        // 3. RSA-3072-OAEP + AES-256-GCM
        let session_key = [0x79u8; 32];
        let aes_nonce = AesNonce::from_slice(&nonce12);
        let t_enc = Instant::now();
        let rsa_cap = black_box(rsa_pk.encrypt(
            &mut rsa_rng,
            Oaep::new::<Sha256>(),
            black_box(&session_key),
        )?);
        let rsa_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let aes = Aes256Gcm::new((&session_key).into());
        let rsa_ct = black_box(
            aes.encrypt(aes_nonce, black_box(payload.as_slice()))
                .map_err(|_| "AES-256-GCM encrypt failed")?,
        );
        let rsa_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let rec_key_vec = black_box(rsa_sk.decrypt(Oaep::new::<Sha256>(), black_box(&rsa_cap))?);
        let rec_key: [u8; 32] = rec_key_vec
            .try_into()
            .map_err(|_| "RSA-3072 decrypted session key length mismatch")?;
        let aes_dec = Aes256Gcm::new((&rec_key).into());
        let _ = black_box(
            aes_dec
                .decrypt(aes_nonce, black_box(rsa_ct.as_slice()))
                .map_err(|_| "AES-256-GCM decrypt failed")?,
        );
        let rsa_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "RSA-3072-OAEP + AES-256-GCM".to_string(),
            size_bytes: size,
            encrypt_ms: rsa_enc_ms,
            decrypt_ms: rsa_dec_ms,
            effective_enc_mib_per_sec: size_mib / (rsa_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * rsa_kem_ms / rsa_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });

        // 4. ECC-X25519 + ChaCha20-Poly1305
        let chacha_nonce = ChaChaNonce::from_slice(&nonce12);
        let t_enc = Instant::now();
        let eph_sk = X25519StaticSecret::random_from_rng(&mut x_rng);
        let eph_pk = black_box(X25519PublicKey::from(&eph_sk));
        let x_ss = black_box(eph_sk.diffie_hellman(black_box(&x_recip_pk)).to_bytes());
        let x_kem_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let chacha = ChaCha20Poly1305::new((&x_ss).into());
        let x_ct = black_box(
            chacha
                .encrypt(chacha_nonce, black_box(payload.as_slice()))
                .map_err(|_| "ChaCha20-Poly1305 encrypt failed")?,
        );
        let x_enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let t_dec = Instant::now();
        let x_dec_ss = black_box(x_recip_sk.diffie_hellman(black_box(&eph_pk)).to_bytes());
        let chacha_dec = ChaCha20Poly1305::new((&x_dec_ss).into());
        let _ = black_box(
            chacha_dec
                .decrypt(chacha_nonce, black_box(x_ct.as_slice()))
                .map_err(|_| "ChaCha20-Poly1305 decrypt failed")?,
        );
        let x_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

        rows.push(EndToEndFileRow {
            algorithm: "ECC-X25519 + ChaCha20-Poly1305".to_string(),
            size_bytes: size,
            encrypt_ms: x_enc_ms,
            decrypt_ms: x_dec_ms,
            effective_enc_mib_per_sec: size_mib / (x_enc_ms / 1000.0).max(1e-9),
            kem_share_pct: (100.0 * x_kem_ms / x_enc_ms.max(1e-9)).clamp(0.0, 100.0),
        });
    }

    Ok(rows)
}

fn build_v1_comparison(throughput: &[ThroughputRow]) -> Vec<V1ComparisonRow> {
    let v2_6map_mib_s = throughput
        .iter()
        .find(|r| r.cipher == "CNN-v2-6map" && r.size_bytes == 1_048_576)
        .map_or(1.0, |r| r.mib_per_sec.max(1e-6));
    let v2_2map_mib_s = throughput
        .iter()
        .find(|r| r.cipher == "CNN-v2-2map" && r.size_bytes == 1_048_576)
        .map_or(1.0, |r| r.mib_per_sec.max(1e-6));

    V1_FILE_TIMES_CSV
        .iter()
        .map(|&(filename, size_mb, v1_sec, _channels)| {
            let v1_mb_s = size_mb / v1_sec.max(1e-9);
            let proj_6map = size_mb / v2_6map_mib_s;
            let proj_2map = size_mb / v2_2map_mib_s;
            V1ComparisonRow {
                filename: filename.to_string(),
                size_mb,
                v1_python_sec: v1_sec,
                v1_python_mb_per_sec: v1_mb_s,
                projected_v2_6map_sec: proj_6map,
                projected_v2_2map_sec: proj_2map,
                speedup_6map: v1_sec / proj_6map.max(1e-9),
                speedup_2map: v1_sec / proj_2map.max(1e-9),
            }
        })
        .collect()
}

fn measure_stats() -> Result<StatsSummary, Box<dyn std::error::Error>> {
    let registry = MapRegistry::default();
    let key = [0x17u8; 32];
    let nonce = [0x29u8; 24];
    let zeros = vec![0u8; 65_536];
    let framed = seal_payload(&key, &nonce, b"stats", &DEFAULT_RECIPE, &registry, &zeros)?;
    let ct = &framed[5..5 + zeros.len()];

    // Stereo cross-channel correlation on identical L/R audio: v1 vs v2.
    let stereo: Vec<[i16; 2]> = (0..4096)
        .map(|i| {
            let s = ((i as f64 * 0.05).sin() * 20_000.0) as i16;
            [s, s]
        })
        .collect();
    let v1_enc = v1_encrypt_pcm16_stereo(&stereo, &V1Key::default());
    let v1_stereo_corr = stereo_cross_channel_corr(&v1_enc);

    let stereo_bytes: Vec<u8> = stereo
        .iter()
        .flat_map(|&[l, r]| [l.to_le_bytes(), r.to_le_bytes()].into_iter().flatten())
        .collect();
    let v2_framed = seal_payload(
        &key,
        &nonce,
        b"stereo",
        &DEFAULT_RECIPE,
        &registry,
        &stereo_bytes,
    )?;
    let v2_ct = &v2_framed[5..5 + stereo_bytes.len()];
    let v2_stereo: Vec<[i16; 2]> = v2_ct
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| [i16::from_le_bytes([c[0], c[1]]), i16::from_le_bytes([c[2], c[3]])])
        .collect();
    let v2_stereo_corr = stereo_cross_channel_corr(&v2_stereo);

    Ok(StatsSummary {
        shannon_entropy: shannon_entropy(ct),
        chi_square_p: chi_square_p_value(ct),
        serial_autocorr_lag1: serial_autocorr(ct, 1),
        sac_ratio: strict_avalanche_ratio(256),
        v1_stereo_corr,
        v2_stereo_corr,
        nist: run_nist_battery(ct),
    })
}

fn format_asymmetric_csv(rows: &[AsymmetricRow]) -> String {
    let mut out = String::from(
        "algorithm,keygen_ms,encaps_ms,decaps_ms,public_key_bytes,capsule_bytes\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{},{:.4},{:.4},{:.4},{},{}",
            r.algorithm, r.keygen_ms, r.encaps_ms, r.decaps_ms, r.public_key_bytes, r.capsule_bytes
        );
    }
    out
}

fn format_throughput_csv(rows: &[ThroughputRow]) -> String {
    let mut out = String::from("cipher,size_bytes,mib_per_sec,elapsed_ms\n");
    for r in rows {
        let _ = writeln!(
            out,
            "{},{},{:.4},{:.4}",
            r.cipher, r.size_bytes, r.mib_per_sec, r.elapsed_ms
        );
    }
    out
}

fn format_end_to_end_csv(rows: &[EndToEndFileRow]) -> String {
    let mut out = String::from(
        "algorithm,size_bytes,encrypt_ms,decrypt_ms,effective_enc_mib_per_sec,kem_share_pct\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{},{},{:.4},{:.4},{:.4},{:.2}",
            r.algorithm,
            r.size_bytes,
            r.encrypt_ms,
            r.decrypt_ms,
            r.effective_enc_mib_per_sec,
            r.kem_share_pct
        );
    }
    out
}

fn format_crackability_csv(s: &BenchmarkSummary) -> String {
    let mut out = String::from(
        "bit_size,chebyshev_ops,chebyshev_ms,chebyshev_solved,lattes_ops,lattes_ms,lattes_solved,ecc_ops,ecc_ms,ecc_solved,rsa_ops,rsa_ms,rsa_solved\n",
    );
    for p in &s.attack_3_scaling {
        let _ = writeln!(
            out,
            "{},{},{:.4},{},{},{:.4},{},{},{:.4},{},{},{:.4},{}",
            p.bit_size,
            p.chebyshev_ops,
            p.chebyshev_ms,
            p.chebyshev_solved,
            p.lattes_ops,
            p.lattes_ms,
            p.lattes_solved,
            p.ecc_ops,
            p.ecc_ms,
            p.ecc_solved,
            p.rsa_ops,
            p.rsa_ms,
            p.rsa_solved
        );
    }

    let _ = writeln!(out, "\n# hardening_audits");
    let _ = writeln!(out, "audit,metric,value,verdict");
    let _ = writeln!(
        out,
        "attack_6_differential,full_round_diff_ratio,{:.6},{}",
        s.attack_6_differential.full_round_diff_ratio,
        if (s.attack_6_differential.full_round_diff_ratio - 0.5).abs() < 0.05 {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_6_differential,full_round_max_linear_bias,{:.6},{}",
        s.attack_6_differential.full_round_max_linear_bias,
        if s.attack_6_differential.full_round_max_linear_bias < 0.08 {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_6_differential,chunk_0_vs_chunk_1_corr,{:.6},{}",
        s.attack_6_differential.chunk_0_vs_chunk_1_corr,
        if s.attack_6_differential.ratcheting_independent {
            "PASS"
        } else {
            "FAIL"
        }
    );
    for m in &s.attack_6_differential.ablation_modes {
        let _ = writeln!(
            out,
            "attack_6_ablation,{}_round1_diff,{:.6},INFO",
            m.mode, m.round_1_diff
        );
        let _ = writeln!(
            out,
            "attack_6_ablation,{}_round6_diff,{:.6},INFO",
            m.mode, m.round_6_diff
        );
        let _ = writeln!(
            out,
            "attack_6_ablation,{}_stream_64k_entropy,{:.6},INFO",
            m.mode, m.stream_64k_entropy
        );
        let _ = writeln!(
            out,
            "attack_6_ablation,{}_nist_passes_out_of_7,{},INFO",
            m.mode, m.nist_passes_out_of_7
        );
    }
    let _ = writeln!(
        out,
        "attack_7_timing,sparse_mean_ns,{:.3},INFO",
        s.attack_7_timing.sparse_mean_ns
    );
    let _ = writeln!(
        out,
        "attack_7_timing,dense_mean_ns,{:.3},INFO",
        s.attack_7_timing.dense_mean_ns
    );
    let _ = writeln!(
        out,
        "attack_7_timing,welch_t_statistic,{:.4},{}",
        s.attack_7_timing.welch_t_statistic,
        if s.attack_7_timing.constant_time_div_pass {
            "PASS"
        } else {
            "WARN"
        }
    );
    let _ = writeln!(
        out,
        "attack_7_timing,blinding_invariant,{},{}",
        s.attack_7_timing.blinding_invariant,
        if s.attack_7_timing.blinding_invariant {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_8_lwe,toy_dim6_cracked,{},CRACKED_CONTROL",
        s.attack_8_lwe.toy_cracked
    );
    let _ = writeln!(
        out,
        "attack_8_lwe,prod_768_bkz_beta,{},COMPUTED",
        s.attack_8_lwe.prod_bkz_beta
    );
    let _ = writeln!(
        out,
        "attack_8_lwe,prod_768_classical_log2_ops,{:.1},COMPUTED",
        s.attack_8_lwe.prod_classical_log2_ops
    );
    let _ = writeln!(
        out,
        "attack_8_lwe,prod_768_quantum_log2_ops,{:.1},COMPUTED",
        s.attack_8_lwe.prod_quantum_log2_ops
    );
    let _ = writeln!(
        out,
        "attack_8_lwe,fo_implicit_reject_verified,{},{}",
        s.attack_8_lwe.fo_implicit_reject_verified,
        if s.attack_8_lwe.fo_implicit_reject_verified {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,quad_rail_resilience_verified,{},{}",
        s.attack_9_shield.quad_rail_resilience_verified,
        if s.attack_9_shield.quad_rail_resilience_verified {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,quad_min_rail_avalanche,{:.6},INFO",
        s.attack_9_shield.quad_min_rail_avalanche
    );
    let _ = writeln!(
        out,
        "attack_9_shield,outer_rejects_before_inner_cnn,{},{}",
        s.attack_9_shield.outer_rejects_before_inner_cnn,
        if s.attack_9_shield.outer_rejects_before_inner_cnn {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,outer_forgery_welch_t,{:.4},{}",
        s.attack_9_shield.outer_forgery_welch_t,
        if s.attack_9_shield.outer_ct_gate_pass {
            "PASS"
        } else {
            "WARN"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,dual_kdf_resilience_verified,{},{}",
        s.attack_9_shield.dual_kdf_resilience_verified,
        if s.attack_9_shield.dual_kdf_resilience_verified {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,fast_stream_chaos_ratchet_verified,{},{}",
        s.attack_9_shield.fast_stream_chaos_ratchet_verified,
        if s.attack_9_shield.fast_stream_chaos_ratchet_verified {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        out,
        "attack_9_shield,fast_stream_chunk0_chunk1_corr,{:.6},INFO",
        s.attack_9_shield.fast_stream_chunk0_chunk1_corr
    );
    for row in &s.kdf_memhard {
        let _ = writeln!(
            out,
            "kdf_memhard,{}_{}MiB_t{}_ms,{:.3},BENCH",
            row.algorithm, row.m_cost_mib, row.t_cost, row.elapsed_ms
        );
    }

    out
}

fn format_markdown_report(s: &BenchmarkSummary) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report\n");

    let _ = writeln!(
        md,
        "## 0. Executive Security Verdict (`Shielded v3` vs `Pure-Chaos v2` vs Vulnerable Control Baselines)\n"
    );
    let _ = writeln!(
        md,
        "| Target / Mode | Category | Classical Security | Quantum (Shor) Resistance | Audit Status |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|");
    let quad_status = if s.attack_9_shield.quad_rail_resilience_verified {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`Shielded-Quad-KEM`** *(CLI default)* | **Shielded v3** | `>= 128-bit` (4-rail: X25519 + ML-KEM-768 + LattesFp + CnnLwe-768; 3-of-4 resilience verified={}) | **Resistant** (FIPS 203 ML-KEM-768 + CnnLwe-768 ~2^{:.1} quantum Core-SVP) | {quad_status} |",
        s.attack_9_shield.quad_rail_resilience_verified,
        s.attack_8_lwe.prod_quantum_log2_ops
    );
    let cascade_audit_status = if !s.attack_9_shield.outer_rejects_before_inner_cnn {
        "**`FAIL`** *(Attack 9 outer reject gate failed)*".to_string()
    } else if s.attack_9_shield.outer_ct_gate_pass {
        format!(
            "**`PASS`** *(Attack 9 outer Poly1305 CT gate: **PASS**, Welch `t = {:.2}`)*",
            s.attack_9_shield.outer_forgery_welch_t
        )
    } else {
        format!(
            "**`WARN`** *(Attack 9 outer Poly1305 CT gate: **WARN**, Welch `t = {:.2}`)*",
            s.attack_9_shield.outer_forgery_welch_t
        )
    };
    let _ = writeln!(
        md,
        "| **`Shield-Cascade-AEAD`** *(CLI default)* | **Shielded v3** | `256-bit` (outer ChaCha20-Poly1305 + inner CNN-v2; outer rejects before CNN={}) | **Resistant** (~128-bit Grover) | {cascade_audit_status} |",
        s.attack_9_shield.outer_rejects_before_inner_cnn
    );
    let fast_chacha_status = if s.attack_9_shield.fast_stream_chaos_ratchet_verified {
        format!(
            "**`PASS`** *(per-64-KiB chaotic ratchet verified, corr `{:.4}`)*",
            s.attack_9_shield.fast_stream_chunk0_chunk1_corr
        )
    } else {
        "**`FAIL`** *(per-64-KiB chaotic ratchet failed)*".to_string()
    };
    let _ = writeln!(
        md,
        "| **`Shield-Fast-ChaCha`** | **Shielded v3** | `256-bit` (ChaCha20-Poly1305 with per-64-KiB chaotic attractor + keyed-`BLAKE3` dual forward ratchet) | **Resistant** (~128-bit Grover) | {fast_chacha_status} |"
    );
    let dual_kdf_status = if s.attack_9_shield.dual_kdf_resilience_verified {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`Shield-Dual-KDF`** | **Shielded v3** | `64 MiB` Argon2id + `64 MiB` `cnn_kdf_memhard` (half-collapse verified={}) | **Resistant** (dual memory-hard) | {dual_kdf_status} |",
        s.attack_9_shield.dual_kdf_resilience_verified
    );
    let pq_hybrid_status = if s.attack_2_twist.validated_rejected
        && s.attack_7_timing.blinding_invariant
        && s.attack_8_lwe.fo_implicit_reject_verified
    {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`PqHybridChaos`** | Pure-Chaos v2 | `>= 128-bit` (3-rail: ChebyshevFp + LattesFp + CnnLwe-768; shared `CnnSponge` ROM) | **Resistant** (`CnnLwe-768` ~2^{:.1} quantum Core-SVP) | {pq_hybrid_status} |",
        s.attack_8_lwe.prod_quantum_log2_ops
    );
    let lwe_status = if s.attack_8_lwe.fo_implicit_reject_verified {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`CnnLwe-768`** | Pure-Chaos v2 | `~{:.1}-bit` Core-SVP (computed `BKZ-{}`, `m={}`; FO IND-CCA2 verified={}) | **Resistant** (`~{:.1}-bit` quantum Core-SVP) | {lwe_status} |",
        s.attack_8_lwe.prod_classical_log2_ops,
        s.attack_8_lwe.prod_bkz_beta,
        s.attack_8_lwe.prod_optimal_samples,
        s.attack_8_lwe.fo_implicit_reject_verified,
        s.attack_8_lwe.prod_quantum_log2_ops
    );
    let hybrid_status = if s.attack_2_twist.validated_rejected
        && s.attack_7_timing.blinding_invariant
    {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`HybridChaos`** | Pure-Chaos v2 | `>= 128-bit` (ChebyshevFp-3072 + LattesFp-256) | Vulnerable to Shor (use `Shielded-Quad-KEM` for PQ) | {hybrid_status} |"
    );
    let cheby_status = if s.attack_2_twist.validated_rejected {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`ChebyshevFp-3072`** | Pure-Chaos v2 | `~128-bit` (GNFS / RFC 3526 Group 15; twist rejected={}) | Vulnerable to Shor | {cheby_status} |",
        s.attack_2_twist.validated_rejected
    );
    let lattes_status = if s.attack_7_timing.blinding_invariant {
        "**`PASS`**"
    } else {
        "**`FAIL`**"
    };
    let _ = writeln!(
        md,
        "| **`LattesFp-256`** | Pure-Chaos v2 | `~128-bit` (Pollard-rho; projective blinding verified={}) | Vulnerable to Shor | {lattes_status} |",
        s.attack_7_timing.blinding_invariant
    );
    let cnn_diff_pass = (s.attack_6_differential.full_round_diff_ratio - 0.5).abs() < 0.05
        && s.attack_6_differential.full_round_max_linear_bias < 0.08
        && s.attack_6_differential.ratcheting_independent;
    let cnn_audit_status = if !cnn_diff_pass {
        "**`FAIL`** *(Attack 6 differential/linear/ratchet check failed)*".to_string()
    } else if s.attack_7_timing.constant_time_div_pass {
        format!(
            "**`PASS`** *(Attack 6 PASS; Attack 7 `Fp64::div_pos` CT audit: **PASS**, Welch `t = {:.2}`)*",
            s.attack_7_timing.welch_t_statistic
        )
    } else {
        format!(
            "**`WARN`** *(Attack 6 PASS; Attack 7 `Fp64::div_pos` timing: **WARN**, Welch `t = {:.2}`)*",
            s.attack_7_timing.welch_t_statistic
        )
    };
    let _ = writeln!(
        md,
        "| **`CNN-v2-Ratcheted`** | Pure-Chaos v2 | `256-bit` key / `256-bit` tag (6/8 rounds, per-chunk ratchet, div-free `Fp64`) | **Resistant** (~128-bit Grover) | {cnn_audit_status} |"
    );
    let _ = writeln!(
        md,
        "| **`MemHard-KDF`** (`cnn_kdf_memhard`) | Pure-Chaos v2 | `64 MiB` data-independent Argon2i-style ARX+chaos arena (`t=2`) | **Resistant** (memory-hard) | {dual_kdf_status} |"
    );
    let _ = writeln!(
        md,
        "| `Float64-Chebyshev` (Attack 1) | Control Baseline | Broken (`arccos`-lifting recovers secret in {} iters) | Broken | **`CRACKED — expected`** |",
        s.attack_1_bergamo.iterations
    );
    let _ = writeln!(
        md,
        "| `Unvalidated-Chebyshev` (Attack 2) | Control Baseline | Broken (twist oracle leaks mod `{}` in {} queries) | Broken | **`CRACKED — expected`** |",
        s.attack_2_twist.smooth_modulus, s.attack_2_twist.oracle_queries
    );
    let _ = writeln!(
        md,
        "| `2023-Python-v1` (Attacks 4–5) | Control Baseline | Broken (`100%` known-plaintext reuse + silent XOR malleability) | Broken | **`CRACKED — expected`** |"
    );
    let _ = writeln!(
        md,
        "| `Toy 8–36b` & `Toy LWE dim=6` (Attacks 3, 5, 8) | Control Baseline | Broken by design (scaled-down control instances verifying asymptotic slopes) | Broken | **`CRACKED — expected`** |"
    );
    let _ = writeln!(md);

    let _ = writeln!(md, "## 1. Asymmetric KEM Comparison\n");
    let _ = writeln!(
        md,
        "| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|");
    for r in &s.asymmetric {
        let _ = writeln!(
            md,
            "| {} | {:.3} | {:.3} | {:.3} | {} | {} |",
            r.algorithm, r.keygen_ms, r.encaps_ms, r.decaps_ms, r.public_key_bytes, r.capsule_bytes
        );
    }
    let _ = writeln!(
        md,
        "\n> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\\mathbb{{P}}^1(\\mathbb{{F}}_{{p_2}})$ ($p_2 = 2^{{256}} - 189$, $A = 61370$, $A_{{24}} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *\"On Lattès Maps\"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147)."
    );

    let _ = writeln!(md, "\n## 2. Symmetric & Cascade AEAD Throughput\n");
    let _ = writeln!(md, "| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |");
    let _ = writeln!(md, "|---|---:|---:|---:|");
    for r in &s.throughput {
        let _ = writeln!(
            md,
            "| {} | {} | {:.2} | {:.3} |",
            r.cipher, r.size_bytes, r.mib_per_sec, r.elapsed_ms
        );
    }

    let _ = writeln!(
        md,
        "\n### 2b. Memory-Hard Passphrase KDF Comparison (`Argon2id` vs `cnn_kdf_memhard` vs `Shield-Dual-KDF`)\n"
    );
    let _ = writeln!(md, "| Algorithm | Profile | Memory (MiB) | Passes (`t_cost`) | Latency (ms) |");
    let _ = writeln!(md, "|---|---|---:|---:|---:|");
    for r in &s.kdf_memhard {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {:.2} |",
            r.algorithm, r.label, r.m_cost_mib, r.t_cost, r.elapsed_ms
        );
    }

    let _ = writeln!(
        md,
        "\n### 2c. End-to-End File Encryption Across Payload Sizes (KEM + Stream Amortization)\n"
    );
    let _ = writeln!(
        md,
        "| Stack | Payload (B) | Encrypt (ms) | Decrypt (ms) | Effective Enc (MiB/s) | KEM Share (%) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|");
    for r in &s.end_to_end_files {
        let _ = writeln!(
            md,
            "| {} | {} | {:.3} | {:.3} | {:.2} | {:.2}% |",
            r.algorithm,
            r.size_bytes,
            r.encrypt_ms,
            r.decrypt_ms,
            r.effective_enc_mib_per_sec,
            r.kem_share_pct
        );
    }

    let _ = writeln!(md, "\n## 3. Historical 2023 Python `v1` vs Rust `CNN v2`\n");
    let _ = writeln!(
        md,
        "| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|");
    for r in &s.v1_comparison {
        let _ = writeln!(
            md,
            "| {} | {:.2} | {:.3} | {:.2} | {:.4} | {:.1}x | {:.1}x |",
            r.filename,
            r.size_mb,
            r.v1_python_sec,
            r.v1_python_mb_per_sec,
            r.projected_v2_6map_sec,
            r.speedup_6map,
            r.speedup_2map
        );
    }

    let _ = writeln!(md, "\n## 4. Statistical Randomness & NIST SP 800-22 Battery\n");
    let _ = writeln!(md, "- Shannon entropy: **{:.6}** bits/byte", s.stats.shannon_entropy);
    let _ = writeln!(md, "- Chi-square p-value: **{:.4}**", s.stats.chi_square_p);
    let _ = writeln!(
        md,
        "- Serial autocorrelation (lag 1): **{:.6}**",
        s.stats.serial_autocorr_lag1
    );
    let _ = writeln!(md, "- Strict Avalanche Criterion (SAC): **{:.4}**", s.stats.sac_ratio);
    let _ = writeln!(
        md,
        "- Stereo L/R cross-channel correlation: 2023 v1 = **{:.4}** (broken) vs CNN v2 = **{:.4}**",
        s.stats.v1_stereo_corr, s.stats.v2_stereo_corr
    );
    let _ = writeln!(
        md,
        "- NIST SP 800-22 p-values: monobit={:.4}, block_freq={:.4}, runs={:.4}, longest_run={:.4}, cusum={:.4}, approx_entropy={:.4}, dft={:.4}",
        s.stats.nist.monobit_p,
        s.stats.nist.block_freq_p,
        s.stats.nist.runs_p,
        s.stats.nist.longest_run_p,
        s.stats.nist.cusum_p,
        s.stats.nist.approx_entropy_p,
        s.stats.nist.dft_spectral_p
    );

    let _ = writeln!(md, "\n## 5. Active Crackability & Hardening Audits (9 Attacks)\n");
    let _ = writeln!(
        md,
        "- **Attack 1 (Bergamo `f64` Chebyshev):** cracked=`{}`, recovered_a=`{}` (true `{}`), iterations=`{}`, abs_error=`{:.3e}`",
        s.attack_1_bergamo.cracked,
        s.attack_1_bergamo.recovered_a,
        s.attack_1_bergamo.true_a,
        s.attack_1_bergamo.iterations,
        s.attack_1_bergamo.abs_error
    );
    let _ = writeln!(
        md,
        "- **Attack 2 (Quadratic Twist):** unvalidated_leaked=`{}` (mod `{}` in `{}` queries), `ChebyshevFp` validated_rejected=`{}`",
        s.attack_2_twist.unvalidated_leaked,
        s.attack_2_twist.smooth_modulus,
        s.attack_2_twist.oracle_queries,
        s.attack_2_twist.validated_rejected
    );
    let _ = writeln!(
        md,
        "- **Attack 4 (Known-Plaintext `.wav`):** v1_recovered_ratio=`{:.2}`, v2_bit_match_ratio=`{:.4}`",
        s.attack_4_known_plaintext.v1_recovered_ratio,
        s.attack_4_known_plaintext.v2_bit_match_ratio
    );
    let _ = writeln!(
        md,
        "- **Attack 5 (Malleability & Brute Force):** v1_malleable=`{}`, v2_tamper_rejected=`{}`",
        s.attack_5_malleability.v1_malleable, s.attack_5_malleability.v2_tamper_rejected
    );

    let _ = writeln!(md, "\n### Attack 3: Scaled-Bit Asymmetric Race\n");
    let _ = writeln!(
        md,
        "| Bits | Chebyshev ops | Lattès ops | ECC ops | RSA ops |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|");
    for p in &s.attack_3_scaling {
        let _ = writeln!(
            md,
            "| {} | {} ({:.2} ms) | {} ({:.2} ms) | {} ({:.2} ms) | {} ({:.2} ms) |",
            p.bit_size,
            p.chebyshev_ops,
            p.chebyshev_ms,
            p.lattes_ops,
            p.lattes_ms,
            p.ecc_ops,
            p.ecc_ms,
            p.rsa_ops,
            p.rsa_ms
        );
    }

    let cheb_pts: Vec<(f64, f64)> = s
        .attack_3_scaling
        .iter()
        .filter(|p| p.chebyshev_solved && p.chebyshev_ops > 0)
        .map(|p| (f64::from(p.bit_size), (p.chebyshev_ops as f64).log2()))
        .collect();
    let lattes_pts: Vec<(f64, f64)> = s
        .attack_3_scaling
        .iter()
        .filter(|p| p.lattes_solved && p.lattes_ops > 0)
        .map(|p| (f64::from(p.bit_size), (p.lattes_ops as f64).log2()))
        .collect();
    let ecc_pts: Vec<(f64, f64)> = s
        .attack_3_scaling
        .iter()
        .filter(|p| p.ecc_solved && p.ecc_ops > 0)
        .map(|p| (f64::from(p.bit_size), (p.ecc_ops as f64).log2()))
        .collect();
    let rsa_pts: Vec<(f64, f64)> = s
        .attack_3_scaling
        .iter()
        .filter(|p| p.rsa_solved && p.rsa_ops > 0)
        .map(|p| (f64::from(p.bit_size), (p.rsa_ops as f64).log2()))
        .collect();

    let _ = writeln!(
        md,
        "\n#### Attack 3 Fitted `log2(ops)` vs Bit-Length Slope & Full-Size Extrapolation\n"
    );
    let _ = writeln!(
        md,
        "| Algorithm | Fitted Slope (`log2(ops)/bit`) | Intercept | Full Key Size (bits) | Generic Extrapolation (`log2(ops)`) | Best-Known Asymptotic |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---|");
    for (name, pts, full_bits, asymptotic) in [
        ("ChebyshevFp", cheb_pts, 3072.0, "GNFS (~128-bit at 3072b)"),
        ("LattesFp", lattes_pts, 256.0, "Pollard-rho (~128-bit at 256b)"),
        ("ECC", ecc_pts, 256.0, "Pollard-rho (~128-bit at 256b)"),
        ("RSA", rsa_pts, 2048.0, "GNFS (~112-bit at 2048b / ~128-bit at 3072b)"),
    ] {
        if let Some((slope, intercept)) = fit_log2_slope(&pts) {
            let extrap = slope * full_bits + intercept;
            let _ = writeln!(
                md,
                "| {} | {:.4} | {:.2} | {:.0} | 2^{:.1} | {} |",
                name, slope, intercept, full_bits, extrap, asymptotic
            );
        } else {
            let _ = writeln!(
                md,
                "| {} | n/a | n/a | {:.0} | n/a | {} |",
                name, full_bits, asymptotic
            );
        }
    }

    let _ = writeln!(md, "\n### Attack 5: Reduced-Bit Key-Search Scaling (`CNN v2`)\n");
    let _ = writeln!(
        md,
        "| Key Bits | Trials | All Recovered | Mean Attempts | Expected Mean (`2^(k-1)`) |"
    );
    let _ = writeln!(md, "|---:|---:|---|---:|---:|");
    for bf in &s.attack_5_malleability.brute_force {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {:.1} | {:.1} |",
            bf.key_bits,
            bf.trials,
            bf.all_recovered,
            bf.mean_attempts,
            bf.expected_mean_attempts
        );
    }

    let _ = writeln!(
        md,
        "\n### Attack 6: Reduced-Round CNN Differential/Linear Bias & Key Ratcheting (`trials={}`)\n",
        s.attack_6_differential.trials
    );
    let _ = writeln!(
        md,
        "| CNN Rounds | Differential Bit-Flip Ratio | Max Linear Parity Bias |"
    );
    let _ = writeln!(md, "|---:|---:|---:|");
    for pt in &s.attack_6_differential.rounds {
        let _ = writeln!(
            md,
            "| {} | {:.4} | {:.4} |",
            pt.rounds, pt.diff_bit_flip_ratio, pt.max_linear_bias
        );
    }
    let _ = writeln!(
        md,
        "\n- Multi-chunk key ratcheting (chunk 0 vs chunk 1 on identical zero plaintext): Pearson corr = **{:.6}**, independent = **`{}`**",
        s.attack_6_differential.chunk_0_vs_chunk_1_corr,
        s.attack_6_differential.ratcheting_independent
    );
    let _ = writeln!(
        md,
        "\n#### Attack 6b: 3-Way Chaos-vs-ARX Ablation (`CnnSponge` Production State)\n"
    );
    let _ = writeln!(
        md,
        "| Mode | 1-Rd Diff | 1-Rd Bias | 2-Rd Diff | 6-Rd Diff | 6-Rd Bias | 64 KiB Entropy | NIST (7) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|");
    for m in &s.attack_6_differential.ablation_modes {
        let _ = writeln!(
            md,
            "| {} | {:.4} | {:.4} | {:.4} | {:.4} | {:.4} | {:.5} | {}/7 |",
            m.mode,
            m.round_1_diff,
            m.round_1_max_bias,
            m.round_2_diff,
            m.round_6_diff,
            m.round_6_max_bias,
            m.stream_64k_entropy,
            m.nist_passes_out_of_7
        );
    }

    let _ = writeln!(
        md,
        "\n### Attack 7: Timing Side-Channel Audit (`Fp64::div_pos` Welch's t-Test) & `LattesFp` Blinding\n"
    );
    let _ = writeln!(
        md,
        "- `Fp64::div_pos` (`samples={}`/class): sparse_mean=**{:.2} ns**, dense_mean=**{:.2} ns**, Welch `t` = **{:.4}** (`|t| < 4.5` pass=`{}`)",
        s.attack_7_timing.samples_per_class,
        s.attack_7_timing.sparse_mean_ns,
        s.attack_7_timing.dense_mean_ns,
        s.attack_7_timing.welch_t_statistic,
        s.attack_7_timing.constant_time_div_pass
    );
    let _ = writeln!(
        md,
        "  - *Audit note:* `Fp64::div_pos` eliminates all CPU `idiv` instructions and 128-bit variable `shrd %cl` shifts via 5 unrolled Q2.62 Newton-Raphson reciprocal multiplies + pure 64-bit masked adjustments (with branchless `saturate_i128_to_i64`, branchless `sin_cos`, power-of-two bitmask `fold_symmetric`, and 1-multiply Barrett `wrap_two_pi`); both operand classes are timed through one shared `#[inline(never)]` batch kernel (`dudect` methodology) so x86 DSB µop-cache alignment cannot bias either class."
    );
    let _ = writeln!(
        md,
        "- `LattesFp` projective blinding: trials=`{}`, distinct_blind_factors=`{}`, blinding_invariant=**`{}`**",
        s.attack_7_timing.blinding_trials,
        s.attack_7_timing.distinct_blind_factors,
        s.attack_7_timing.blinding_invariant
    );

    let _ = writeln!(
        md,
        "\n### Attack 8: Toy LWE Short-Error Search vs Production `CnnLwe-768`\n"
    );
    let _ = writeln!(
        md,
        "- **Toy Control (`dim={}, q={}, eta={}`):** cracked=**`{}`** in `{}` candidates checked",
        s.attack_8_lwe.toy_dim,
        s.attack_8_lwe.toy_q,
        s.attack_8_lwe.toy_eta,
        s.attack_8_lwe.toy_cracked,
        s.attack_8_lwe.toy_candidates_checked
    );
    let _ = writeln!(
        md,
        "- **Production `CnnLwe-768` (`dim={}, q={}, eta={}`):** computed primal Core-SVP (`BKZ-{}`, `m={}`) = **2^{:.1}** classical / **2^{:.1}** quantum gates; Fujisaki-Okamoto IND-CCA2 implicit rejection verified = **`{}`**",
        s.attack_8_lwe.prod_dim,
        s.attack_8_lwe.prod_q,
        s.attack_8_lwe.prod_eta,
        s.attack_8_lwe.prod_bkz_beta,
        s.attack_8_lwe.prod_optimal_samples,
        s.attack_8_lwe.prod_classical_log2_ops,
        s.attack_8_lwe.prod_quantum_log2_ops,
        s.attack_8_lwe.fo_implicit_reject_verified
    );

    let _ = writeln!(
        md,
        "\n### Attack 9: Shielded v3 Resilience & Outer Constant-Time Forgery Gate Audit\n"
    );
    let _ = writeln!(
        md,
        "- **Quad-KEM 3-of-4 Rail Compromise Resilience:** surviving-rail 1-bit avalanche range = **[{:.4}, {:.4}]**, low-order X25519 rejected = **`{}`**, ML-KEM/CnnLwe FO implicit rejection = **`{}`**, overall verified = **`{}`**",
        s.attack_9_shield.quad_min_rail_avalanche,
        s.attack_9_shield.quad_max_rail_avalanche,
        s.attack_9_shield.quad_low_order_x25519_rejected,
        s.attack_9_shield.quad_fo_implicit_reject_verified,
        s.attack_9_shield.quad_rail_resilience_verified
    );
    let _ = writeln!(
        md,
        "- **Cascade Outer Constant-Time Forgery Gate:** 64 KiB forged outer-tag reject = **{:.2} us** vs full Cascade decrypt = **{:.2} us** (outer rejects before inner CNN-v2 = **`{}`**); Welch's t-test (`samples={}`/class on 1 KiB sparse vs dense forgeries): sparse_mean = **{:.2} ns**, dense_mean = **{:.2} ns**, Welch `t` = **{:.4}** (`|t| < 4.5` pass = **`{}`**)",
        s.attack_9_shield.outer_forged_reject_us,
        s.attack_9_shield.full_cascade_open_us,
        s.attack_9_shield.outer_rejects_before_inner_cnn,
        s.attack_9_shield.outer_forgery_samples,
        s.attack_9_shield.outer_sparse_mean_ns,
        s.attack_9_shield.outer_dense_mean_ns,
        s.attack_9_shield.outer_forgery_welch_t,
        s.attack_9_shield.outer_ct_gate_pass
    );
    let _ = writeln!(
        md,
        "- **Dual-KDF Half-Collapse Independence:** Argon2id-surviving avalanche = **{:.4}**, `cnn_kdf_memhard`-surviving avalanche = **{:.4}**, verified = **`{}`**",
        s.attack_9_shield.dual_kdf_argon_surviving_avalanche,
        s.attack_9_shield.dual_kdf_chaos_surviving_avalanche,
        s.attack_9_shield.dual_kdf_resilience_verified
    );
    let _ = writeln!(
        md,
        "- **`FastChaCha` Per-64-KiB Chaotic Ratchet Audit:** chunk 0 vs chunk 1 Pearson corr = **{:.6}**, recipe-dependent & uncorrelated verified = **`{}`**",
        s.attack_9_shield.fast_stream_chunk0_chunk1_corr,
        s.attack_9_shield.fast_stream_chaos_ratchet_verified
    );

    md
}

/// Ordinary least squares fit of `y = slope * x + intercept` over `(bit_size, log2(ops))`.
fn fit_log2_slope(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    let n = points.len() as f64;
    if points.len() < 2 {
        return None;
    }
    let mean_x = points.iter().map(|&(x, _)| x).sum::<f64>() / n;
    let mean_y = points.iter().map(|&(_, y)| y).sum::<f64>() / n;
    let (num, den) = points.iter().fold((0.0, 0.0), |(num, den), &(x, y)| {
        let dx = x - mean_x;
        (num + dx * (y - mean_y), den + dx * dx)
    });
    if den <= 0.0 {
        return None;
    }
    let slope = num / den;
    let intercept = mean_y - slope * mean_x;
    Some((slope, intercept))
}
