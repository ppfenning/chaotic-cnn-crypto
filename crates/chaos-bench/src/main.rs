//! Thin imperative CLI report generator for `chaos-bench`.
//!
//! Runs asymmetric KEM timings, symmetric throughput benchmarks, NIST SP 800-22 statistical
//! checks, 2023 `v1` CSV comparison, and all 5 active crackability harnesses, emitting
//! `summary.json`, `asymmetric.csv`, `throughput.csv`, `crackability.csv`, and `REPORT.md`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use chaos_bench::{
    BergamoReport, KnownPlaintextReport, MalleabilityReport, NistReport, ScalingPoint,
    TwistAttackReport, V1_FILE_TIMES_CSV, V1Key, attack_bergamo_f64_chebyshev,
    attack_chebyshev_quadratic_twist, attack_known_plaintext_v1_vs_v2,
    attack_malleability_and_reduced_bruteforce, attack_scaled_bit_asymmetric_race,
    chi_square_p_value, run_nist_battery, serial_autocorr, shannon_entropy,
    stereo_cross_channel_corr, strict_avalanche_ratio, v1_encrypt_pcm16_stereo,
};
use chaos_core::{DEFAULT_RECIPE, FAST_RECIPE, MapRegistry, seal_payload};
use chaos_kem::{
    CHEB_ELEM_LEN, KemMode, LATTES_ELEM_LEN, decaps, encaps_with_seed, keygen_from_seed,
};
use clap::Parser;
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
    about = "Run pure-chaos vs RSA/ECC/AES/ChaCha20 benchmarks and 5 active cryptanalysis harnesses"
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
struct BenchmarkSummary {
    asymmetric: Vec<AsymmetricRow>,
    throughput: Vec<ThroughputRow>,
    v1_comparison: Vec<V1ComparisonRow>,
    stats: StatsSummary,
    attack_1_bergamo: BergamoReport,
    attack_2_twist: TwistAttackReport,
    attack_3_scaling: Vec<ScalingPoint>,
    attack_4_known_plaintext: KnownPlaintextReport,
    attack_5_malleability: MalleabilityReport,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    fs::create_dir_all(&args.out_dir)?;

    let asymmetric = measure_asymmetric()?;
    let throughput = measure_throughput()?;
    let v1_comparison = build_v1_comparison(&throughput);
    let stats = measure_stats()?;

    let attack_1_bergamo = attack_bergamo_f64_chebyshev(0.73, 12_345, 67_890);
    let attack_2_twist = attack_chebyshev_quadratic_twist();

    let max_bits = args.max_attack_bits.clamp(20, 44);
    let bit_sizes: Vec<u32> = (20..=max_bits).step_by(4).collect();
    let attack_3_scaling = attack_scaled_bit_asymmetric_race(&bit_sizes);
    let attack_4_known_plaintext = attack_known_plaintext_v1_vs_v2();
    let attack_5_malleability = attack_malleability_and_reduced_bruteforce(&[8, 12]);

    let summary = BenchmarkSummary {
        asymmetric,
        throughput,
        v1_comparison,
        stats,
        attack_1_bergamo,
        attack_2_twist,
        attack_3_scaling,
        attack_4_known_plaintext,
        attack_5_malleability,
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
        args.out_dir.join("crackability.csv"),
        format_crackability_csv(&summary.attack_3_scaling),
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
    ] {
        let t0 = Instant::now();
        let (pk, sk) = {
            let mut last = keygen_from_seed(mode, &seed);
            for _ in 1..iters {
                last = keygen_from_seed(mode, &seed);
            }
            last
        };
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

        let t1 = Instant::now();
        let mut last_cap = Vec::new();
        for _ in 0..iters {
            let (cap, _) = encaps_with_seed(&pk, &eph_seed)?;
            last_cap = cap;
        }
        let encaps_ms = t1.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);

        let t2 = Instant::now();
        for _ in 0..iters {
            let _ = decaps(&sk, &last_cap)?;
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

    // ECC-P256: measure keygen (random + public_key), decaps (diffie_hellman), and encaps (random + public_key + diffie_hellman).
    let ecc_iters = 20u32;
    let mut rng_p = ChaCha20Rng::from_seed([0x33u8; 32]);
    let peer_sk = P256EphemeralSecret::random(&mut rng_p);
    let peer_pk = peer_sk.public_key();

    let t_p256_kg = Instant::now();
    let mut last_p256_sk = P256EphemeralSecret::random(&mut rng_p);
    let _ = last_p256_sk.public_key();
    for _ in 1..ecc_iters {
        last_p256_sk = P256EphemeralSecret::random(&mut rng_p);
        let _ = last_p256_sk.public_key();
    }
    let p256_kg_ms = t_p256_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(ecc_iters);

    let t_p256_enc = Instant::now();
    for _ in 0..ecc_iters {
        let eph_sk = P256EphemeralSecret::random(&mut rng_p);
        let _ = eph_sk.public_key();
        let _ = eph_sk.diffie_hellman(&peer_pk);
    }
    let p256_enc_ms = t_p256_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(ecc_iters);

    let t_p256_dec = Instant::now();
    for _ in 0..ecc_iters {
        let _ = last_p256_sk.diffie_hellman(&peer_pk);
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
    for _ in 1..x_iters {
        last_x_sk = X25519StaticSecret::random_from_rng(&mut rng_x);
        let _ = X25519PublicKey::from(&last_x_sk);
    }
    let x_kg_ms = t_x_kg.elapsed().as_secs_f64() * 1000.0 / f64::from(x_iters);
    let t_x_dh = Instant::now();
    for _ in 0..x_iters {
        let _ = last_x_sk.diffie_hellman(&x_peer_pk);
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
        let priv_key = RsaPrivateKey::new(&mut rng_r, bits)?;
        let keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;
        let pub_key = RsaPublicKey::from(&priv_key);

        let rsa_iters = 5u32;
        let t_enc = Instant::now();
        let mut last_ct = Vec::new();
        for _ in 0..rsa_iters {
            last_ct = pub_key.encrypt(&mut rng_r, Oaep::new::<Sha256>(), &secret_msg)?;
        }
        let encaps_ms = t_enc.elapsed().as_secs_f64() * 1000.0 / f64::from(rsa_iters);

        let t_dec = Instant::now();
        for _ in 0..rsa_iters {
            let _ = priv_key.decrypt(Oaep::new::<Sha256>(), &last_ct)?;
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
    for (size, iters) in [(1_024usize, 50u32), (65_536usize, 10u32), (1_048_576usize, 2u32)] {
        let payload = vec![0x5Au8; size];
        let total_mib = (size as f64 * f64::from(iters)) / (1024.0 * 1024.0);

        let t0 = Instant::now();
        for _ in 0..iters {
            let _ = seal_payload(&key, &nonce24, aad, &DEFAULT_RECIPE, &registry, &payload)?;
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
            let _ = seal_payload(&key, &nonce24, aad, &FAST_RECIPE, &registry, &payload)?;
        }
        let d1 = t1.elapsed().as_secs_f64();
        rows.push(ThroughputRow {
            cipher: "CNN-v2-2map".to_string(),
            size_bytes: size,
            mib_per_sec: total_mib / d1.max(1e-9),
            elapsed_ms: d1 * 1000.0 / f64::from(iters),
        });

        let t2 = Instant::now();
        for _ in 0..iters {
            let _ = aes
                .encrypt(aes_nonce, payload.as_slice())
                .map_err(|_| "AES-256-GCM encrypt failed")?;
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
            let _ = chacha
                .encrypt(chacha_nonce, payload.as_slice())
                .map_err(|_| "ChaCha20-Poly1305 encrypt failed")?;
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

fn format_crackability_csv(points: &[ScalingPoint]) -> String {
    let mut out = String::from(
        "bit_size,chebyshev_ops,chebyshev_ms,chebyshev_solved,lattes_ops,lattes_ms,lattes_solved,ecc_ops,ecc_ms,ecc_solved,rsa_ops,rsa_ms,rsa_solved\n",
    );
    for p in points {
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
    out
}

fn format_markdown_report(s: &BenchmarkSummary) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report\n");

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

    let _ = writeln!(md, "\n## 2. Symmetric AEAD Throughput\n");
    let _ = writeln!(md, "| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |");
    let _ = writeln!(md, "|---|---:|---:|---:|");
    for r in &s.throughput {
        let _ = writeln!(
            md,
            "| {} | {} | {:.2} | {:.3} |",
            r.cipher, r.size_bytes, r.mib_per_sec, r.elapsed_ms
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

    let _ = writeln!(md, "\n## 5. Active Crackability Harnesses (5 Attacks)\n");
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

    md
}
