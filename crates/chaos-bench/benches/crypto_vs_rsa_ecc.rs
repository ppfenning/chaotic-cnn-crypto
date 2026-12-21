//! Criterion benchmark suite comparing pure-chaos KEMs (`ChebyshevFp`, `LattesFp`,
//! `HybridChaos`, `CnnLwe`, `PqHybridChaos`), `Shielded v3` (`ML-KEM-768`, `Shielded-Quad-KEM`,
//! `Shield-Cascade-6map/2map`, `Shield-Fast-ChaCha`, `Shield-Dual-KDF`), `CNN v2` AEAD (6-map &
//! 2-map), and `cnn_kdf_memhard` / `Argon2id` (`1 MiB`, `16 MiB`, `64 MiB`) against `RSA-2048/3072`,
//! `ECC-P256/X25519`, `AES-256-GCM`, and `ChaCha20-Poly1305`.

#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use chaos_core::{
    DEFAULT_RECIPE, FAST_RECIPE, MapRegistry, MemHardParams, cnn_kdf_memhard, seal_payload,
};
use chaos_kem::{KemMode, decaps, encaps_with_seed, keygen_from_seed};
use chaos_shield::{
    ShieldStreamProfile, argon2id_only_kdf, quad_decaps, quad_encaps_with_seed,
    quad_keygen_from_seed, shield_kdf_passphrase, shield_seal_payload,
};
use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _};
use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use rsa::sha2::Sha256;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

fn bench_asymmetric_kem(c: &mut Criterion) {
    let seed = [0x11u8; 64];
    let eph_seed = [0x22u8; 64];

    // Pure-chaos KEMs: ChebyshevFp, LattesFp, HybridChaos, CnnLwe, PqHybridChaos
    let mut chaos_group = c.benchmark_group("asymmetric/chaos_kem");
    for (name, mode) in [
        ("ChebyshevFp", KemMode::Chebyshev),
        ("LattesFp", KemMode::Lattes),
        ("HybridChaos", KemMode::HybridChaos),
        ("CnnLwe", KemMode::CnnLwe),
        ("PqHybridChaos", KemMode::PqHybridChaos),
    ] {
        let (pk, sk) = keygen_from_seed(mode, &seed);
        let Ok((capsule, _)) = encaps_with_seed(&pk, &eph_seed) else {
            continue;
        };

        chaos_group.bench_function(BenchmarkId::new(name, "keygen"), |b| {
            b.iter(|| black_box(keygen_from_seed(black_box(mode), black_box(&seed))));
        });
        chaos_group.bench_function(BenchmarkId::new(name, "encaps"), |b| {
            b.iter(|| black_box(encaps_with_seed(black_box(&pk), black_box(&eph_seed))));
        });
        chaos_group.bench_function(BenchmarkId::new(name, "decaps"), |b| {
            b.iter(|| black_box(decaps(black_box(&sk), black_box(&capsule))));
        });
    }
    chaos_group.finish();

    // ML-KEM-768 and Shielded-Quad-KEM
    let mut shield_group = c.benchmark_group("asymmetric/shielded_kem");
    let ml_d = [0x12u8; 32];
    let ml_z = [0x13u8; 32];
    let ml_m = [0x14u8; 32];
    let (ml_ek, ml_dk) = ml_kem_768::KG::keygen_from_seed(ml_d, ml_z);
    let (_, ml_ct) = ml_ek.encaps_from_seed(&ml_m);
    shield_group.bench_function("ML-KEM-768/keygen", |b| {
        b.iter(|| black_box(ml_kem_768::KG::keygen_from_seed(black_box(ml_d), black_box(ml_z))));
    });
    shield_group.bench_function("ML-KEM-768/encaps", |b| {
        b.iter(|| black_box(ml_ek.encaps_from_seed(black_box(&ml_m))));
    });
    shield_group.bench_function("ML-KEM-768/decaps", |b| {
        b.iter(|| black_box(ml_dk.try_decaps(black_box(&ml_ct))));
    });

    let (q_pk, q_sk) = quad_keygen_from_seed(&seed);
    if let Ok((q_cap, _)) = quad_encaps_with_seed(&q_pk, &eph_seed) {
        shield_group.bench_function("Shielded-Quad-KEM/keygen", |b| {
            b.iter(|| black_box(quad_keygen_from_seed(black_box(&seed))));
        });
        shield_group.bench_function("Shielded-Quad-KEM/encaps", |b| {
            b.iter(|| black_box(quad_encaps_with_seed(black_box(&q_pk), black_box(&eph_seed))));
        });
        shield_group.bench_function("Shielded-Quad-KEM/decaps", |b| {
            b.iter(|| black_box(quad_decaps(black_box(&q_sk), black_box(&q_cap))));
        });
    }
    shield_group.finish();

    // ECC baselines: P-256 and X25519
    let mut ecc_group = c.benchmark_group("asymmetric/ecc");
    let mut rng_p256 = ChaCha20Rng::from_seed([0x33u8; 32]);
    let p256_sk = P256EphemeralSecret::random(&mut rng_p256);
    let p256_peer_sk = P256EphemeralSecret::random(&mut rng_p256);
    let p256_peer_pk = p256_peer_sk.public_key();
    ecc_group.bench_function("P256/keygen", |b| {
        b.iter(|| {
            let mut rng = ChaCha20Rng::from_seed([0x34u8; 32]);
            let sk = P256EphemeralSecret::random(&mut rng);
            black_box(sk.public_key())
        });
    });
    ecc_group.bench_function("P256/encaps", |b| {
        b.iter(|| {
            let mut rng = ChaCha20Rng::from_seed([0x35u8; 32]);
            let sk = P256EphemeralSecret::random(&mut rng);
            let pk = sk.public_key();
            let ss = sk.diffie_hellman(black_box(&p256_peer_pk));
            black_box((pk, ss.raw_secret_bytes().len()))
        });
    });
    ecc_group.bench_function("P256/decaps", |b| {
        b.iter(|| {
            let ss = p256_sk.diffie_hellman(black_box(&p256_peer_pk));
            black_box(ss.raw_secret_bytes().len())
        });
    });

    let mut rng_x25519 = ChaCha20Rng::from_seed([0x44u8; 32]);
    let x25519_sk = X25519StaticSecret::random_from_rng(&mut rng_x25519);
    let x25519_peer_sk = X25519StaticSecret::random_from_rng(&mut rng_x25519);
    let x25519_peer_pk = X25519PublicKey::from(&x25519_peer_sk);
    ecc_group.bench_function("X25519/keygen", |b| {
        b.iter(|| {
            let mut rng = ChaCha20Rng::from_seed([0x45u8; 32]);
            let sk = X25519StaticSecret::random_from_rng(&mut rng);
            black_box(X25519PublicKey::from(&sk))
        });
    });
    ecc_group.bench_function("X25519/ecdh", |b| {
        b.iter(|| black_box(x25519_sk.diffie_hellman(black_box(&x25519_peer_pk))));
    });
    ecc_group.finish();

    // RSA-2048 and RSA-3072 baselines (small sample size for keygen)
    let mut rsa_group = c.benchmark_group("asymmetric/rsa");
    rsa_group.sample_size(10);
    let secret_msg = [0x55u8; 32];
    for (label, bits) in [("RSA-2048", 2048usize), ("RSA-3072", 3072usize)] {
        let mut init_rng = ChaCha20Rng::from_seed([0x66u8; 32]);
        let Ok(priv_key) = RsaPrivateKey::new(&mut init_rng, bits) else {
            continue;
        };
        let pub_key = RsaPublicKey::from(&priv_key);
        let Ok(ct) = pub_key.encrypt(&mut init_rng, Oaep::new::<Sha256>(), &secret_msg) else {
            continue;
        };

        rsa_group.bench_function(BenchmarkId::new(label, "keygen"), |b| {
            b.iter(|| {
                let mut rng = ChaCha20Rng::from_seed([0x67u8; 32]);
                black_box(RsaPrivateKey::new(&mut rng, black_box(bits)))
            });
        });
        rsa_group.bench_function(BenchmarkId::new(label, "encaps"), |b| {
            b.iter(|| {
                let mut rng = ChaCha20Rng::from_seed([0x68u8; 32]);
                black_box(pub_key.encrypt(
                    &mut rng,
                    Oaep::new::<Sha256>(),
                    black_box(&secret_msg),
                ))
            });
        });
        rsa_group.bench_function(BenchmarkId::new(label, "decaps"), |b| {
            b.iter(|| black_box(priv_key.decrypt(Oaep::new::<Sha256>(), black_box(&ct))));
        });
    }
    rsa_group.finish();
}

fn bench_symmetric_throughput(c: &mut Criterion) {
    let registry = MapRegistry::default();
    let key = [0xAAu8; 32];
    let nonce24 = [0xBBu8; 24];
    let nonce12 = [0xCCu8; 12];
    let aad = b"bench-aad";

    let aes = Aes256Gcm::new((&key).into());
    let chacha = ChaCha20Poly1305::new((&key).into());
    let aes_nonce = AesNonce::from_slice(&nonce12);
    let chacha_nonce = ChaChaNonce::from_slice(&nonce12);

    let mut group = c.benchmark_group("symmetric/throughput");
    for (label, size) in [
        ("1KiB", 1_024usize),
        ("64KiB", 65_536usize),
        ("1MiB", 1_048_576usize),
    ] {
        let payload = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(BenchmarkId::new("CNN-v2-6map", label), &payload, |b, data| {
            b.iter(|| {
                black_box(seal_payload(
                    &key,
                    &nonce24,
                    aad,
                    &DEFAULT_RECIPE,
                    &registry,
                    black_box(data),
                ))
            });
        });

        group.bench_with_input(BenchmarkId::new("CNN-v2-2map", label), &payload, |b, data| {
            b.iter(|| {
                black_box(seal_payload(
                    &key,
                    &nonce24,
                    aad,
                    &FAST_RECIPE,
                    &registry,
                    black_box(data),
                ))
            });
        });

        group.bench_with_input(
            BenchmarkId::new("Shield-Cascade-6map", label),
            &payload,
            |b, data| {
                b.iter(|| {
                    black_box(shield_seal_payload(
                        ShieldStreamProfile::Cascade,
                        &key,
                        &nonce24,
                        aad,
                        &DEFAULT_RECIPE,
                        &registry,
                        black_box(data),
                    ))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("Shield-Cascade-2map", label),
            &payload,
            |b, data| {
                b.iter(|| {
                    black_box(shield_seal_payload(
                        ShieldStreamProfile::Cascade,
                        &key,
                        &nonce24,
                        aad,
                        &FAST_RECIPE,
                        &registry,
                        black_box(data),
                    ))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("Shield-Fast-ChaCha", label),
            &payload,
            |b, data| {
                b.iter(|| {
                    black_box(shield_seal_payload(
                        ShieldStreamProfile::FastChaCha,
                        &key,
                        &nonce24,
                        aad,
                        &FAST_RECIPE,
                        &registry,
                        black_box(data),
                    ))
                });
            },
        );

        group.bench_with_input(BenchmarkId::new("AES-256-GCM", label), &payload, |b, data| {
            b.iter(|| black_box(aes.encrypt(aes_nonce, black_box(data.as_slice()))));
        });

        group.bench_with_input(
            BenchmarkId::new("ChaCha20-Poly1305", label),
            &payload,
            |b, data| {
                b.iter(|| black_box(chacha.encrypt(chacha_nonce, black_box(data.as_slice()))));
            },
        );
    }
    group.finish();
}

fn bench_kdf_memhard(c: &mut Criterion) {
    let passphrase = b"ergodic-benchmark-passphrase";
    let salt = [0xD4u8; 32];

    let mut group = c.benchmark_group("kdf/memhard");
    group.sample_size(10);
    for (label, m_cost_kib) in [
        ("1MiB", 1_024u32),
        ("16MiB", 16_384u32),
        ("64MiB", 65_536u32),
    ] {
        let params = MemHardParams {
            m_cost_kib,
            t_cost: 2,
        };
        group.bench_function(BenchmarkId::new("Argon2id", label), |b| {
            b.iter(|| {
                black_box(argon2id_only_kdf(
                    black_box(passphrase),
                    black_box(&salt),
                    black_box(params),
                ))
            });
        });
        group.bench_function(BenchmarkId::new("cnn_kdf_memhard", label), |b| {
            b.iter(|| {
                black_box(cnn_kdf_memhard(
                    black_box(passphrase),
                    black_box(&salt),
                    black_box(params),
                ))
            });
        });
        group.bench_function(BenchmarkId::new("Shield-Dual-KDF", label), |b| {
            b.iter(|| {
                black_box(shield_kdf_passphrase(
                    black_box(passphrase),
                    black_box(&salt),
                    black_box(params),
                ))
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_asymmetric_kem,
    bench_symmetric_throughput,
    bench_kdf_memhard
);
criterion_main!(benches);
