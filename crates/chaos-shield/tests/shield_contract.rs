use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chaos_core::{CustomMapFn, DEFAULT_RECIPE, FAST_RECIPE, MapRegistry, MapSample, MemHardParams, cnn_kdf};
use chaos_shield::{
    CASCADE_EXTRA_LEN, FAST_CHACHA_TAG_LEN, QUAD_CAPSULE_LEN, QUAD_PK_LEN, QUAD_SK_LEN,
    QuadPublicKey, QuadSecretKey, ShieldAeadSession, ShieldError, ShieldStreamProfile,
    argon2id_only_kdf, combine_quad_shared_secrets, decode_encrypted_quad_secret_key,
    decode_quad_public_key, decode_quad_secret_key, encode_encrypted_quad_secret_key,
    encode_quad_public_key, encode_quad_secret_key, is_encrypted_quad_secret_key_pem,
    is_quad_public_key_pem, is_quad_secret_key_pem, quad_decaps, quad_encaps_with_seed,
    quad_keygen_from_seed, shield_kdf_passphrase, shield_kdf_split_prf, shield_open_payload,
    shield_seal_payload,
};
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn hamming_distance(a: &[u8; 32], b: &[u8; 32]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

#[test]
fn secret_types_implement_zeroize_on_drop() {
    assert_zeroize_on_drop::<QuadSecretKey>();
    assert_zeroize_on_drop::<ShieldAeadSession>();
}

#[test]
fn quad_kem_roundtrip_and_determinism() {
    let seed = [0x42u8; 64];
    let eph = [0x99u8; 64];

    let (pk1, sk1) = quad_keygen_from_seed(&seed);
    let (pk2, _sk2) = quad_keygen_from_seed(&seed);
    assert_eq!(pk1, pk2);
    assert_eq!(pk1.0.len(), QUAD_PK_LEN);

    let (cap1, ss_enc1) = quad_encaps_with_seed(&pk1, &eph).expect("encaps must succeed");
    let (cap2, ss_enc2) = quad_encaps_with_seed(&pk1, &eph).expect("encaps must be deterministic");
    assert_eq!(cap1.len(), QUAD_CAPSULE_LEN);
    assert_eq!(cap1, cap2);
    assert_eq!(ss_enc1, ss_enc2);

    let ss_dec = quad_decaps(&sk1, &cap1).expect("decaps must succeed");
    assert_eq!(ss_enc1, ss_dec);

    // QuadSecretKey serialization round-trip
    let sk_bytes = sk1.to_bytes();
    assert_eq!(sk_bytes.len(), QUAD_SK_LEN);
    let sk_restored = QuadSecretKey::from_bytes(&sk_bytes).expect("sk round-trip must succeed");
    let ss_dec_restored = quad_decaps(&sk_restored, &cap1).expect("restored decaps must succeed");
    assert_eq!(ss_enc1, ss_dec_restored);
}

#[test]
fn quad_kem_tamper_sensitivity_on_all_four_rails() {
    let seed = [0x11u8; 64];
    let eph = [0x22u8; 64];
    let (pk, sk) = quad_keygen_from_seed(&seed);
    let (capsule, ss_good) = quad_encaps_with_seed(&pk, &eph).expect("encaps must succeed");

    // Rail 1: X25519 (0..32)
    // Rail 2: ML-KEM-768 (32..1120)
    // Rail 3: LattesFp-256 (1120..1152)
    // Rail 4: CnnLwe-768 (1152..2688)
    let rail_offsets = [0usize, 32usize, 1120usize, 1152usize];
    for offset in rail_offsets {
        let mut tampered = capsule;
        tampered[offset] ^= 0x01;
        match quad_decaps(&sk, &tampered) {
            Ok(ss_bad) => assert_ne!(
                ss_bad, ss_good,
                "tampering capsule at offset {offset} must change shared secret"
            ),
            Err(ShieldError::InvalidCapsule) => {}
            Err(other) => panic!("unexpected error for offset {offset}: {other}"),
        }
    }
}

#[test]
fn quad_kem_rejects_low_order_x25519_and_malformed_rail_public_keys() {
    let seed = [0x33u8; 64];
    let eph = [0x44u8; 64];
    let (pk, sk) = quad_keygen_from_seed(&seed);
    let (capsule, _) = quad_encaps_with_seed(&pk, &eph).expect("encaps must succeed");

    // Low-order X25519 public key (all zeros and canonical order-8 point)
    let low_order_points: [[u8; 32]; 2] = [
        [0u8; 32],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ];
    for pt in low_order_points {
        let mut bad_pk = pk.clone();
        bad_pk.0[0..32].copy_from_slice(&pt);
        assert_eq!(
            quad_encaps_with_seed(&bad_pk, &eph),
            Err(ShieldError::InvalidPublicKey)
        );

        let mut bad_cap = capsule;
        bad_cap[0..32].copy_from_slice(&pt);
        assert_eq!(quad_decaps(&sk, &bad_cap), Err(ShieldError::InvalidCapsule));
    }

    // ML-KEM-768 PK with 12-bit coefficient >= 3329 (0xFFF = 4095)
    let mut bad_mlkem_pk = pk.clone();
    bad_mlkem_pk.0[32] = 0xFF;
    bad_mlkem_pk.0[33] = 0xFF;
    assert_eq!(
        quad_encaps_with_seed(&bad_mlkem_pk, &eph),
        Err(ShieldError::InvalidPublicKey)
    );

    // LattesFp PK outside [2, p2 - 2] (all zeros)
    let mut bad_lattes_pk = pk.clone();
    bad_lattes_pk.0[1216..1248].fill(0);
    assert_eq!(
        quad_encaps_with_seed(&bad_lattes_pk, &eph),
        Err(ShieldError::InvalidPublicKey)
    );

    // CnnLwe-768 PK with 12-bit coefficient >= 3329 in t (offset 1248 + 32)
    let mut bad_lwe_pk = pk.clone();
    bad_lwe_pk.0[1248 + 32] = 0xFF;
    bad_lwe_pk.0[1248 + 33] = 0xFF;
    assert_eq!(
        quad_encaps_with_seed(&bad_lwe_pk, &eph),
        Err(ShieldError::InvalidPublicKey)
    );
}

#[test]
fn quad_kem_combiner_resilient_under_three_of_four_rail_compromise() {
    let pk_bytes = [0xAAu8; 64];
    let cap_bytes = [0xBBu8; 64];
    let zero = [0u8; 32];

    for surviving_rail in 0..4usize {
        let mut total_bits = 0u64;
        let trials = 64usize;
        for t in 0..trials {
            let mut s1 = [0u8; 32];
            s1[0] = t as u8;
            s1[15] = (t.wrapping_mul(37)) as u8;
            let mut s2 = s1;
            s2[t % 32] ^= 1u8 << (t % 8);

            let (o1, o2) = match surviving_rail {
                0 => (
                    combine_quad_shared_secrets(&s1, &zero, &zero, &zero, &pk_bytes, &cap_bytes),
                    combine_quad_shared_secrets(&s2, &zero, &zero, &zero, &pk_bytes, &cap_bytes),
                ),
                1 => (
                    combine_quad_shared_secrets(&zero, &s1, &zero, &zero, &pk_bytes, &cap_bytes),
                    combine_quad_shared_secrets(&zero, &s2, &zero, &zero, &pk_bytes, &cap_bytes),
                ),
                2 => (
                    combine_quad_shared_secrets(&zero, &zero, &s1, &zero, &pk_bytes, &cap_bytes),
                    combine_quad_shared_secrets(&zero, &zero, &s2, &zero, &pk_bytes, &cap_bytes),
                ),
                _ => (
                    combine_quad_shared_secrets(&zero, &zero, &zero, &s1, &pk_bytes, &cap_bytes),
                    combine_quad_shared_secrets(&zero, &zero, &zero, &s2, &pk_bytes, &cap_bytes),
                ),
            };
            assert_ne!(o1, o2);
            total_bits += u64::from(hamming_distance(&o1, &o2));
        }
        let avg_ratio = (total_bits as f64) / ((trials * 256) as f64);
        assert!(
            (0.42..=0.58).contains(&avg_ratio),
            "surviving rail {surviving_rail} avalanche ratio out of range: {avg_ratio}"
        );
    }
}

#[test]
fn cascade_and_fast_chacha_roundtrip_over_192_kib_and_tamper_rejection() {
    let key = [0x5Au8; 32];
    let nonce = [0xA5u8; 24];
    let aad = b"ergodic-v3-contract-aad";
    let registry = MapRegistry::default();
    let payload: Vec<u8> = (0usize..(200 * 1024 + 137))
        .map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8)
        .collect();

    for (profile, recipe) in [
        (ShieldStreamProfile::Cascade, DEFAULT_RECIPE.as_slice()),
        (ShieldStreamProfile::Cascade, FAST_RECIPE.as_slice()),
        (ShieldStreamProfile::FastChaCha, DEFAULT_RECIPE.as_slice()),
    ] {
        // Multi-chunk >192 KiB round-trip
        let sealed = shield_seal_payload(profile, &key, &nonce, aad, recipe, &registry, &payload)
            .expect("seal payload must succeed");
        let opened = shield_open_payload(profile, &key, &nonce, aad, recipe, &registry, &sealed)
            .expect("open payload must succeed");
        assert_eq!(opened, payload);

        // Empty payload round-trip
        let sealed_empty = shield_seal_payload(profile, &key, &nonce, aad, recipe, &registry, &[])
            .expect("empty seal must succeed");
        let opened_empty =
            shield_open_payload(profile, &key, &nonce, aad, recipe, &registry, &sealed_empty)
                .expect("empty open must succeed");
        assert!(opened_empty.is_empty());

        // Wrong AAD fails
        assert_eq!(
            shield_open_payload(profile, &key, &nonce, b"wrong-aad", recipe, &registry, &sealed),
            Err(ShieldError::AuthFailed)
        );

        // Tampered outer Poly1305 tag (last byte of first frame) fails
        let mut tampered_tag = sealed.clone();
        let last_idx = tampered_tag.len() - 1;
        tampered_tag[last_idx] ^= 0x01;
        assert_eq!(
            shield_open_payload(profile, &key, &nonce, aad, recipe, &registry, &tampered_tag),
            Err(ShieldError::AuthFailed)
        );

        // Truncated stream fails
        let truncated = &sealed[..sealed.len() - 1];
        assert_eq!(
            shield_open_payload(profile, &key, &nonce, aad, recipe, &registry, truncated),
            Err(ShieldError::TruncatedStream)
        );

        // Trailing bytes fail
        let mut with_trailing = sealed.clone();
        with_trailing.push(0x00);
        assert_eq!(
            shield_open_payload(profile, &key, &nonce, aad, recipe, &registry, &with_trailing),
            Err(ShieldError::TrailingBytes)
        );
    }
}

#[test]
fn cascade_session_outer_poly1305_gate_and_lengths() {
    let key = [0x77u8; 32];
    let nonce = [0x88u8; 24];
    let aad = b"session-aad";
    let registry = MapRegistry::default();
    let msg = b"hello shielded ergodic world!";

    let enc_cascade = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("session init");
    let (_, body_cascade) = enc_cascade.seal_chunk(0, true, msg).expect("seal chunk");
    assert_eq!(body_cascade.len(), msg.len() + CASCADE_EXTRA_LEN);

    let enc_fast = ShieldAeadSession::new(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("fast session init");
    let (_, body_fast) = enc_fast.seal_chunk(0, true, msg).expect("fast seal chunk");
    assert_eq!(body_fast.len(), msg.len() + FAST_CHACHA_TAG_LEN);

    // Forged outer Poly1305 tag in Cascade rejects with AuthFailed
    let mut forged = body_cascade.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x80;
    let dec_cascade = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("dec session init");
    assert_eq!(
        dec_cascade.open_chunk(0, true, &forged).err(),
        Some(ShieldError::AuthFailed)
    );

    // Wrong chunk_index or is_final rejects with AuthFailed
    let dec_wrong_idx = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("dec session init");
    assert_eq!(
        dec_wrong_idx.open_chunk(1, true, &body_cascade).err(),
        Some(ShieldError::AuthFailed)
    );
}

#[test]
fn dual_kdf_determinism_sensitivity_params_and_half_collapse() {
    let salt1 = [0x12u8; 32];
    let salt2 = [0x13u8; 32];
    let params = MemHardParams::MIN_TEST;

    // Determinism & sensitivity
    let k1 = shield_kdf_passphrase(b"correct horse battery staple", &salt1, params)
        .expect("kdf must succeed");
    let k1_again = shield_kdf_passphrase(b"correct horse battery staple", &salt1, params)
        .expect("kdf must be deterministic");
    assert_eq!(*k1, *k1_again);

    let k_diff_pass = shield_kdf_passphrase(b"correct horse battery staplf", &salt1, params)
        .expect("kdf must succeed");
    assert_ne!(*k1, *k_diff_pass);

    let k_diff_salt = shield_kdf_passphrase(b"correct horse battery staple", &salt2, params)
        .expect("kdf must succeed");
    assert_ne!(*k1, *k_diff_salt);

    let k_argon = argon2id_only_kdf(b"correct horse battery staple", &salt1, params)
        .expect("argon2id_only_kdf must succeed");
    assert_ne!(*k1, *k_argon);

    // Invalid params rejected
    for bad in [
        MemHardParams {
            m_cost_kib: 32,
            t_cost: 1,
        },
        MemHardParams {
            m_cost_kib: 100,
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
    ] {
        assert_eq!(
            shield_kdf_passphrase(b"pw", &salt1, bad),
            Err(ShieldError::InvalidKdfParams)
        );
        assert_eq!(
            argon2id_only_kdf(b"pw", &salt1, bad),
            Err(ShieldError::InvalidKdfParams)
        );
    }

    // Half-collapse independence via shield_kdf_split_prf
    let mut std_bits = 0u64;
    let mut chaos_bits = 0u64;
    let trials = 32usize;
    for t in 0..trials {
        let mut a = [0u8; 32];
        a[0] = t as u8;
        let mut b = a;
        b[t % 32] ^= 1u8 << (t % 8);
        let fixed = [0u8; 32];

        // Chaos half collapsed to constant; std half varies
        let s1 = shield_kdf_split_prf("ergodic-v3-half-test", &[&a, &salt1], &[&fixed, &salt1]);
        let s2 = shield_kdf_split_prf("ergodic-v3-half-test", &[&b, &salt1], &[&fixed, &salt1]);
        assert_ne!(s1, s2);
        std_bits += u64::from(hamming_distance(&s1, &s2));

        // Std half collapsed to constant; chaos half varies
        let c1 = shield_kdf_split_prf("ergodic-v3-half-test", &[&fixed, &salt1], &[&a, &salt1]);
        let c2 = shield_kdf_split_prf("ergodic-v3-half-test", &[&fixed, &salt1], &[&b, &salt1]);
        assert_ne!(c1, c2);
        chaos_bits += u64::from(hamming_distance(&c1, &c2));
    }
    let std_ratio = (std_bits as f64) / ((trials * 256) as f64);
    let chaos_ratio = (chaos_bits as f64) / ((trials * 256) as f64);
    assert!((0.40..=0.60).contains(&std_ratio));
    assert!((0.40..=0.60).contains(&chaos_ratio));

    // Also verify cnn_kdf is independent from blake3 half
    let split = shield_kdf_split_prf("ergodic-v3-split", &[b"std"], &[b"chaos"]);
    let chaos_only = cnn_kdf(b"ergodic-v3-split", &[b"chaos"]);
    assert_ne!(split, chaos_only);
}

#[test]
fn shielded_pem_armor_roundtrip_and_wrong_passphrase_rejection() {
    let seed = [0xABu8; 64];
    let eph = [0xCDu8; 64];
    let (pk, sk) = quad_keygen_from_seed(&seed);

    let pk_pem = encode_quad_public_key(&pk);
    assert!(is_quad_public_key_pem(&pk_pem));
    assert!(!is_quad_secret_key_pem(&pk_pem));
    assert!(!is_encrypted_quad_secret_key_pem(&pk_pem));
    let pk_dec = decode_quad_public_key(&pk_pem).expect("decode quad pk");
    assert_eq!(pk_dec, pk);

    let sk_pem = encode_quad_secret_key(&sk);
    assert!(is_quad_secret_key_pem(&sk_pem));
    assert!(!is_quad_public_key_pem(&sk_pem));
    assert!(!is_encrypted_quad_secret_key_pem(&sk_pem));
    let sk_dec = decode_quad_secret_key(&sk_pem).expect("decode quad sk");

    let (cap, ss_enc) = quad_encaps_with_seed(&pk_dec, &eph).expect("encaps");
    let ss_dec = quad_decaps(&sk_dec, &cap).expect("decaps");
    assert_eq!(ss_enc, ss_dec);

    // Encrypted secret key PEM round-trip
    let salt = [0x55u8; 32];
    let nonce = [0x66u8; 24];
    let enc_pem = encode_encrypted_quad_secret_key(
        &sk,
        b"ultra-strong-passphrase",
        &salt,
        &nonce,
        MemHardParams::MIN_TEST,
    )
    .expect("encode encrypted quad sk");
    assert!(is_encrypted_quad_secret_key_pem(&enc_pem));
    assert!(!is_quad_secret_key_pem(&enc_pem));
    assert!(!is_quad_public_key_pem(&enc_pem));

    let sk_unlocked = decode_encrypted_quad_secret_key(&enc_pem, b"ultra-strong-passphrase")
        .expect("decode encrypted quad sk");
    let ss_unlocked = quad_decaps(&sk_unlocked, &cap).expect("decaps unlocked");
    assert_eq!(ss_enc, ss_unlocked);

    // Wrong passphrase rejected
    assert_eq!(
        decode_encrypted_quad_secret_key(&enc_pem, b"wrong-passphrase").err(),
        Some(ShieldError::DecryptionFailed)
    );

    // Checksum corruption rejected
    let mut corrupted = pk_pem.clone();
    let idx = corrupted.find('\n').expect("pem newline") + 1;
    let bytes = unsafe_free_flip_b64_char(&corrupted, idx);
    corrupted = bytes;
    assert_eq!(
        decode_quad_public_key(&corrupted),
        Err(ShieldError::ChecksumMismatch)
    );

    // Wrong PEM type rejected
    assert!(decode_quad_public_key(&sk_pem).is_err());
    assert!(decode_quad_secret_key(&pk_pem).is_err());
    let _ = QuadPublicKey(Box::new([0u8; QUAD_PK_LEN]));
}

#[test]
fn quad_secret_key_from_bytes_rejects_corrupted_mlkem_before_lwe_parse() {
    let (_pk, sk) = quad_keygen_from_seed(&[0xC3u8; 64]);
    let mut raw = sk.to_bytes();
    // Corrupt embedded ML-KEM-768 encapsulation key coefficient bytes (offset 64 + 1152..1154)
    // so ML-KEM validation fails early while valid CnnLwe secret-key bytes follow in the buffer.
    raw[64 + 1152] = 0xFF;
    raw[64 + 1153] = 0xFF;
    assert_eq!(
        QuadSecretKey::from_bytes(&raw).err(),
        Some(ShieldError::InvalidSecretKey)
    );
}

fn unsafe_free_flip_b64_char(s: &str, byte_idx: usize) -> String {
    let mut out = s.as_bytes().to_vec();
    out[byte_idx] = if out[byte_idx] == b'A' { b'B' } else { b'A' };
    String::from_utf8(out).expect("valid utf8")
}

struct CountingMap {
    inits: Arc<AtomicUsize>,
    steps: Arc<AtomicUsize>,
}

impl CustomMapFn for CountingMap {
    fn dim(&self) -> u8 {
        1
    }

    fn init(&self, seed: [u64; 4]) -> [i64; 3] {
        self.inits.fetch_add(1, Ordering::SeqCst);
        [seed[0] as i64, 0, 0]
    }

    fn step(&self, state: &[i64; 3], perturbation: u64) -> ([i64; 3], MapSample) {
        self.steps.fetch_add(1, Ordering::SeqCst);
        let next = (state[0] as u64).wrapping_add(perturbation).wrapping_add(1);
        (
            [next as i64, 0, 0],
            MapSample {
                words: [next, 0, 0],
                len: 1,
            },
        )
    }
}

#[test]
fn cascade_lazy_outer_gate_never_invokes_inner_maps_on_forged_chunk0() {
    let inits = Arc::new(AtomicUsize::new(0));
    let steps = Arc::new(AtomicUsize::new(0));
    let registry = MapRegistry::default()
        .with_custom(
            0x80,
            Arc::new(CountingMap {
                inits: Arc::clone(&inits),
                steps: Arc::clone(&steps),
            }),
        )
        .expect("register counting map");

    let key = [0x21u8; 32];
    let nonce = [0x43u8; 24];
    let aad = b"header-aad-bytes";
    let recipe = [0x80u8];
    let msg = b"authenticated inner payload";

    let enc = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &recipe,
        &registry,
    )
    .expect("enc init");
    let (_, valid_frame) = enc.seal_chunk(0, true, msg).expect("seal chunk 0");

    // Reset counters before decrypting a forged frame (tampered body and tampered AAD)
    inits.store(0, Ordering::SeqCst);
    steps.store(0, Ordering::SeqCst);

    let mut forged = valid_frame.clone();
    forged[0] ^= 0x01;
    let dec_forged = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &recipe,
        &registry,
    )
    .expect("dec init");
    assert_eq!(inits.load(Ordering::SeqCst), 0);
    assert_eq!(steps.load(Ordering::SeqCst), 0);
    assert_eq!(
        dec_forged.open_chunk(0, true, &forged).err(),
        Some(ShieldError::AuthFailed)
    );
    assert_eq!(
        inits.load(Ordering::SeqCst),
        0,
        "forged chunk must never initialize inner CNN-v2"
    );
    assert_eq!(
        steps.load(Ordering::SeqCst),
        0,
        "forged chunk must never step inner maps"
    );

    // Tampered header AAD must also reject before touching inner maps
    let dec_bad_aad = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        b"forged-header-aad",
        &recipe,
        &registry,
    )
    .expect("dec bad aad init");
    assert_eq!(
        dec_bad_aad.open_chunk(0, true, &valid_frame).err(),
        Some(ShieldError::AuthFailed)
    );
    assert_eq!(inits.load(Ordering::SeqCst), 0);
    assert_eq!(steps.load(Ordering::SeqCst), 0);

    // Valid chunk opens and initializes inner CNN-v2
    let dec_valid = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &recipe,
        &registry,
    )
    .expect("dec valid init");
    let (_, recovered) = dec_valid
        .open_chunk(0, true, &valid_frame)
        .expect("valid open");
    assert_eq!(recovered, msg);
    assert!(inits.load(Ordering::SeqCst) > 0);
    assert!(steps.load(Ordering::SeqCst) > 0);
}

#[test]
fn combiner_two_way_key_disjointness_and_profile_domain_separation() {
    let pk = [0xAAu8; 64];
    let cap = [0xBBu8; 64];
    let std_a1 = [0x11u8; 32];
    let std_a2 = [0x22u8; 32];
    let std_b1 = [0x33u8; 32];
    let std_b2 = [0x44u8; 32];
    let chaos_1 = [0x55u8; 32];
    let chaos_2 = [0x66u8; 32];

    // Strict two-way key disjointness: XOR delta from changing ss_chaos is invariant to ss_std
    let k_a_c1 = combine_quad_shared_secrets(&std_a1, &std_a2, &chaos_1, &chaos_1, &pk, &cap);
    let k_a_c2 = combine_quad_shared_secrets(&std_a1, &std_a2, &chaos_2, &chaos_1, &pk, &cap);
    let k_b_c1 = combine_quad_shared_secrets(&std_b1, &std_b2, &chaos_1, &chaos_1, &pk, &cap);
    let k_b_c2 = combine_quad_shared_secrets(&std_b1, &std_b2, &chaos_2, &chaos_1, &pk, &cap);
    let mut delta_a = [0u8; 32];
    let mut delta_b = [0u8; 32];
    for i in 0..32 {
        delta_a[i] = k_a_c1[i] ^ k_a_c2[i];
        delta_b[i] = k_b_c1[i] ^ k_b_c2[i];
    }
    assert_ne!(delta_a, [0u8; 32]);
    assert_eq!(
        delta_a, delta_b,
        "ss_chaos must not enter the standard BLAKE3 PRF half"
    );

    // Profile domain separation: identical (key, nonce, aad, recipe) across Cascade vs FastChaCha
    let key = [0x77u8; 32];
    let nonce = [0x88u8; 24];
    let aad = b"profile-sep-aad";
    let registry = MapRegistry::default();
    let enc_cascade = ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("cascade init");
    let (_, ct_cascade) = enc_cascade
        .seal_chunk(0, true, b"hello")
        .expect("cascade seal");
    let dec_fast = ShieldAeadSession::new(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("fast init");
    assert_eq!(
        dec_fast.open_chunk(0, true, &ct_cascade).err(),
        Some(ShieldError::AuthFailed)
    );
}

#[test]
fn fast_chacha_steps_chaotic_recipe_on_every_chunk_and_ratchets_zero_chunks() {
    let key = [0x5Au8; 32];
    let nonce = [0xA5u8; 24];
    let aad = b"fast-ratchet-audit";
    let registry = MapRegistry::default();
    let payload = vec![0u8; 150 * 1024]; // 3 chunks (64 KiB + 64 KiB + 22 KiB)

    // 1. Different chaotic recipes must yield distinct chunk ciphertexts on every chunk (0, 1, 2)
    let mut s_fast = ShieldAeadSession::new(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
    )
    .expect("fast recipe init");
    let mut s_def = ShieldAeadSession::new(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &DEFAULT_RECIPE,
        &registry,
    )
    .expect("default recipe init");

    let mut fast_chunks = Vec::new();
    for (idx, slice) in payload.chunks(65_536).enumerate() {
        let is_final = idx == 2;
        let (ns_f, ct_f) = s_fast
            .seal_chunk(idx as u64, is_final, slice)
            .expect("seal fast");
        let (ns_d, ct_d) = s_def
            .seal_chunk(idx as u64, is_final, slice)
            .expect("seal default");
        s_fast = ns_f;
        s_def = ns_d;
        assert_ne!(
            ct_f, ct_d,
            "FastChaCha chunk {idx} must depend on active chaotic map recipe"
        );
        fast_chunks.push(ct_f);
    }

    // 2. Identical all-zero 64 KiB chunks 0 and 1 must produce distinct, uncorrelated ciphertexts
    assert_ne!(fast_chunks[0], fast_chunks[1]);
    let n = 65_536.0_f64;
    let mean0 = fast_chunks[0][..65_536]
        .iter()
        .map(|&b| f64::from(b))
        .sum::<f64>()
        / n;
    let mean1 = fast_chunks[1][..65_536]
        .iter()
        .map(|&b| f64::from(b))
        .sum::<f64>()
        / n;
    let (cov, v0, v1) = fast_chunks[0][..65_536]
        .iter()
        .zip(fast_chunks[1][..65_536].iter())
        .fold((0.0, 0.0, 0.0), |(c, a, b), (&x, &y)| {
            let dx = f64::from(x) - mean0;
            let dy = f64::from(y) - mean1;
            (c + dx * dy, a + dx * dx, b + dy * dy)
        });
    let corr = cov / (v0 * v1).sqrt();
    assert!(
        corr.abs() < 0.05,
        "FastChaCha ratcheted zero chunks should be uncorrelated, got corr={corr}"
    );

    // 3. Full payload round-trip via shield_seal_payload / shield_open_payload
    let sealed = shield_seal_payload(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &payload,
    )
    .expect("seal fast payload");
    let opened = shield_open_payload(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &sealed,
    )
    .expect("open fast payload");
    assert_eq!(opened, payload);
}
