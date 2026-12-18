use chaos_core::MemHardParams;
use chaos_kem::{
    CHEB_ELEM_LEN, KemError, KemMode, LATTES_ELEM_LEN, LWE_CAPSULE_LEN, LWE_PK_LEN, LWE_SK_LEN,
    LwePublicKey, LweSecretKey, PublicKey, SecretKey, decaps, decode_encrypted_secret_key,
    decode_public_key, decode_secret_key, encaps_with_seed, encode_encrypted_secret_key,
    encode_public_key, encode_secret_key, is_encrypted_secret_key_pem, keygen_from_seed,
    lattes_eval_u256, lattes_eval_u256_blinded, lwe_decaps, lwe_encaps_with_seed,
    lwe_keygen_from_seed,
};
use zeroize::ZeroizeOnDrop;

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(chunk).expect("valid ascii hex");
        out[idx] = u8::from_str_radix(s, 16).expect("valid hex byte");
    }
    out
}

#[test]
fn lattes_projective_blinding_invariance_across_16_seeds() {
    let gx = decode_hex_32("a1028233549ec495da954c2086172747289d64a69ddfba1665b1363f76932fd6");
    let scalar = decode_hex_32("123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    let baseline = lattes_eval_u256(&scalar, &gx).expect("baseline lattes eval");

    for i in 0u8..16 {
        let mut blind_seed = [0u8; 32];
        for (j, slot) in blind_seed.iter_mut().enumerate() {
            *slot = i.wrapping_mul(37).wrapping_add((j as u8).wrapping_mul(13)) ^ 0xA5;
        }
        let blinded =
            lattes_eval_u256_blinded(&scalar, &gx, &blind_seed).expect("blinded lattes eval");
        assert_eq!(
            blinded, baseline,
            "projective blinding must preserve exact affine output for seed {i}"
        );
    }
}

#[test]
fn cnn_lwe_round_trip_and_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<LweSecretKey>();

    assert_eq!(LWE_PK_LEN, 1184);
    assert_eq!(LWE_CAPSULE_LEN, 1536);
    assert_eq!(LWE_SK_LEN, 2400);

    let (pk, sk) = lwe_keygen_from_seed(&[0x19u8; 32]);
    let (capsule, ss_enc) = lwe_encaps_with_seed(&pk, &[0x2Au8; 32]).expect("lwe encaps");
    let ss_dec = lwe_decaps(&sk, &capsule).expect("lwe decaps");
    assert_eq!(ss_enc, ss_dec);
    assert_ne!(ss_enc, [0u8; 32]);
}

#[test]
fn cnn_lwe_rejects_out_of_range_public_key_coefficients() {
    let (pk, _sk) = lwe_keygen_from_seed(&[0x3Bu8; 32]);
    let mut bad_pk = pk.0;
    // Set the first 12-bit coefficient of t[0] (at offset 32) to 3329 (0x0D01).
    bad_pk[32] = 0x01;
    bad_pk[33] = (bad_pk[33] & 0xF0) | 0x0D;
    assert_eq!(
        lwe_encaps_with_seed(&LwePublicKey(bad_pk), &[0x4Cu8; 32]),
        Err(KemError::InvalidPublicElement)
    );

    // Also test 4095 (0x0FFF) at the second coefficient of the last polynomial.
    let mut bad_pk2 = pk.0;
    bad_pk2[LWE_PK_LEN - 1] = 0xFF;
    bad_pk2[LWE_PK_LEN - 2] |= 0xF0;
    assert_eq!(
        lwe_encaps_with_seed(&LwePublicKey(bad_pk2), &[0x4Cu8; 32]),
        Err(KemError::InvalidPublicElement)
    );
}

#[test]
fn cnn_lwe_fo_implicit_rejection_on_tampered_capsule() {
    let (pk, sk) = lwe_keygen_from_seed(&[0x5Du8; 32]);
    let (capsule, ss_valid) = lwe_encaps_with_seed(&pk, &[0x6Eu8; 32]).expect("lwe encaps");

    // Flip 1 bit in the capsule
    let mut tampered = capsule;
    tampered[42] ^= 0x01;

    let ss_reject_1 = lwe_decaps(&sk, &tampered).expect("FO implicit rejection must not error");
    let ss_reject_2 = lwe_decaps(&sk, &tampered).expect("FO implicit rejection must be deterministic");
    assert_ne!(ss_reject_1, ss_valid);
    assert_ne!(ss_reject_1, [0u8; 32]);
    assert_eq!(ss_reject_1, ss_reject_2);

    // Tamper capsule to have out-of-range 12-bit coeff (0xFFF) -> still implicit rejection, no error
    let mut tampered_oor = capsule;
    tampered_oor[0] = 0xFF;
    tampered_oor[1] |= 0x0F;
    let ss_reject_oor = lwe_decaps(&sk, &tampered_oor).expect("OOR capsule must implicitly reject");
    assert_ne!(ss_reject_oor, ss_valid);
    assert_ne!(ss_reject_oor, ss_reject_1);
}

#[test]
fn pq_hybrid_chaos_triple_rail_round_trip_and_tamper_sensitivity() {
    let seed = [0x71u8; 64];
    let eph = [0x82u8; 64];

    let (pk, sk) = keygen_from_seed(KemMode::PqHybridChaos, &seed);
    let (capsule, ss_enc) = encaps_with_seed(&pk, &eph).expect("pq hybrid encaps");
    assert_eq!(capsule.len(), CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN);
    assert_eq!(capsule.len(), 1952);

    let ss_dec = decaps(&sk, &capsule).expect("pq hybrid decaps");
    assert_eq!(ss_enc, ss_dec);
    assert_ne!(ss_enc, [0u8; 32]);

    // Rail 1: Chebyshev (0..384)
    let mut bad_cheb = capsule.clone();
    bad_cheb[17] ^= 0x01;
    if let Ok(ss_bad) = decaps(&sk, &bad_cheb) {
        assert_ne!(ss_bad, ss_enc, "Chebyshev rail tamper must alter shared secret");
    }

    // Rail 2: Lattes (384..416)
    let mut bad_lattes = capsule.clone();
    bad_lattes[CHEB_ELEM_LEN + 9] ^= 0x01;
    if let Ok(ss_bad) = decaps(&sk, &bad_lattes) {
        assert_ne!(ss_bad, ss_enc, "Lattes rail tamper must alter shared secret");
    }

    // Rail 3: CnnLwe (416..1952)
    let mut bad_lwe = capsule.clone();
    bad_lwe[CHEB_ELEM_LEN + LATTES_ELEM_LEN + 25] ^= 0x01;
    let ss_bad_lwe = decaps(&sk, &bad_lwe).expect("LWE rail tamper uses FO implicit rejection");
    assert_ne!(ss_bad_lwe, ss_enc, "LWE rail tamper must alter shared secret");

    // Wrong capsule length rejected
    assert_eq!(
        decaps(&sk, &capsule[..500]),
        Err(KemError::InvalidCapsuleLength)
    );
}

#[test]
fn pq_modes_pem_armor_and_encrypted_secret_key_round_trip() {
    let modes = [KemMode::CnnLwe, KemMode::PqHybridChaos];
    let seed = [0x93u8; 64];
    let eph = [0xA4u8; 64];
    let passphrase = b"correct-horse-ergodic-attractor";
    let wrong_passphrase = b"wrong-passphrase";
    let salt = [0x55u8; 32];
    let nonce = [0x66u8; 24];

    for mode in modes {
        let (pk, sk) = keygen_from_seed(mode, &seed);

        // Plain PEM round-trip
        let pk_pem = encode_public_key(&pk);
        let pk_dec = decode_public_key(&pk_pem).expect("decode pk");
        assert_eq!(pk_dec, pk);

        let sk_pem = encode_secret_key(&sk);
        assert!(!is_encrypted_secret_key_pem(&sk_pem));
        let sk_dec = decode_secret_key(&sk_pem).expect("decode sk");

        let (cap, ss_enc) = encaps_with_seed(&pk_dec, &eph).expect("encaps");
        let ss_dec = decaps(&sk_dec, &cap).expect("decaps");
        assert_eq!(ss_enc, ss_dec);

        // Encrypted PEM round-trip
        let enc_pem =
            encode_encrypted_secret_key(&sk, passphrase, &salt, &nonce, MemHardParams::MIN_TEST)
                .expect("encode encrypted sk");
        assert!(is_encrypted_secret_key_pem(&enc_pem));
        assert!(enc_pem.starts_with("-----BEGIN CHAOS ENCRYPTED SECRET KEY-----\n"));
        assert!(enc_pem.ends_with("-----END CHAOS ENCRYPTED SECRET KEY-----\n"));

        let dec_sk = decode_encrypted_secret_key(&enc_pem, passphrase).expect("decrypt sk");
        let ss_dec_enc = decaps(&dec_sk, &cap).expect("decaps with decrypted sk");
        assert_eq!(ss_enc, ss_dec_enc);

        // Wrong passphrase -> DecryptionFailed
        assert!(matches!(
            decode_encrypted_secret_key(&enc_pem, wrong_passphrase),
            Err(KemError::DecryptionFailed)
        ));
    }

    // Verify PublicKey::CnnLwe and SecretKey::CnnLwe shapes exist
    let (pk_lwe, _sk_lwe): (PublicKey, SecretKey) = keygen_from_seed(KemMode::CnnLwe, &seed);
    assert!(matches!(pk_lwe, PublicKey::CnnLwe(_)));
}

#[test]
fn lwe_source_has_no_division_or_modulo_operators() {
    let src = include_str!("../src/lwe.rs");
    for (line_no, raw_line) in src.lines().enumerate() {
        let code = raw_line.split("//").next().unwrap_or("");
        assert!(
            !code.contains('/') && !code.contains('%'),
            "lwe.rs line {} contains division/modulo operator: {}",
            line_no + 1,
            raw_line
        );
    }
}
