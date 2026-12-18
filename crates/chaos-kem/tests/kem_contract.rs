use chaos_kem::{
    CHEB_ELEM_LEN, KemError, KemMode, LATTES_ELEM_LEN, LattesPublicKey, LattesSecretKey, PublicKey,
    SecretKey, decode_public_key, decode_secret_key, decode_symmetric_key, decaps,
    encaps_with_seed, encode_public_key, encode_secret_key, encode_symmetric_key, keygen_from_seed,
    lattes_decaps, lattes_encaps_with_seed, lattes_eval_u128, lattes_eval_u256,
    lattes_keygen_from_seed,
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
fn lattes_u256_commutativity_verified_vector() {
    let gx = decode_hex_32("a1028233549ec495da954c2086172747289d64a69ddfba1665b1363f76932fd6");
    let a = decode_hex_32("123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    let b = decode_hex_32("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    let expected =
        decode_hex_32("79ba94a81c8bc48bf6491a83bf1e67a36fdd4b84e81d0f6027fa2d7026c090df");

    let ax = lattes_eval_u256(&a, &gx).expect("eval(a, gx)");
    let bx = lattes_eval_u256(&b, &gx).expect("eval(b, gx)");
    let bax = lattes_eval_u256(&b, &ax).expect("eval(b, eval(a, gx))");
    let abx = lattes_eval_u256(&a, &bx).expect("eval(a, eval(b, gx))");

    assert_eq!(bax, expected);
    assert_eq!(abx, expected);
}

#[test]
fn lattes_u128_commutativity_and_infinity() {
    // Small prime p = 1009, A = 6, a24 = (6 + 2) / 4 = 2
    let p = 1009u128;
    let a24 = 2u128;
    let gx = 5u128;

    let ax = lattes_eval_u128(17, gx, p, a24).expect("17 * gx");
    let bx = lattes_eval_u128(29, gx, p, a24).expect("29 * gx");
    let bax = lattes_eval_u128(29, ax, p, a24).expect("29 * (17 * gx)");
    let abx = lattes_eval_u128(17, bx, p, a24).expect("17 * (29 * gx)");
    assert_eq!(bax, abx);

    // Scalar 0 yields point at infinity (Z == 0) -> None
    assert_eq!(lattes_eval_u128(0, gx, p, a24), None);
}

#[test]
fn lattes_rejects_invalid_and_torsion_elements() {
    let eph_seed = [0x42u8; 32];
    let (pk_valid, sk_valid) = lattes_keygen_from_seed(&[0x11u8; 32]);

    // 0
    let zero = [0u8; LATTES_ELEM_LEN];
    // 1
    let mut one = [0u8; LATTES_ELEM_LEN];
    one[31] = 1;
    // p2 - 1 = 2^256 - 190 = 0xFF..FF42
    let p2_minus_1 =
        decode_hex_32("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff42");
    // p2 = 2^256 - 189 = 0xFF..FF43
    let p2 = decode_hex_32("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43");
    // > p2
    let above_p2 = [0xFFu8; LATTES_ELEM_LEN];

    for bad in [zero, one, p2_minus_1, p2, above_p2] {
        assert_eq!(
            lattes_encaps_with_seed(&LattesPublicKey(bad), &eph_seed),
            Err(KemError::InvalidPublicElement)
        );
        assert_eq!(
            lattes_decaps(&sk_valid, &pk_valid, &bad),
            Err(KemError::InvalidPublicElement)
        );
    }

    // Z == 0 torsion/identity collapse under scalar 0
    let gx = decode_hex_32("a1028233549ec495da954c2086172747289d64a69ddfba1665b1363f76932fd6");
    assert_eq!(
        lattes_eval_u256(&[0u8; 32], &gx),
        Err(KemError::InvalidPublicElement)
    );
}

#[test]
fn lattes_kem_round_trip() {
    let (pk, sk) = lattes_keygen_from_seed(&[0xAAu8; 32]);
    let (capsule, ss_enc) = lattes_encaps_with_seed(&pk, &[0xBBu8; 32]).expect("encaps");
    let ss_dec = lattes_decaps(&sk, &pk, &capsule).expect("decaps");
    assert_eq!(ss_enc, ss_dec);
    assert_ne!(ss_enc, [0u8; 32]);
}

#[test]
fn hybrid_chaos_round_trip_and_rail_bitflip_sensitivity() {
    let seed = [0x5Au8; 64];
    let eph = [0xA5u8; 64];

    let (pk, sk) = keygen_from_seed(KemMode::HybridChaos, &seed);
    let (capsule, ss_enc) = encaps_with_seed(&pk, &eph).expect("hybrid encaps");
    assert_eq!(capsule.len(), CHEB_ELEM_LEN + LATTES_ELEM_LEN);
    assert_eq!(capsule.len(), 416);

    let ss_dec = decaps(&sk, &capsule).expect("hybrid decaps");
    assert_eq!(ss_enc, ss_dec);

    // Flip 1 bit in the Chebyshev rail (first 384 bytes)
    let mut bad_cheb = capsule.clone();
    bad_cheb[10] ^= 0x01;
    if let Ok(ss_bad) = decaps(&sk, &bad_cheb) {
        assert_ne!(ss_bad, ss_enc, "Chebyshev rail flip must change derived key");
    }

    // Flip 1 bit in the Lattes rail (last 32 bytes)
    let mut bad_lattes = capsule.clone();
    bad_lattes[CHEB_ELEM_LEN + 5] ^= 0x01;
    if let Ok(ss_bad) = decaps(&sk, &bad_lattes) {
        assert_ne!(ss_bad, ss_enc, "Lattes rail flip must change derived key");
    }

    // Wrong capsule length rejected
    assert_eq!(decaps(&sk, &capsule[..100]), Err(KemError::InvalidCapsuleLength));
}

#[test]
fn pem_armor_round_trips_and_checksum_detection() {
    let modes = [KemMode::Chebyshev, KemMode::Lattes, KemMode::HybridChaos];
    let seed = [0x33u8; 64];
    let eph = [0x77u8; 64];

    for mode in modes {
        let (pk, sk) = keygen_from_seed(mode, &seed);

        let pk_pem = encode_public_key(&pk);
        let pk_decoded = decode_public_key(&pk_pem).expect("decode pk");
        assert_eq!(pk_decoded, pk);

        let sk_pem = encode_secret_key(&sk);
        let sk_decoded = decode_secret_key(&sk_pem).expect("decode sk");

        // Functional round-trip with decoded keys
        let (cap, ss_enc) = encaps_with_seed(&pk_decoded, &eph).expect("encaps");
        let ss_dec = decaps(&sk_decoded, &cap).expect("decaps");
        assert_eq!(ss_enc, ss_dec);

        // Flip 1 Base64 character in public key PEM -> ChecksumMismatch
        let tampered_pk_pem = flip_one_base64_char(&pk_pem);
        assert_eq!(
            decode_public_key(&tampered_pk_pem),
            Err(KemError::ChecksumMismatch)
        );

        // Flip 1 Base64 character in secret key PEM -> ChecksumMismatch
        let tampered_sk_pem = flip_one_base64_char(&sk_pem);
        assert!(matches!(
            decode_secret_key(&tampered_sk_pem),
            Err(KemError::ChecksumMismatch)
        ));
    }

    // Symmetric key round-trip & tamper detection
    let sym = [0x99u8; 32];
    let sym_pem = encode_symmetric_key(&sym);
    let sym_decoded = decode_symmetric_key(&sym_pem).expect("decode sym");
    assert_eq!(sym_decoded, sym);

    let tampered_sym_pem = flip_one_base64_char(&sym_pem);
    assert_eq!(
        decode_symmetric_key(&tampered_sym_pem),
        Err(KemError::ChecksumMismatch)
    );

    // Verify PublicKey variant matches mode
    let (pk_l, _) = keygen_from_seed(KemMode::Lattes, &seed);
    assert!(matches!(pk_l, PublicKey::Lattes(_)));
}

#[test]
fn secret_keys_implement_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<LattesSecretKey>();
    assert_zeroize_on_drop::<SecretKey>();
}

fn flip_one_base64_char(pem: &str) -> String {
    let mut lines: Vec<String> = pem.lines().map(ToOwned::to_owned).collect();
    assert!(lines.len() >= 3, "PEM must have header, body, footer");
    let body_line = &mut lines[1];
    let mut bytes = body_line.as_bytes().to_vec();
    let idx = bytes.len() / 2;
    bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
    *body_line = String::from_utf8(bytes).expect("valid ascii");
    let mut out = lines.join("\n");
    out.push('\n');
    out
}
