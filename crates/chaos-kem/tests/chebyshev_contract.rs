use chaos_kem::{
    CHEB_ELEM_LEN, ChebPublicKey, KemError, cheb_decaps, cheb_encaps_with_seed, cheb_eval_u128,
    cheb_keygen_from_seed, cheb_validate_element,
};

/// RFC 3526 Group 15 3072-bit safe prime `p = 2q + 1` in big-endian bytes.
const RFC3526_GROUP15_P_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);

fn hex_to_be384(hex: &str) -> [u8; CHEB_ELEM_LEN] {
    assert_eq!(hex.len(), CHEB_ELEM_LEN * 2);
    let mut out = [0u8; CHEB_ELEM_LEN];
    let bytes = hex.as_bytes();
    for i in 0..CHEB_ELEM_LEN {
        let hi = hex_nibble(bytes[2 * i]);
        let lo = hex_nibble(bytes[2 * i + 1]);
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    }
}

fn u64_to_be384(v: u64) -> [u8; CHEB_ELEM_LEN] {
    let mut out = [0u8; CHEB_ELEM_LEN];
    out[CHEB_ELEM_LEN - 8..].copy_from_slice(&v.to_be_bytes());
    out
}

#[test]
fn cheb_keygen_encaps_decaps_roundtrip_and_determinism() {
    let (pk1, sk1) = cheb_keygen_from_seed(&[0x11; 32]);
    let (pk2, _sk2) = cheb_keygen_from_seed(&[0x11; 32]);
    assert_eq!(pk1, pk2, "keygen must be bit-identical for identical seed");
    assert_eq!(cheb_validate_element(&pk1.0), Ok(()));

    let (ct1, ss_enc1) = cheb_encaps_with_seed(&pk1, &[0x22; 32]).expect("encaps must succeed");
    let (ct2, ss_enc2) = cheb_encaps_with_seed(&pk1, &[0x22; 32]).expect("encaps must succeed");
    assert_eq!(ct1, ct2, "capsule must be bit-identical for identical seeds");
    assert_eq!(
        ss_enc1, ss_enc2,
        "shared secret must be bit-identical for identical seeds"
    );

    let ss_dec = cheb_decaps(&sk1, &pk1, &ct1).expect("decaps must succeed");
    assert_eq!(
        ss_enc1, ss_dec,
        "encaps and decaps must derive identical 32-byte shared secrets"
    );

    // Distinct ephemeral seeds must produce distinct capsules and shared secrets.
    let (ct3, ss_enc3) = cheb_encaps_with_seed(&pk1, &[0x33; 32]).expect("encaps must succeed");
    assert_ne!(ct1, ct3);
    assert_ne!(ss_enc1, ss_enc3);
    assert_eq!(
        cheb_decaps(&sk1, &pk1, &ct3).expect("decaps must succeed"),
        ss_enc3
    );
}

#[test]
fn cheb_validate_element_rejects_boundary_and_quadratic_twist_elements() {
    let p_bytes = hex_to_be384(RFC3526_GROUP15_P_HEX);
    let mut p_minus_1 = p_bytes;
    p_minus_1[CHEB_ELEM_LEN - 1] -= 1; // p ends in 0xFF, so p - 1 ends in 0xFE

    // Generator x = T_2(2) = 7 must be accepted.
    assert_eq!(cheb_validate_element(&u64_to_be384(7)), Ok(()));

    // Order-2q coset element y = p - 7 has ((p - 7)^2 - 1)^q mod p == 1 (passes Euler's criterion),
    // but T_q(p - 7) == p - 1 != 1 mod p, so it must be rejected.
    let mut p_minus_7 = p_bytes;
    p_minus_7[CHEB_ELEM_LEN - 1] -= 7; // p ends in 0xFF, so p - 7 ends in 0xF8
    assert_eq!(
        cheb_validate_element(&p_minus_7),
        Err(KemError::InvalidPublicElement),
        "order-2q coset element p - 7 must be rejected"
    );

    // Boundary elements: 0, 1, p - 1, p, and all-0xFF (> p) must be rejected.
    let zero = u64_to_be384(0);
    let one = u64_to_be384(1);
    let all_ff = [0xFFu8; CHEB_ELEM_LEN];
    assert_eq!(
        cheb_validate_element(&zero),
        Err(KemError::InvalidPublicElement)
    );
    assert_eq!(
        cheb_validate_element(&one),
        Err(KemError::InvalidPublicElement)
    );
    assert_eq!(
        cheb_validate_element(&p_minus_1),
        Err(KemError::InvalidPublicElement)
    );
    assert_eq!(
        cheb_validate_element(&p_bytes),
        Err(KemError::InvalidPublicElement)
    );
    assert_eq!(
        cheb_validate_element(&all_ff),
        Err(KemError::InvalidPublicElement)
    );

    // Quadratic-twist elements: y = 4 is the smallest integer with ((y^2 - 1)^q mod p) == p - 1
    // (Legendre symbol -1). Also check y = 8 and y = 9.
    for twist_y in [4u64, 8u64, 9u64] {
        let twist_bytes = u64_to_be384(twist_y);
        assert_eq!(
            cheb_validate_element(&twist_bytes),
            Err(KemError::InvalidPublicElement),
            "quadratic twist y={twist_y} must be rejected"
        );
    }

    // Encaps and decaps must also reject invalid/twist elements immediately.
    let twist_pk = ChebPublicKey(u64_to_be384(4));
    assert_eq!(
        cheb_encaps_with_seed(&twist_pk, &[0x22; 32]),
        Err(KemError::InvalidPublicElement)
    );

    let (valid_pk, valid_sk) = cheb_keygen_from_seed(&[0x11; 32]);
    assert_eq!(
        cheb_decaps(&valid_sk, &valid_pk, &u64_to_be384(4)),
        Err(KemError::InvalidPublicElement)
    );
    assert_eq!(
        cheb_decaps(&valid_sk, &valid_pk, &p_minus_1),
        Err(KemError::InvalidPublicElement)
    );
}

#[test]
fn cheb_eval_u128_commutes_over_small_primes() {
    // Base identities: T_0(x) = 1, T_1(x) = x mod p, T_2(x) = (2x^2 - 1) mod p
    let p = 1_000_000_007u128;
    assert_eq!(cheb_eval_u128(0, 7, p), 1);
    assert_eq!(cheb_eval_u128(1, 7, p), 7);
    assert_eq!(cheb_eval_u128(2, 2, p), 7);
    assert_eq!(cheb_eval_u128(3, 2, p), 26); // 4*8 - 3*2 = 26

    // Semigroup commutativity: T_a(T_b(x)) == T_b(T_a(x)) == T_{a*b}(x) (mod p)
    let cases = [
        (23u128, 5u128, 7u128, 3u128),
        (1019u128, 13u128, 29u128, 7u128),
        (65_537u128, 1234u128, 5678u128, 42u128),
        (1_000_000_007u128, 98_765u128, 43_210u128, 7u128),
        (2_147_483_647u128, 1_000_003u128, 2_000_003u128, 11u128),
    ];

    for (prime, a, b, x) in cases {
        let tab = cheb_eval_u128(a, cheb_eval_u128(b, x, prime), prime);
        let tba = cheb_eval_u128(b, cheb_eval_u128(a, x, prime), prime);
        let tprod = cheb_eval_u128(a * b, x, prime);
        assert_eq!(tab, tba, "T_a(T_b(x)) != T_b(T_a(x)) mod {prime}");
        assert_eq!(tab, tprod, "T_a(T_b(x)) != T_{{ab}}(x) mod {prime}");
    }
}
