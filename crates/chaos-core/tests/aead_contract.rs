use chaos_core::{
    AeadSession, CHUNK_SIZE, CnnSponge, CoreError, DEFAULT_RECIPE, EncryptedChunk, FAST_RECIPE,
    MapRegistry, TAG_LEN, cnn_kdf, open_payload, seal_payload,
};
use zeroize::ZeroizeOnDrop;

const TEST_KEY: [u8; 32] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
];

const TEST_NONCE: [u8; 24] = [
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
];

const TEST_AAD: &[u8] = b"chaos-aead-contract-aad-v1";

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
        .collect()
}

#[test]
fn constants_match_contract() {
    assert_eq!(CHUNK_SIZE, 65_536);
    assert_eq!(TAG_LEN, 32);
}

#[test]
fn round_trip_boundary_sizes_default_and_fast_recipes() {
    let registry = MapRegistry::default();
    let lengths = [0, 1, 15, 16, 17, 65_535, 65_536, 65_537, 150_000];
    let recipes: [&[u8]; 2] = [&DEFAULT_RECIPE, &FAST_RECIPE];

    for recipe in recipes {
        for len in lengths {
            let plaintext = deterministic_payload(len);
            let framed = seal_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, recipe, &registry, &plaintext)
                .expect("seal_payload should succeed");
            let recovered = open_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, recipe, &registry, &framed)
                .expect("open_payload should succeed");
            assert_eq!(
                recovered, plaintext,
                "round-trip mismatch for len={len}, recipe_len={}",
                recipe.len()
            );
        }
    }
}

#[test]
fn exact_framed_lengths_for_empty_and_single_full_chunk() {
    let registry = MapRegistry::default();

    let framed_empty =
        seal_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, &DEFAULT_RECIPE, &registry, b"")
            .expect("empty seal should succeed");
    // 4-byte chunk_len + 1-byte is_final + 0-byte ciphertext + 32-byte tag
    assert_eq!(framed_empty.len(), 37);

    let full_chunk = deterministic_payload(65_536);
    let framed_full = seal_payload(
        &TEST_KEY,
        &TEST_NONCE,
        TEST_AAD,
        &DEFAULT_RECIPE,
        &registry,
        &full_chunk,
    )
    .expect("65536B seal should succeed");
    assert_eq!(framed_full.len(), 4 + 1 + 65_536 + 32);
    assert_eq!(framed_full.len(), 65_573);
}

#[test]
fn single_bit_flips_in_key_nonce_aad_ciphertext_or_tag_fail_auth() {
    let registry = MapRegistry::default();
    let plaintext = deterministic_payload(1_024);
    let framed = seal_payload(
        &TEST_KEY,
        &TEST_NONCE,
        TEST_AAD,
        &DEFAULT_RECIPE,
        &registry,
        &plaintext,
    )
    .expect("seal should succeed");

    // 1-bit flip in key
    let mut bad_key = TEST_KEY;
    bad_key[0] ^= 0x01;
    assert_eq!(
        open_payload(&bad_key, &TEST_NONCE, TEST_AAD, &DEFAULT_RECIPE, &registry, &framed),
        Err(CoreError::AuthFailed)
    );

    // 1-bit flip in nonce
    let mut bad_nonce = TEST_NONCE;
    bad_nonce[23] ^= 0x80;
    assert_eq!(
        open_payload(&TEST_KEY, &bad_nonce, TEST_AAD, &DEFAULT_RECIPE, &registry, &framed),
        Err(CoreError::AuthFailed)
    );

    // 1-bit flip in AAD
    let mut bad_aad = TEST_AAD.to_vec();
    bad_aad[5] ^= 0x04;
    assert_eq!(
        open_payload(&TEST_KEY, &TEST_NONCE, &bad_aad, &DEFAULT_RECIPE, &registry, &framed),
        Err(CoreError::AuthFailed)
    );

    // 1-bit flip in ciphertext (starts at byte 5)
    let mut bad_ct = framed.clone();
    bad_ct[5 + 42] ^= 0x02;
    assert_eq!(
        open_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, &DEFAULT_RECIPE, &registry, &bad_ct),
        Err(CoreError::AuthFailed)
    );

    // 1-bit flip in tag (last 32 bytes)
    let mut bad_tag = framed.clone();
    let last_idx = bad_tag.len() - 1;
    bad_tag[last_idx] ^= 0x01;
    assert_eq!(
        open_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, &DEFAULT_RECIPE, &registry, &bad_tag),
        Err(CoreError::AuthFailed)
    );
}

#[test]
fn truncated_multi_chunk_stream_returns_truncated_stream() {
    let registry = MapRegistry::default();
    let plaintext = deterministic_payload(65_537);
    let framed = seal_payload(
        &TEST_KEY,
        &TEST_NONCE,
        TEST_AAD,
        &FAST_RECIPE,
        &registry,
        &plaintext,
    )
    .expect("seal 2-chunk payload should succeed");

    // Chunk 0 has exact framed length 4 + 1 + 65_536 + 32 = 65_573 bytes with is_final == 0.
    let chunk_0_only = &framed[..65_573];
    assert_eq!(chunk_0_only[4], 0);
    assert_eq!(
        open_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry, chunk_0_only),
        Err(CoreError::TruncatedStream)
    );
}

#[test]
fn trailing_bytes_after_final_chunk_return_trailing_bytes() {
    let registry = MapRegistry::default();
    let plaintext = deterministic_payload(128);
    let mut framed = seal_payload(
        &TEST_KEY,
        &TEST_NONCE,
        TEST_AAD,
        &FAST_RECIPE,
        &registry,
        &plaintext,
    )
    .expect("seal should succeed");

    framed.push(0x00);
    assert_eq!(
        open_payload(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry, &framed),
        Err(CoreError::TrailingBytes)
    );
}

#[test]
fn cnn_kdf_is_deterministic_and_domain_sensitive() {
    let k1 = cnn_kdf(b"A", &[b"x"]);
    let k2 = cnn_kdf(b"A", &[b"x"]);
    let k3 = cnn_kdf(b"B", &[b"x"]);
    let k4 = cnn_kdf(b"A", &[b"x", b"y"]);
    let k5 = cnn_kdf(b"A", &[b"xy"]);

    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k4, k5);
    assert_ne!(k1, [0u8; 32]);
}

#[test]
fn sponge_and_aead_session_pure_transitions_work() {
    let registry = MapRegistry::default();

    let s0 = CnnSponge::init(b"domain-a", &TEST_KEY, &TEST_NONCE, &FAST_RECIPE, &registry)
        .expect("sponge init should succeed");
    let s1 = s0.absorb(b"hello chaotic world");
    let (s2, out1) = s1.squeeze_32();
    let (_, out2) = s2.squeeze_32();
    assert_ne!(out1, out2);

    let enc = AeadSession::new(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry)
        .expect("aead session init");
    let (enc, chunk0): (AeadSession, EncryptedChunk) = enc
        .seal_chunk(0, false, b"first chunk")
        .expect("seal chunk 0");
    let (_, chunk1) = enc
        .seal_chunk(1, true, b"second chunk")
        .expect("seal chunk 1");

    let dec = AeadSession::new(&TEST_KEY, &TEST_NONCE, TEST_AAD, &FAST_RECIPE, &registry)
        .expect("aead session init");
    let (dec, pt0) = dec.open_chunk(0, &chunk0).expect("open chunk 0");
    let (_, pt1) = dec.open_chunk(1, &chunk1).expect("open chunk 1");
    assert_eq!(pt0, b"first chunk");
    assert_eq!(pt1, b"second chunk");
}

#[test]
fn sponge_and_aead_session_implement_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<CnnSponge>();
    assert_zeroize_on_drop::<AeadSession>();
}
