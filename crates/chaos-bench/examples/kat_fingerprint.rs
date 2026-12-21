#![forbid(unsafe_code)]

//! Deterministic cross-host / cross-ISA Known-Answer Test (KAT) fingerprint tool.
//!
//! Exercises `Fp64` arithmetic, multi-chunk ratcheted `CNN-v2` (6-map & 2-map),
//! `cnn_kdf_memhard`, `PqHybridChaos` (ChebyshevFp-3072 + blinded LattesFp-256 + CnnLwe-768),
//! `Shielded-Quad-KEM`, `Shield-Cascade`, `Shield-Fast-ChaCha`, and `Shield-Dual-KDF` from
//! fixed seeds, emitting deterministic hex digests to verify 0-ULP bit-for-bit parity across
//! CPUs and ISAs (`x86_64`, `aarch64`, etc.).

use chaos_core::{
    DEFAULT_RECIPE, FAST_RECIPE, Fp64, MapRegistry, MemHardParams, cnn_kdf, cnn_kdf_memhard,
    open_payload, seal_payload,
};
use chaos_kem::{KemMode, decaps, encaps_with_seed, encode_public_key, keygen_from_seed};
use chaos_shield::{
    ShieldStreamProfile, quad_decaps, quad_encaps_with_seed, quad_keygen_from_seed,
    shield_kdf_passphrase, shield_open_payload, shield_seal_payload,
};
use serde::Serialize;

const KAT_DOMAIN: &[u8] = b"ergodic-cross-host-kat-v1";

#[derive(Serialize)]
struct KatFingerprint {
    arch: &'static str,
    os: &'static str,
    fp64_algebra: String,
    cnn_v2_6map_192k: String,
    cnn_v2_2map_192k: String,
    cnn_kdf_memhard: String,
    pq_hybrid_chaos: String,
    shielded_quad_kem: String,
    shield_cascade_192k: String,
    shield_fast_chacha_192k: String,
    shield_dual_kdf: String,
    combined_kat_hex: String,
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|&b| [HEX[(b >> 4) as usize] as char, HEX[(b & 0x0F) as usize] as char])
        .collect()
}

fn digest_hex(label: &[u8], parts: &[&[u8]]) -> String {
    let inputs: Vec<&[u8]> = core::iter::once(label)
        .chain(parts.iter().copied())
        .collect();
    to_hex(&cnn_kdf(KAT_DOMAIN, &inputs))
}

fn fp64_algebra_digest() -> String {
    let mut state_a = Fp64::from_ratio(13, 17);
    let mut state_b = Fp64::from_ratio(-29, 31);
    let fold_bound = Fp64::from_ratio(4, 1);
    let mut raw_bytes = Vec::with_capacity(10_000 * 16);

    for i in 0_i64..10_000 {
        let step = Fp64::from_ratio((i % 97) - 48, 64);
        let denom = Fp64::ONE
            .add(state_a.mul(state_a))
            .add(state_b.mul(state_b));
        let q = state_a.sub(step).div_pos(denom);
        let (s, c) = q.wrap_two_pi().sin_cos();
        state_a = state_a.mul(c).sub(state_b.mul(s)).add(q).fold_symmetric(fold_bound);
        state_b = state_b.mul(c).add(state_a.mul(s)).sub(step).fold_symmetric(fold_bound);
        raw_bytes.extend_from_slice(&state_a.raw().to_le_bytes());
        raw_bytes.extend_from_slice(&state_b.raw().to_le_bytes());
    }

    digest_hex(b"fp64_algebra", &[&raw_bytes])
}

fn build_kat() -> KatFingerprint {
    let registry = MapRegistry::default();
    let payload: Vec<u8> = (0_usize..(192 * 1024))
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 24];
    let aad = b"ergodic-kat-aad";
    let salt = [0x5Au8; 32];

    let fp64_algebra = fp64_algebra_digest();

    let ct_6map = seal_payload(&key, &nonce, aad, &DEFAULT_RECIPE, &registry, &payload)
        .expect("seal 6-map");
    let pt_6map = open_payload(&key, &nonce, aad, &DEFAULT_RECIPE, &registry, &ct_6map)
        .expect("open 6-map");
    assert_eq!(pt_6map, payload);
    let cnn_v2_6map_192k = digest_hex(b"cnn_v2_6map_192k", &[&ct_6map]);

    let ct_2map = seal_payload(&key, &nonce, aad, &FAST_RECIPE, &registry, &payload)
        .expect("seal 2-map");
    let pt_2map = open_payload(&key, &nonce, aad, &FAST_RECIPE, &registry, &ct_2map)
        .expect("open 2-map");
    assert_eq!(pt_2map, payload);
    let cnn_v2_2map_192k = digest_hex(b"cnn_v2_2map_192k", &[&ct_2map]);

    let kdf_out = cnn_kdf_memhard(b"kat-passphrase", &salt, MemHardParams::MIN_TEST)
        .expect("cnn_kdf_memhard");
    let cnn_kdf_memhard_hex = digest_hex(b"cnn_kdf_memhard", &[&kdf_out]);

    let (pq_pk, pq_sk) = keygen_from_seed(KemMode::PqHybridChaos, &[0x11u8; 64]);
    let (pq_cap, pq_ss_enc) = encaps_with_seed(&pq_pk, &[0x22u8; 64]).expect("pq encaps");
    let pq_ss_dec = decaps(&pq_sk, &pq_cap).expect("pq decaps");
    assert_eq!(pq_ss_enc, pq_ss_dec);
    let pq_pk_pem = encode_public_key(&pq_pk);
    let pq_hybrid_chaos = digest_hex(
        b"pq_hybrid_chaos",
        &[pq_pk_pem.as_bytes(), &pq_cap, &pq_ss_enc],
    );

    let (q_pk, q_sk) = quad_keygen_from_seed(&[0x33u8; 64]);
    let (q_cap, q_ss_enc) = quad_encaps_with_seed(&q_pk, &[0x44u8; 64]).expect("quad encaps");
    let q_ss_dec = quad_decaps(&q_sk, &q_cap).expect("quad decaps");
    assert_eq!(q_ss_enc, q_ss_dec);
    let shielded_quad_kem = digest_hex(
        b"shielded_quad_kem",
        &[&*q_pk.0, &q_cap, &q_ss_enc],
    );

    let ct_cascade = shield_seal_payload(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &payload,
    )
    .expect("seal cascade");
    let pt_cascade = shield_open_payload(
        ShieldStreamProfile::Cascade,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &ct_cascade,
    )
    .expect("open cascade");
    assert_eq!(pt_cascade, payload);
    let shield_cascade_192k = digest_hex(b"shield_cascade_192k", &[&ct_cascade]);

    let ct_fast = shield_seal_payload(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &payload,
    )
    .expect("seal fast chacha");
    let pt_fast = shield_open_payload(
        ShieldStreamProfile::FastChaCha,
        &key,
        &nonce,
        aad,
        &FAST_RECIPE,
        &registry,
        &ct_fast,
    )
    .expect("open fast chacha");
    assert_eq!(pt_fast, payload);
    let shield_fast_chacha_192k = digest_hex(b"shield_fast_chacha_192k", &[&ct_fast]);

    let dual_kdf_out = shield_kdf_passphrase(b"kat-passphrase", &salt, MemHardParams::MIN_TEST)
        .expect("shield_kdf_passphrase");
    let shield_dual_kdf = digest_hex(b"shield_dual_kdf", &[dual_kdf_out.as_slice()]);

    let combined_kat_hex = digest_hex(
        b"combined",
        &[
            fp64_algebra.as_bytes(),
            cnn_v2_6map_192k.as_bytes(),
            cnn_v2_2map_192k.as_bytes(),
            cnn_kdf_memhard_hex.as_bytes(),
            pq_hybrid_chaos.as_bytes(),
            shielded_quad_kem.as_bytes(),
            shield_cascade_192k.as_bytes(),
            shield_fast_chacha_192k.as_bytes(),
            shield_dual_kdf.as_bytes(),
        ],
    );

    KatFingerprint {
        arch: std::env::consts::ARCH,
        os: std::env::consts::OS,
        fp64_algebra,
        cnn_v2_6map_192k,
        cnn_v2_2map_192k,
        cnn_kdf_memhard: cnn_kdf_memhard_hex,
        pq_hybrid_chaos,
        shielded_quad_kem,
        shield_cascade_192k,
        shield_fast_chacha_192k,
        shield_dual_kdf,
        combined_kat_hex,
    }
}

fn main() {
    let kat = build_kat();
    println!(
        "{}",
        serde_json::to_string_pretty(&kat).expect("serialize kat fingerprint")
    );
}
