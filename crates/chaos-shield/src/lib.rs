//! Pure Ergodic Shielded v3 cryptographic compositions:
//! - Pillar 1: Symmetric Cascade & Fast-Stream AEAD (`ChaCha20-Poly1305` + `chaos-core`)
//! - Pillar 2: Quad-Rail Hybrid KEM (`X25519` + `ML-KEM-768` + `LattesFp-256` + `CnnLwe-768`)
//! - Pillar 3: Dual Memory-Hard Passphrase KDF (`Argon2id` + `cnn_kdf_memhard`)
//! - Shielded PEM key armor (`TAG_PK_QUAD`, `TAG_SK_QUAD`, `TAG_ENC_SK_QUAD`)

#![forbid(unsafe_code)]

pub mod armor;
pub mod cascade_aead;
pub mod error;
pub mod kdf;
pub mod quad_kem;

pub use armor::{
    TAG_ENC_SK_QUAD, TAG_PK_QUAD, TAG_SK_QUAD, decode_encrypted_quad_secret_key,
    decode_quad_public_key, decode_quad_secret_key, encode_encrypted_quad_secret_key,
    encode_quad_public_key, encode_quad_secret_key, is_encrypted_quad_secret_key_pem,
    is_quad_public_key_pem, is_quad_secret_key_pem, peek_encrypted_quad_secret_key_kdf_params,
};
pub use cascade_aead::{
    CASCADE_EXTRA_LEN, FAST_CHACHA_TAG_LEN, ShieldAeadSession, ShieldStreamProfile,
    shield_open_payload, shield_seal_payload,
};
pub use error::ShieldError;
pub use kdf::{argon2id_only_kdf, shield_kdf_passphrase, shield_kdf_split_prf};
pub use quad_kem::{
    QUAD_CAPSULE_LEN, QUAD_PK_LEN, QUAD_SK_LEN, QuadPublicKey, QuadSecretKey,
    combine_quad_shared_secrets, quad_decaps, quad_encaps_with_seed, quad_keygen_from_seed,
};
