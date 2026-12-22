//! Pure-chaos commuting-map and post-quantum lattice Key Encapsulation Mechanisms.

#![forbid(unsafe_code)]

pub mod armor;
pub mod chebyshev;
pub mod error;
pub mod hybrid;
pub mod lattes;
pub mod lwe;

pub use armor::{
    decode_encrypted_secret_key, decode_public_key, decode_secret_key, decode_symmetric_key,
    encode_encrypted_secret_key, encode_public_key, encode_secret_key, encode_symmetric_key,
    is_encrypted_secret_key_pem, peek_encrypted_secret_key_kdf_params,
};
pub use chebyshev::{
    CHEB_ELEM_LEN, ChebPublicKey, ChebSecretKey, cheb_decaps, cheb_encaps_with_seed,
    cheb_eval_u128, cheb_keygen_from_seed, cheb_validate_element,
};
pub use error::KemError;
pub use hybrid::{KemMode, PublicKey, SecretKey, decaps, encaps_with_seed, keygen_from_seed};
pub use lattes::{
    LATTES_ELEM_LEN, LattesPublicKey, LattesSecretKey, lattes_decaps, lattes_encaps_with_seed,
    lattes_eval_u128, lattes_eval_u256, lattes_eval_u256_blinded, lattes_keygen_from_seed,
};
pub use lwe::{
    LWE_CAPSULE_LEN, LWE_PK_LEN, LWE_SK_LEN, LwePublicKey, LweSecretKey, lwe_decaps,
    lwe_encaps_with_seed, lwe_keygen_from_seed,
};
