//! Pure-chaos commuting-map Key Encapsulation Mechanisms.

#![forbid(unsafe_code)]

pub mod chebyshev;
pub mod error;

pub use chebyshev::{
    CHEB_ELEM_LEN, ChebPublicKey, ChebSecretKey, cheb_decaps, cheb_encaps_with_seed,
    cheb_eval_u128, cheb_keygen_from_seed, cheb_validate_element,
};
pub use error::KemError;
