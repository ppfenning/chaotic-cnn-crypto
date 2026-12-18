//! Pure deterministic chaotic cryptographic primitives.

#![forbid(unsafe_code)]

pub mod error;
pub mod fp;

pub use error::CoreError;
pub use fp::Fp64;
