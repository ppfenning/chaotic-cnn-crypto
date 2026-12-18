//! Pure deterministic chaotic cryptographic primitives.

#![forbid(unsafe_code)]

pub mod error;
pub mod fp;
pub mod maps;

pub use error::CoreError;
pub use fp::Fp64;
pub use maps::{
    CustomMapFn, DEFAULT_RECIPE, FAST_RECIPE, MapKind, MapRegistry, MapSample, MapState,
};
