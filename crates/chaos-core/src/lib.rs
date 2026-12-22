//! Pure deterministic chaotic cryptographic primitives.

#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod fp;
pub mod kdf_memhard;
pub mod maps;
pub mod sponge;

pub use aead::{AeadSession, CHUNK_SIZE, EncryptedChunk, TAG_LEN, open_payload, seal_payload};
pub use error::CoreError;
pub use fp::Fp64;
pub use kdf_memhard::{MemHardParams, cnn_kdf_memhard};
pub use maps::{
    CustomMapFn, DEFAULT_RECIPE, FAST_RECIPE, MapKind, MapRegistry, MapSample, MapState,
};
pub use sponge::{CnnSponge, SpongeMixMode, cnn_kdf};
