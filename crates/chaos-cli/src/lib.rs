//! Pure `CCNN\x01` wire codec and thin imperative CLI edge.

#![forbid(unsafe_code)]

pub mod io_edge;
pub mod wire;

pub use wire::{
    CliError, DecryptKey, EncryptKey, MAX_RECIPE_LEN, NONCE_LEN, WIRE_MAGIC, WireHeader, WireMode,
    decrypt_bytes, derive_decrypt_key, encrypt_bytes_with_entropy, inspect_header,
    parse_map_recipe, prepare_encrypt_header,
};
