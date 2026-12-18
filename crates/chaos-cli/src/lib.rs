//! Pure `CCNN\x01` wire codec and thin imperative CLI edge.

#![forbid(unsafe_code)]

pub mod io_edge;
pub mod wire;

pub use wire::{
    CliError, DecryptKey, EncryptKey, MAX_RECIPE_LEN, NONCE_LEN, PASSPHRASE_CAPSULE_LEN,
    WIRE_MAGIC, WireHeader, WireMode, decode_passphrase_capsule, decrypt_bytes,
    derive_decrypt_key, encrypt_bytes_with_entropy, inspect_header, kdf_params_from_mib,
    parse_map_recipe, prepare_encrypt_header, resolve_decrypt_key,
};
