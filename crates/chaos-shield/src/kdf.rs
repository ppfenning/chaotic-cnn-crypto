use argon2::{Algorithm, Argon2, Params, Version};
use chaos_core::{MemHardParams, cnn_kdf, cnn_kdf_memhard};
use zeroize::Zeroizing;

use crate::error::ShieldError;

const ARGON_SALT_DOMAIN: &str = "ergodic-v3-argon2id-salt";
const CHAOS_SALT_DOMAIN: &[u8] = b"ergodic-v3-chaos-kdf-salt";
const PASSPHRASE_B3_DOMAIN: &str = "ergodic-v3-passphrase-b3";
const PASSPHRASE_CNN_DOMAIN: &[u8] = b"ergodic-v3-passphrase-cnn";

/// Derive a 32-byte key with `BLAKE3::derive_key` over length-prefixed `inputs`.
pub(crate) fn blake3_derive_inputs(domain: &str, inputs: &[&[u8]]) -> [u8; 32] {
    // FP bend: localized streaming hasher accumulator over length-prefixed slices.
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    for input in inputs {
        hasher.update(&(input.len() as u64).to_le_bytes());
        hasher.update(input);
    }
    *hasher.finalize().as_bytes()
}

/// Evaluate keyed `BLAKE3::new_keyed(key)` as a standard-model PRF over domain- and
/// length-prefixed `inputs`.
pub(crate) fn blake3_keyed_prf(key: &[u8; 32], domain: &[u8], inputs: &[&[u8]]) -> [u8; 32] {
    // FP bend: localized keyed BLAKE3 streaming accumulator over length-prefixed slices.
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&(domain.len() as u64).to_le_bytes());
    hasher.update(domain);
    for input in inputs {
        hasher.update(&(input.len() as u64).to_le_bytes());
        hasher.update(input);
    }
    *hasher.finalize().as_bytes()
}

/// XOR two 32-byte arrays byte-for-byte.
pub(crate) fn xor_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    // FP bend: localized fixed-size 32-byte XOR accumulator.
    let mut out = [0u8; 32];
    for idx in 0..32 {
        out[idx] = a[idx] ^ b[idx];
    }
    out
}

/// Dual-PRF combiner: XORs `BLAKE3::derive_key` over length-prefixed `std_inputs`
/// with `cnn_kdf(domain.as_bytes(), chaos_inputs)`.
pub fn shield_kdf_split_prf(domain: &str, std_inputs: &[&[u8]], chaos_inputs: &[&[u8]]) -> [u8; 32] {
    let std_half = Zeroizing::new(blake3_derive_inputs(domain, std_inputs));
    let chaos_half = Zeroizing::new(cnn_kdf(domain.as_bytes(), chaos_inputs));
    xor_32(&std_half, &chaos_half)
}

/// Standalone RFC 9106 `Argon2id` v0x13 memory-hard passphrase KDF (`p = 1`, 32-byte output).
///
/// Validates `params` (`64 <= m_cost_kib <= 1_048_576`, power of two, `1 <= t_cost <= 16`).
pub fn argon2id_only_kdf(
    passphrase: &[u8],
    salt: &[u8; 32],
    params: MemHardParams,
) -> Result<Zeroizing<[u8; 32]>, ShieldError> {
    params.validate().map_err(|_| ShieldError::InvalidKdfParams)?;

    let argon_params = Params::new(params.m_cost_kib, params.t_cost, 1, Some(32))
        .map_err(|_| ShieldError::InvalidKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| ShieldError::InvalidKdfParams)?;
    Ok(out)
}

/// Dual memory-hard passphrase KDF cascade: combines independent `Argon2id` and
/// `cnn_kdf_memhard` derivations via domain-separated `BLAKE3 XOR cnn_kdf`.
pub fn shield_kdf_passphrase(
    passphrase: &[u8],
    salt: &[u8; 32],
    params: MemHardParams,
) -> Result<Zeroizing<[u8; 32]>, ShieldError> {
    params.validate().map_err(|_| ShieldError::InvalidKdfParams)?;

    let salt_argon = blake3::derive_key(ARGON_SALT_DOMAIN, salt);
    let salt_chaos = cnn_kdf(CHAOS_SALT_DOMAIN, &[salt]);

    let h_argon = argon2id_only_kdf(passphrase, &salt_argon, params)?;
    let h_chaos = Zeroizing::new(cnn_kdf_memhard(passphrase, &salt_chaos, params)?);

    let b3_half = Zeroizing::new(blake3_derive_inputs(
        PASSPHRASE_B3_DOMAIN,
        &[&*h_argon, salt],
    ));
    let cnn_half = Zeroizing::new(cnn_kdf(PASSPHRASE_CNN_DOMAIN, &[&*h_chaos, salt]));

    Ok(Zeroizing::new(xor_32(&b3_half, &cnn_half)))
}
