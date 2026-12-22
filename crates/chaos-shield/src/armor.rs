use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_core::{DEFAULT_RECIPE, MapRegistry, MemHardParams, cnn_kdf};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::cascade_aead::{ShieldStreamProfile, shield_open_payload, shield_seal_payload};
use crate::error::ShieldError;
use crate::kdf::shield_kdf_passphrase;
use crate::quad_kem::{QUAD_PK_LEN, QUAD_SK_LEN, QuadPublicKey, QuadSecretKey};

const ARMOR_VERSION: u8 = 0x01;
const ARMOR_CHK_CTX: &[u8] = b"ARMOR-CHK";
const CHECKSUM_LEN: usize = 4;
const PEM_LINE_WIDTH: usize = 64;

const PUBLIC_LABEL: &str = "CHAOS PUBLIC KEY";
const SECRET_LABEL: &str = "CHAOS SECRET KEY";
const ENCRYPTED_SECRET_LABEL: &str = "CHAOS ENCRYPTED SECRET KEY";

/// PEM armor payload tag for a `QuadPublicKey` (`CHAOS PUBLIC KEY`).
pub const TAG_PK_QUAD: u8 = 0x06;

/// PEM armor payload tag for a plaintext `QuadSecretKey` (`CHAOS SECRET KEY`).
pub const TAG_SK_QUAD: u8 = 0x16;

/// PEM armor payload tag for a passphrase-encrypted `QuadSecretKey` (`CHAOS ENCRYPTED SECRET KEY`).
pub const TAG_ENC_SK_QUAD: u8 = 0x31;

const ENC_SK_AAD_LEN: usize = 4 + 4 + 32; // m_cost_kib (4) + t_cost (4) + salt (32)
const ENC_SK_HEADER_LEN: usize = ENC_SK_AAD_LEN + 24; // + nonce (24)

/// Return `true` if `pem` is a valid checksummed `CHAOS PUBLIC KEY` carrying `TAG_PK_QUAD`.
pub fn is_quad_public_key_pem(pem: &str) -> bool {
    match decode_pem(pem, PUBLIC_LABEL) {
        Ok((tag, payload)) => tag == TAG_PK_QUAD && payload.len() == QUAD_PK_LEN,
        Err(_) => false,
    }
}

/// Return `true` if `pem` is a valid checksummed `CHAOS SECRET KEY` carrying `TAG_SK_QUAD`.
pub fn is_quad_secret_key_pem(pem: &str) -> bool {
    match decode_pem(pem, SECRET_LABEL) {
        Ok((tag, mut payload)) => {
            let ok = tag == TAG_SK_QUAD && payload.len() == QUAD_SK_LEN;
            payload.zeroize();
            ok
        }
        Err(_) => false,
    }
}

/// Return `true` if `pem` is a valid checksummed `CHAOS ENCRYPTED SECRET KEY` carrying `TAG_ENC_SK_QUAD`.
pub fn is_encrypted_quad_secret_key_pem(pem: &str) -> bool {
    match decode_pem(pem, ENCRYPTED_SECRET_LABEL) {
        Ok((tag, payload)) => tag == TAG_ENC_SK_QUAD && payload.len() > ENC_SK_HEADER_LEN,
        Err(_) => false,
    }
}

/// Encode a `QuadPublicKey` as a checksummed `CHAOS PUBLIC KEY` PEM block (`TAG_PK_QUAD = 0x06`).
pub fn encode_quad_public_key(pk: &QuadPublicKey) -> String {
    encode_pem(PUBLIC_LABEL, TAG_PK_QUAD, &*pk.0)
}

/// Decode a checksummed `CHAOS PUBLIC KEY` PEM block (`TAG_PK_QUAD = 0x06`).
pub fn decode_quad_public_key(pem: &str) -> Result<QuadPublicKey, ShieldError> {
    let (tag, payload) = decode_pem(pem, PUBLIC_LABEL)?;
    if tag != TAG_PK_QUAD {
        return Err(ShieldError::InvalidKeyFormat);
    }
    let bytes: [u8; QUAD_PK_LEN] = payload
        .as_slice()
        .try_into()
        .map_err(|_| ShieldError::InvalidKeyFormat)?;
    Ok(QuadPublicKey(Box::new(bytes)))
}

/// Encode a `QuadSecretKey` as a checksummed `CHAOS SECRET KEY` PEM block (`TAG_SK_QUAD = 0x16`).
pub fn encode_quad_secret_key(sk: &QuadSecretKey) -> String {
    let payload = sk.to_bytes();
    encode_pem(SECRET_LABEL, TAG_SK_QUAD, &*payload)
}

/// Decode a checksummed `CHAOS SECRET KEY` PEM block (`TAG_SK_QUAD = 0x16`).
pub fn decode_quad_secret_key(pem: &str) -> Result<QuadSecretKey, ShieldError> {
    // FP bend: localized decoded secret payload zeroized before return.
    let (tag, mut payload) = decode_pem(pem, SECRET_LABEL)?;
    let parsed = if tag != TAG_SK_QUAD {
        Err(ShieldError::InvalidKeyFormat)
    } else {
        match <&[u8; QUAD_SK_LEN]>::try_from(payload.as_slice()) {
            Ok(arr) => QuadSecretKey::from_bytes(arr),
            Err(_) => Err(ShieldError::InvalidKeyFormat),
        }
    };
    payload.zeroize();
    parsed
}

/// Encrypt a `QuadSecretKey` under `passphrase` using `shield_kdf_passphrase` and
/// `shield_seal_payload(ShieldStreamProfile::Cascade)`, returning a checksummed
/// `CHAOS ENCRYPTED SECRET KEY` PEM block (`TAG_ENC_SK_QUAD = 0x31`).
pub fn encode_encrypted_quad_secret_key(
    sk: &QuadSecretKey,
    passphrase: &[u8],
    salt: &[u8; 32],
    nonce: &[u8; 24],
    params: MemHardParams,
) -> Result<String, ShieldError> {
    let wrap_key = shield_kdf_passphrase(passphrase, salt, params)?;

    let mut aad = [0u8; ENC_SK_AAD_LEN];
    aad[0..4].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    aad[4..8].copy_from_slice(&params.t_cost.to_le_bytes());
    aad[8..40].copy_from_slice(salt);

    // FP bend: localized plaintext secret key buffer zeroized immediately after AEAD sealing.
    let sk_bytes = sk.to_bytes();
    let mut plaintext = Vec::with_capacity(1 + QUAD_SK_LEN);
    plaintext.push(TAG_SK_QUAD);
    plaintext.extend_from_slice(&*sk_bytes);

    let registry = MapRegistry::default();
    let sealed = shield_seal_payload(
        ShieldStreamProfile::Cascade,
        &wrap_key,
        nonce,
        &aad,
        &DEFAULT_RECIPE,
        &registry,
        &plaintext,
    );
    plaintext.zeroize();
    let sealed = sealed?;

    let mut enc_payload = Vec::with_capacity(ENC_SK_HEADER_LEN + sealed.len());
    enc_payload.extend_from_slice(&aad);
    enc_payload.extend_from_slice(nonce);
    enc_payload.extend_from_slice(&sealed);

    Ok(encode_pem(
        ENCRYPTED_SECRET_LABEL,
        TAG_ENC_SK_QUAD,
        &enc_payload,
    ))
}

/// Inspect the unauthenticated KDF cost parameters of a `CHAOS ENCRYPTED SECRET KEY` PEM block
/// (`TAG_ENC_SK_QUAD = 0x31`) before allocating any memory-hard KDF arena.
pub fn peek_encrypted_quad_secret_key_kdf_params(pem: &str) -> Result<MemHardParams, ShieldError> {
    let (tag, mut payload) = decode_pem(pem, ENCRYPTED_SECRET_LABEL)?;
    let res = if tag != TAG_ENC_SK_QUAD || payload.len() <= ENC_SK_HEADER_LEN {
        Err(ShieldError::InvalidKeyFormat)
    } else {
        let m_cost_bytes: [u8; 4] = payload[0..4]
            .try_into()
            .map_err(|_| ShieldError::InvalidKeyFormat)?;
        let t_cost_bytes: [u8; 4] = payload[4..8]
            .try_into()
            .map_err(|_| ShieldError::InvalidKeyFormat)?;
        let params = MemHardParams {
            m_cost_kib: u32::from_le_bytes(m_cost_bytes),
            t_cost: u32::from_le_bytes(t_cost_bytes),
        };
        params
            .validate()
            .map(|()| params)
            .map_err(|_| ShieldError::InvalidKeyFormat)
    };
    payload.zeroize();
    res
}

/// Decrypt a `CHAOS ENCRYPTED SECRET KEY` PEM block (`TAG_ENC_SK_QUAD = 0x31`) using `passphrase`.
pub fn decode_encrypted_quad_secret_key(
    pem: &str,
    passphrase: &[u8],
) -> Result<QuadSecretKey, ShieldError> {
    let (tag, payload) = decode_pem(pem, ENCRYPTED_SECRET_LABEL)?;
    if tag != TAG_ENC_SK_QUAD || payload.len() <= ENC_SK_HEADER_LEN {
        return Err(ShieldError::InvalidKeyFormat);
    }

    let m_cost_bytes: [u8; 4] = payload[0..4]
        .try_into()
        .map_err(|_| ShieldError::InvalidKeyFormat)?;
    let t_cost_bytes: [u8; 4] = payload[4..8]
        .try_into()
        .map_err(|_| ShieldError::InvalidKeyFormat)?;
    let salt: [u8; 32] = payload[8..40]
        .try_into()
        .map_err(|_| ShieldError::InvalidKeyFormat)?;
    let nonce: [u8; 24] = payload[40..64]
        .try_into()
        .map_err(|_| ShieldError::InvalidKeyFormat)?;
    let aad = &payload[0..ENC_SK_AAD_LEN];
    let sealed = &payload[ENC_SK_HEADER_LEN..];

    let params = MemHardParams {
        m_cost_kib: u32::from_le_bytes(m_cost_bytes),
        t_cost: u32::from_le_bytes(t_cost_bytes),
    };
    let wrap_key = shield_kdf_passphrase(passphrase, &salt, params)?;

    let registry = MapRegistry::default();
    // FP bend: localized decrypted secret key buffer zeroized before return.
    let mut plaintext = shield_open_payload(
        ShieldStreamProfile::Cascade,
        &wrap_key,
        &nonce,
        aad,
        &DEFAULT_RECIPE,
        &registry,
        sealed,
    )
    .map_err(|_| ShieldError::DecryptionFailed)?;

    let parsed = match plaintext.as_slice() {
        [sk_tag, sk_body @ ..] if *sk_tag == TAG_SK_QUAD => {
            match <&[u8; QUAD_SK_LEN]>::try_from(sk_body) {
                Ok(arr) => QuadSecretKey::from_bytes(arr),
                Err(_) => Err(ShieldError::InvalidKeyFormat),
            }
        }
        _ => Err(ShieldError::InvalidKeyFormat),
    };
    plaintext.zeroize();
    parsed
}

fn encode_pem(label: &str, tag: u8, payload: &[u8]) -> String {
    // FP bend: localized framing buffer zeroized immediately after Base64 encoding.
    let mut frame = Vec::with_capacity(2 + payload.len() + CHECKSUM_LEN);
    frame.push(ARMOR_VERSION);
    frame.push(tag);
    frame.extend_from_slice(payload);

    let chk_full = cnn_kdf(ARMOR_CHK_CTX, &[&frame]);
    let (chk, _) = chk_full.split_at(CHECKSUM_LEN);
    frame.extend_from_slice(chk);

    let b64 = Zeroizing::new(BASE64.encode(&frame));
    frame.zeroize();

    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 48);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(PEM_LINE_WIDTH) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn decode_pem(pem: &str, expected_label: &str) -> Result<(u8, Vec<u8>), ShieldError> {
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");

    let trimmed = pem.trim();
    let after_begin = trimmed
        .strip_prefix(&begin_marker)
        .ok_or(ShieldError::InvalidKeyFormat)?;
    let b64_region = after_begin
        .strip_suffix(&end_marker)
        .ok_or(ShieldError::InvalidKeyFormat)?;

    let compact = Zeroizing::new(
        b64_region
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );

    // FP bend: localized decoded frame buffer zeroized before return.
    let mut decoded = BASE64
        .decode(compact.as_bytes())
        .map_err(|_| ShieldError::InvalidKeyFormat)?;

    if decoded.len() < 2 + CHECKSUM_LEN {
        decoded.zeroize();
        return Err(ShieldError::InvalidKeyFormat);
    }

    let body_len = decoded.len() - CHECKSUM_LEN;
    let (body, checksum) = decoded.split_at(body_len);
    let expected_full = cnn_kdf(ARMOR_CHK_CTX, &[body]);
    let (expected_chk, _) = expected_full.split_at(CHECKSUM_LEN);

    if !bool::from(checksum.ct_eq(expected_chk)) {
        decoded.zeroize();
        return Err(ShieldError::ChecksumMismatch);
    }

    let parsed = match body {
        [version, tag, payload @ ..] if *version == ARMOR_VERSION => Ok((*tag, payload.to_vec())),
        _ => Err(ShieldError::InvalidKeyFormat),
    };
    decoded.zeroize();
    parsed
}
