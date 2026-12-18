use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_core::cnn_kdf;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::chebyshev::{CHEB_ELEM_LEN, ChebPublicKey, ChebSecretKey};
use crate::error::KemError;
use crate::hybrid::{PublicKey, SecretKey};
use crate::lattes::{LATTES_ELEM_LEN, LattesPublicKey, LattesSecretKey};

const ARMOR_VERSION: u8 = 0x01;
const ARMOR_CHK_CTX: &[u8] = b"ARMOR-CHK";
const CHECKSUM_LEN: usize = 4;
const PEM_LINE_WIDTH: usize = 64;

const PUBLIC_LABEL: &str = "CHAOS PUBLIC KEY";
const SECRET_LABEL: &str = "CHAOS SECRET KEY";
const SYMMETRIC_LABEL: &str = "CHAOS SYMMETRIC KEY";

const TAG_PK_CHEB: u8 = 0x01;
const TAG_PK_LATTES: u8 = 0x02;
const TAG_PK_HYBRID: u8 = 0x03;

const TAG_SK_CHEB: u8 = 0x11;
const TAG_SK_LATTES: u8 = 0x12;
const TAG_SK_HYBRID: u8 = 0x13;

const TAG_SYMMETRIC: u8 = 0x20;

/// Encode a `PublicKey` as a checksummed PEM-armored Base64 string.
pub fn encode_public_key(pk: &PublicKey) -> String {
    let (tag, payload): (u8, Vec<u8>) = match pk {
        PublicKey::Chebyshev(cheb) => (TAG_PK_CHEB, cheb.0.to_vec()),
        PublicKey::Lattes(lattes) => (TAG_PK_LATTES, lattes.0.to_vec()),
        PublicKey::Hybrid { cheb, lattes } => {
            let mut buf = Vec::with_capacity(CHEB_ELEM_LEN + LATTES_ELEM_LEN);
            buf.extend_from_slice(&cheb.0);
            buf.extend_from_slice(&lattes.0);
            (TAG_PK_HYBRID, buf)
        }
    };
    encode_pem(PUBLIC_LABEL, tag, &payload)
}

/// Decode a checksummed PEM-armored `PublicKey`.
pub fn decode_public_key(pem: &str) -> Result<PublicKey, KemError> {
    let (tag, payload) = decode_pem(pem, PUBLIC_LABEL)?;
    match tag {
        TAG_PK_CHEB => {
            let bytes: [u8; CHEB_ELEM_LEN] = payload
                .as_slice()
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(PublicKey::Chebyshev(ChebPublicKey(bytes)))
        }
        TAG_PK_LATTES => {
            let bytes: [u8; LATTES_ELEM_LEN] = payload
                .as_slice()
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(PublicKey::Lattes(LattesPublicKey(bytes)))
        }
        TAG_PK_HYBRID => {
            if payload.len() != CHEB_ELEM_LEN + LATTES_ELEM_LEN {
                return Err(KemError::InvalidKeyFormat);
            }
            let (cheb_slice, lattes_slice) = payload.split_at(CHEB_ELEM_LEN);
            let cheb_bytes: [u8; CHEB_ELEM_LEN] = cheb_slice
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            let lattes_bytes: [u8; LATTES_ELEM_LEN] = lattes_slice
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(PublicKey::Hybrid {
                cheb: ChebPublicKey(cheb_bytes),
                lattes: LattesPublicKey(lattes_bytes),
            })
        }
        _ => Err(KemError::InvalidKeyFormat),
    }
}

/// Encode a `SecretKey` as a checksummed PEM-armored Base64 string.
pub fn encode_secret_key(sk: &SecretKey) -> String {
    // FP bend: localized secret payload buffer zeroized immediately after PEM encoding.
    let (tag, mut payload): (u8, Vec<u8>) = match sk {
        SecretKey::Chebyshev { sk, pk } => {
            let mut buf = Vec::with_capacity(CHEB_ELEM_LEN * 2);
            buf.extend_from_slice(sk.as_bytes());
            buf.extend_from_slice(&pk.0);
            (TAG_SK_CHEB, buf)
        }
        SecretKey::Lattes { sk, pk } => {
            let mut buf = Vec::with_capacity(LATTES_ELEM_LEN * 2);
            buf.extend_from_slice(sk.as_bytes());
            buf.extend_from_slice(&pk.0);
            (TAG_SK_LATTES, buf)
        }
        SecretKey::Hybrid {
            cheb_sk,
            cheb_pk,
            lattes_sk,
            lattes_pk,
        } => {
            let mut buf = Vec::with_capacity((CHEB_ELEM_LEN + LATTES_ELEM_LEN) * 2);
            buf.extend_from_slice(cheb_sk.as_bytes());
            buf.extend_from_slice(&cheb_pk.0);
            buf.extend_from_slice(lattes_sk.as_bytes());
            buf.extend_from_slice(&lattes_pk.0);
            (TAG_SK_HYBRID, buf)
        }
    };
    let encoded = encode_pem(SECRET_LABEL, tag, &payload);
    payload.zeroize();
    encoded
}

/// Decode a checksummed PEM-armored `SecretKey`.
pub fn decode_secret_key(pem: &str) -> Result<SecretKey, KemError> {
    // FP bend: localized decoded secret payload zeroized before return.
    let (tag, mut payload) = decode_pem(pem, SECRET_LABEL)?;
    let parsed = match tag {
        TAG_SK_CHEB => {
            if payload.len() != CHEB_ELEM_LEN * 2 {
                Err(KemError::InvalidKeyFormat)
            } else {
                let (sk_slice, pk_slice) = payload.split_at(CHEB_ELEM_LEN);
                let sk_bytes: [u8; CHEB_ELEM_LEN] = sk_slice
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                let pk_bytes: [u8; CHEB_ELEM_LEN] = pk_slice
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                Ok(SecretKey::Chebyshev {
                    sk: ChebSecretKey::from_bytes(sk_bytes),
                    pk: ChebPublicKey(pk_bytes),
                })
            }
        }
        TAG_SK_LATTES => {
            if payload.len() != LATTES_ELEM_LEN * 2 {
                Err(KemError::InvalidKeyFormat)
            } else {
                let (sk_slice, pk_slice) = payload.split_at(LATTES_ELEM_LEN);
                let sk_bytes: [u8; LATTES_ELEM_LEN] = sk_slice
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                let pk_bytes: [u8; LATTES_ELEM_LEN] = pk_slice
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                Ok(SecretKey::Lattes {
                    sk: LattesSecretKey::from_bytes(sk_bytes),
                    pk: LattesPublicKey(pk_bytes),
                })
            }
        }
        TAG_SK_HYBRID => {
            let expected_len = (CHEB_ELEM_LEN + LATTES_ELEM_LEN) * 2;
            if payload.len() != expected_len {
                Err(KemError::InvalidKeyFormat)
            } else {
                let (cheb_part, lattes_part) = payload.split_at(CHEB_ELEM_LEN * 2);
                let (cheb_sk_s, cheb_pk_s) = cheb_part.split_at(CHEB_ELEM_LEN);
                let (lattes_sk_s, lattes_pk_s) = lattes_part.split_at(LATTES_ELEM_LEN);

                let cheb_sk_bytes: [u8; CHEB_ELEM_LEN] = cheb_sk_s
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                let cheb_pk_bytes: [u8; CHEB_ELEM_LEN] = cheb_pk_s
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                let lattes_sk_bytes: [u8; LATTES_ELEM_LEN] = lattes_sk_s
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;
                let lattes_pk_bytes: [u8; LATTES_ELEM_LEN] = lattes_pk_s
                    .try_into()
                    .map_err(|_| KemError::InvalidKeyFormat)?;

                Ok(SecretKey::Hybrid {
                    cheb_sk: ChebSecretKey::from_bytes(cheb_sk_bytes),
                    cheb_pk: ChebPublicKey(cheb_pk_bytes),
                    lattes_sk: LattesSecretKey::from_bytes(lattes_sk_bytes),
                    lattes_pk: LattesPublicKey(lattes_pk_bytes),
                })
            }
        }
        _ => Err(KemError::InvalidKeyFormat),
    };
    payload.zeroize();
    parsed
}

/// Encode a 32-byte symmetric key as a checksummed PEM-armored Base64 string.
pub fn encode_symmetric_key(key: &[u8; 32]) -> String {
    encode_pem(SYMMETRIC_LABEL, TAG_SYMMETRIC, key)
}

/// Decode a checksummed PEM-armored 32-byte symmetric key.
pub fn decode_symmetric_key(pem: &str) -> Result<[u8; 32], KemError> {
    // FP bend: localized decoded symmetric key buffer zeroized before return.
    let (tag, mut payload) = decode_pem(pem, SYMMETRIC_LABEL)?;
    let parsed = if tag != TAG_SYMMETRIC {
        Err(KemError::InvalidKeyFormat)
    } else {
        payload
            .as_slice()
            .try_into()
            .map_err(|_| KemError::InvalidKeyFormat)
    };
    payload.zeroize();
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

fn decode_pem(pem: &str, expected_label: &str) -> Result<(u8, Vec<u8>), KemError> {
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");

    let trimmed = pem.trim();
    let after_begin = trimmed
        .strip_prefix(&begin_marker)
        .ok_or(KemError::InvalidKeyFormat)?;
    let b64_region = after_begin
        .strip_suffix(&end_marker)
        .ok_or(KemError::InvalidKeyFormat)?;

    let compact = Zeroizing::new(
        b64_region
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );

    // FP bend: localized decoded frame buffer zeroized before return.
    let mut decoded = BASE64
        .decode(compact.as_bytes())
        .map_err(|_| KemError::InvalidKeyFormat)?;

    if decoded.len() < 2 + CHECKSUM_LEN {
        decoded.zeroize();
        return Err(KemError::InvalidKeyFormat);
    }

    let body_len = decoded.len() - CHECKSUM_LEN;
    let (body, checksum) = decoded.split_at(body_len);
    let expected_full = cnn_kdf(ARMOR_CHK_CTX, &[body]);
    let (expected_chk, _) = expected_full.split_at(CHECKSUM_LEN);

    if !bool::from(checksum.ct_eq(expected_chk)) {
        decoded.zeroize();
        return Err(KemError::ChecksumMismatch);
    }

    let parsed = match body {
        [version, tag, payload @ ..] if *version == ARMOR_VERSION => Ok((*tag, payload.to_vec())),
        _ => Err(KemError::InvalidKeyFormat),
    };
    decoded.zeroize();
    parsed
}
