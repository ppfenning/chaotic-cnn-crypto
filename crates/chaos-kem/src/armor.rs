use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_core::{
    DEFAULT_RECIPE, MapRegistry, MemHardParams, cnn_kdf, cnn_kdf_memhard, open_payload,
    seal_payload,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::chebyshev::{CHEB_ELEM_LEN, ChebPublicKey, ChebSecretKey};
use crate::error::KemError;
use crate::hybrid::{PublicKey, SecretKey};
use crate::lattes::{LATTES_ELEM_LEN, LattesPublicKey, LattesSecretKey};
use crate::lwe::{LWE_PK_LEN, LWE_SK_LEN, LwePublicKey, LweSecretKey};

const ARMOR_VERSION: u8 = 0x01;
const ARMOR_CHK_CTX: &[u8] = b"ARMOR-CHK";
const CHECKSUM_LEN: usize = 4;
const PEM_LINE_WIDTH: usize = 64;

const PUBLIC_LABEL: &str = "CHAOS PUBLIC KEY";
const SECRET_LABEL: &str = "CHAOS SECRET KEY";
const ENCRYPTED_SECRET_LABEL: &str = "CHAOS ENCRYPTED SECRET KEY";
const SYMMETRIC_LABEL: &str = "CHAOS SYMMETRIC KEY";

const TAG_PK_CHEB: u8 = 0x01;
const TAG_PK_LATTES: u8 = 0x02;
const TAG_PK_HYBRID: u8 = 0x03;
const TAG_PK_LWE: u8 = 0x04;
const TAG_PK_PQ_HYBRID: u8 = 0x05;

const TAG_SK_CHEB: u8 = 0x11;
const TAG_SK_LATTES: u8 = 0x12;
const TAG_SK_HYBRID: u8 = 0x13;
const TAG_SK_LWE: u8 = 0x14;
const TAG_SK_PQ_HYBRID: u8 = 0x15;

const TAG_SYMMETRIC: u8 = 0x20;
const TAG_ENC_SK: u8 = 0x30;

const ENC_SK_AAD_LEN: usize = 4 + 4 + 32; // m_cost_kib (4) + t_cost (4) + salt (32)
const ENC_SK_HEADER_LEN: usize = ENC_SK_AAD_LEN + 24; // + nonce (24)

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
        PublicKey::CnnLwe(lwe) => (TAG_PK_LWE, lwe.0.to_vec()),
        PublicKey::PqHybrid { cheb, lattes, lwe } => {
            let mut buf = Vec::with_capacity(CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_PK_LEN);
            buf.extend_from_slice(&cheb.0);
            buf.extend_from_slice(&lattes.0);
            buf.extend_from_slice(&lwe.0);
            (TAG_PK_PQ_HYBRID, buf)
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
        TAG_PK_LWE => {
            let bytes: [u8; LWE_PK_LEN] = payload
                .as_slice()
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(PublicKey::CnnLwe(Box::new(LwePublicKey(bytes))))
        }
        TAG_PK_PQ_HYBRID => {
            if payload.len() != CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_PK_LEN {
                return Err(KemError::InvalidKeyFormat);
            }
            let (cheb_slice, rest) = payload.split_at(CHEB_ELEM_LEN);
            let (lattes_slice, lwe_slice) = rest.split_at(LATTES_ELEM_LEN);
            let cheb_bytes: [u8; CHEB_ELEM_LEN] = cheb_slice
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            let lattes_bytes: [u8; LATTES_ELEM_LEN] = lattes_slice
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            let lwe_bytes: [u8; LWE_PK_LEN] = lwe_slice
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(PublicKey::PqHybrid {
                cheb: ChebPublicKey(cheb_bytes),
                lattes: LattesPublicKey(lattes_bytes),
                lwe: Box::new(LwePublicKey(lwe_bytes)),
            })
        }
        _ => Err(KemError::InvalidKeyFormat),
    }
}

/// Encode a `SecretKey` as a checksummed PEM-armored Base64 string.
pub fn encode_secret_key(sk: &SecretKey) -> String {
    // FP bend: localized secret payload buffer zeroized immediately after PEM encoding.
    let (tag, mut payload) = serialize_secret_key(sk);
    let encoded = encode_pem(SECRET_LABEL, tag, &payload);
    payload.zeroize();
    encoded
}

/// Decode a checksummed PEM-armored `SecretKey`.
pub fn decode_secret_key(pem: &str) -> Result<SecretKey, KemError> {
    // FP bend: localized decoded secret payload zeroized before return.
    let (tag, mut payload) = decode_pem(pem, SECRET_LABEL)?;
    let parsed = deserialize_secret_key(tag, &payload);
    payload.zeroize();
    parsed
}

/// Return `true` if `pem` carries the `CHAOS ENCRYPTED SECRET KEY` armor header and footer.
pub fn is_encrypted_secret_key_pem(pem: &str) -> bool {
    let trimmed = pem.trim();
    trimmed.starts_with("-----BEGIN CHAOS ENCRYPTED SECRET KEY-----")
        && trimmed.ends_with("-----END CHAOS ENCRYPTED SECRET KEY-----")
}

/// Encrypt a `SecretKey` under `passphrase` using `cnn_kdf_memhard` and `chaos_core::seal_payload`,
/// returning a checksummed `CHAOS ENCRYPTED SECRET KEY` PEM block.
pub fn encode_encrypted_secret_key(
    sk: &SecretKey,
    passphrase: &[u8],
    salt: &[u8; 32],
    nonce: &[u8; 24],
    params: MemHardParams,
) -> Result<String, KemError> {
    let wrap_key = Zeroizing::new(
        cnn_kdf_memhard(passphrase, salt, params).map_err(|_| KemError::InvalidKeyFormat)?,
    );

    let mut aad = [0u8; ENC_SK_AAD_LEN];
    aad[0..4].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    aad[4..8].copy_from_slice(&params.t_cost.to_le_bytes());
    aad[8..40].copy_from_slice(salt);

    // FP bend: localized plaintext secret buffer zeroized immediately after AEAD sealing.
    let (sk_tag, mut sk_body) = serialize_secret_key(sk);
    let mut plaintext = Vec::with_capacity(1 + sk_body.len());
    plaintext.push(sk_tag);
    plaintext.extend_from_slice(&sk_body);
    sk_body.zeroize();

    let registry = MapRegistry::default();
    let sealed = seal_payload(
        &wrap_key,
        nonce,
        &aad,
        &DEFAULT_RECIPE,
        &registry,
        &plaintext,
    );
    plaintext.zeroize();
    let sealed = sealed.map_err(|_| KemError::InvalidKeyFormat)?;

    let mut enc_payload = Vec::with_capacity(ENC_SK_HEADER_LEN + sealed.len());
    enc_payload.extend_from_slice(&aad);
    enc_payload.extend_from_slice(nonce);
    enc_payload.extend_from_slice(&sealed);

    Ok(encode_pem(ENCRYPTED_SECRET_LABEL, TAG_ENC_SK, &enc_payload))
}

/// Inspect the unauthenticated KDF cost parameters of a `CHAOS ENCRYPTED SECRET KEY` PEM block
/// before allocating any memory-hard KDF arena.
pub fn peek_encrypted_secret_key_kdf_params(pem: &str) -> Result<MemHardParams, KemError> {
    let (tag, mut payload) = decode_pem(pem, ENCRYPTED_SECRET_LABEL)?;
    let res = if tag != TAG_ENC_SK || payload.len() <= ENC_SK_HEADER_LEN {
        Err(KemError::InvalidKeyFormat)
    } else {
        let m_cost_bytes: [u8; 4] = payload[0..4]
            .try_into()
            .map_err(|_| KemError::InvalidKeyFormat)?;
        let t_cost_bytes: [u8; 4] = payload[4..8]
            .try_into()
            .map_err(|_| KemError::InvalidKeyFormat)?;
        let params = MemHardParams {
            m_cost_kib: u32::from_le_bytes(m_cost_bytes),
            t_cost: u32::from_le_bytes(t_cost_bytes),
        };
        params
            .validate()
            .map(|()| params)
            .map_err(|_| KemError::InvalidKeyFormat)
    };
    payload.zeroize();
    res
}

/// Decrypt a `CHAOS ENCRYPTED SECRET KEY` PEM block using `passphrase`.
pub fn decode_encrypted_secret_key(pem: &str, passphrase: &[u8]) -> Result<SecretKey, KemError> {
    let (tag, payload) = decode_pem(pem, ENCRYPTED_SECRET_LABEL)?;
    if tag != TAG_ENC_SK || payload.len() <= ENC_SK_HEADER_LEN {
        return Err(KemError::InvalidKeyFormat);
    }

    let m_cost_bytes: [u8; 4] = payload[0..4]
        .try_into()
        .map_err(|_| KemError::InvalidKeyFormat)?;
    let t_cost_bytes: [u8; 4] = payload[4..8]
        .try_into()
        .map_err(|_| KemError::InvalidKeyFormat)?;
    let salt: [u8; 32] = payload[8..40]
        .try_into()
        .map_err(|_| KemError::InvalidKeyFormat)?;
    let nonce: [u8; 24] = payload[40..64]
        .try_into()
        .map_err(|_| KemError::InvalidKeyFormat)?;
    let aad = &payload[0..ENC_SK_AAD_LEN];
    let sealed = &payload[ENC_SK_HEADER_LEN..];

    let params = MemHardParams {
        m_cost_kib: u32::from_le_bytes(m_cost_bytes),
        t_cost: u32::from_le_bytes(t_cost_bytes),
    };
    let wrap_key = Zeroizing::new(
        cnn_kdf_memhard(passphrase, &salt, params).map_err(|_| KemError::InvalidKeyFormat)?,
    );

    let registry = MapRegistry::default();
    // FP bend: localized decrypted secret key buffer zeroized before return.
    let mut plaintext = open_payload(&wrap_key, &nonce, aad, &DEFAULT_RECIPE, &registry, sealed)
        .map_err(|_| KemError::DecryptionFailed)?;

    let parsed = match plaintext.as_slice() {
        [sk_tag, sk_body @ ..] => deserialize_secret_key(*sk_tag, sk_body),
        [] => Err(KemError::InvalidKeyFormat),
    };
    plaintext.zeroize();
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

fn serialize_secret_key(sk: &SecretKey) -> (u8, Vec<u8>) {
    match sk {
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
        SecretKey::CnnLwe { sk } => {
            let lwe_bytes = Zeroizing::new(sk.to_bytes());
            (TAG_SK_LWE, lwe_bytes.to_vec())
        }
        SecretKey::PqHybrid {
            cheb_sk,
            cheb_pk,
            lattes_sk,
            lattes_pk,
            lwe_sk,
        } => {
            let lwe_bytes = Zeroizing::new(lwe_sk.to_bytes());
            let mut buf = Vec::with_capacity((CHEB_ELEM_LEN + LATTES_ELEM_LEN) * 2 + LWE_SK_LEN);
            buf.extend_from_slice(cheb_sk.as_bytes());
            buf.extend_from_slice(&cheb_pk.0);
            buf.extend_from_slice(lattes_sk.as_bytes());
            buf.extend_from_slice(&lattes_pk.0);
            buf.extend_from_slice(&*lwe_bytes);
            (TAG_SK_PQ_HYBRID, buf)
        }
    }
}

fn deserialize_secret_key(tag: u8, payload: &[u8]) -> Result<SecretKey, KemError> {
    match tag {
        TAG_SK_CHEB => {
            if payload.len() != CHEB_ELEM_LEN * 2 {
                return Err(KemError::InvalidKeyFormat);
            }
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
        TAG_SK_LATTES => {
            if payload.len() != LATTES_ELEM_LEN * 2 {
                return Err(KemError::InvalidKeyFormat);
            }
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
        TAG_SK_HYBRID => {
            let expected_len = (CHEB_ELEM_LEN + LATTES_ELEM_LEN) * 2;
            if payload.len() != expected_len {
                return Err(KemError::InvalidKeyFormat);
            }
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
        TAG_SK_LWE => {
            let bytes: [u8; LWE_SK_LEN] = payload
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;
            Ok(SecretKey::CnnLwe {
                sk: Box::new(LweSecretKey::from_bytes(bytes)?),
            })
        }
        TAG_SK_PQ_HYBRID => {
            let expected_len = (CHEB_ELEM_LEN + LATTES_ELEM_LEN) * 2 + LWE_SK_LEN;
            if payload.len() != expected_len {
                return Err(KemError::InvalidKeyFormat);
            }
            let (cheb_part, rest) = payload.split_at(CHEB_ELEM_LEN * 2);
            let (lattes_part, lwe_part) = rest.split_at(LATTES_ELEM_LEN * 2);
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
            let lwe_bytes: [u8; LWE_SK_LEN] = lwe_part
                .try_into()
                .map_err(|_| KemError::InvalidKeyFormat)?;

            Ok(SecretKey::PqHybrid {
                cheb_sk: ChebSecretKey::from_bytes(cheb_sk_bytes),
                cheb_pk: ChebPublicKey(cheb_pk_bytes),
                lattes_sk: LattesSecretKey::from_bytes(lattes_sk_bytes),
                lattes_pk: LattesPublicKey(lattes_pk_bytes),
                lwe_sk: Box::new(LweSecretKey::from_bytes(lwe_bytes)?),
            })
        }
        _ => Err(KemError::InvalidKeyFormat),
    }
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
