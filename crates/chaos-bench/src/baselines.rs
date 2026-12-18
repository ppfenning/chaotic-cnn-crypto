//! Deterministic seeded wrappers around standard external cryptographic baselines.
//!
//! All randomness is derived exclusively from explicit `[u8; 32]` seeds via `ChaCha20Rng`.

use core::fmt;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rsa::sha2::Sha256;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Typed errors returned by external baseline wrappers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaselineError {
    InvalidRsaBits(usize),
    RsaKeygen(String),
    RsaEncrypt(String),
    RsaDecrypt(String),
    SecretLengthMismatch,
    AeadEncrypt,
    AeadDecrypt,
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRsaBits(bits) => write!(f, "invalid RSA key size: {bits}"),
            Self::RsaKeygen(msg) => write!(f, "RSA keygen failed: {msg}"),
            Self::RsaEncrypt(msg) => write!(f, "RSA OAEP encrypt failed: {msg}"),
            Self::RsaDecrypt(msg) => write!(f, "RSA OAEP decrypt failed: {msg}"),
            Self::SecretLengthMismatch => write!(f, "recovered shared secret length mismatch"),
            Self::AeadEncrypt => write!(f, "AEAD encryption failed"),
            Self::AeadDecrypt => write!(f, "AEAD decryption failed"),
        }
    }
}

impl std::error::Error for BaselineError {}

/// Deterministic RSA-OAEP-SHA256 KEM round-trip seeded solely from `seed`.
pub fn rsa_kem_roundtrip(bits: usize, seed: [u8; 32]) -> Result<([u8; 32], [u8; 32]), BaselineError> {
    if bits < 1024 {
        return Err(BaselineError::InvalidRsaBits(bits));
    }

    let mut rng = ChaCha20Rng::from_seed(seed);
    let priv_key =
        RsaPrivateKey::new(&mut rng, bits).map_err(|e| BaselineError::RsaKeygen(e.to_string()))?;
    let pub_key = RsaPublicKey::from(&priv_key);

    let mut ss_enc = [0u8; 32];
    rng.fill_bytes(&mut ss_enc);

    let ct = pub_key
        .encrypt(&mut rng, Oaep::new::<Sha256>(), &ss_enc)
        .map_err(|e| BaselineError::RsaEncrypt(e.to_string()))?;
    let pt = priv_key
        .decrypt(Oaep::new::<Sha256>(), &ct)
        .map_err(|e| BaselineError::RsaDecrypt(e.to_string()))?;

    let ss_dec: [u8; 32] = pt
        .try_into()
        .map_err(|_| BaselineError::SecretLengthMismatch)?;

    Ok((ss_enc, ss_dec))
}

/// Deterministic NIST P-256 ECDH round-trip seeded solely from `seed`.
pub fn ecc_p256_roundtrip(seed: [u8; 32]) -> Result<([u8; 32], [u8; 32]), BaselineError> {
    let mut rng = ChaCha20Rng::from_seed(seed);

    let alice_secret = P256EphemeralSecret::random(&mut rng);
    let alice_public = alice_secret.public_key();

    let bob_secret = P256EphemeralSecret::random(&mut rng);
    let bob_public = bob_secret.public_key();

    let alice_shared = alice_secret.diffie_hellman(&bob_public);
    let bob_shared = bob_secret.diffie_hellman(&alice_public);

    let alice_bytes: [u8; 32] = alice_shared
        .raw_secret_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| BaselineError::SecretLengthMismatch)?;
    let bob_bytes: [u8; 32] = bob_shared
        .raw_secret_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| BaselineError::SecretLengthMismatch)?;

    Ok((alice_bytes, bob_bytes))
}

/// Deterministic X25519 Diffie-Hellman round-trip seeded solely from `seed`.
pub fn ecc_x25519_roundtrip(seed: [u8; 32]) -> Result<([u8; 32], [u8; 32]), BaselineError> {
    let mut rng = ChaCha20Rng::from_seed(seed);

    let alice_secret = X25519StaticSecret::random_from_rng(&mut rng);
    let alice_public = X25519PublicKey::from(&alice_secret);

    let bob_secret = X25519StaticSecret::random_from_rng(&mut rng);
    let bob_public = X25519PublicKey::from(&bob_secret);

    let alice_bytes = alice_secret.diffie_hellman(&bob_public).to_bytes();
    let bob_bytes = bob_secret.diffie_hellman(&alice_public).to_bytes();

    Ok((alice_bytes, bob_bytes))
}

/// Deterministic AES-256-GCM encrypt/decrypt round-trip.
pub fn aes256_gcm_roundtrip(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), BaselineError> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_ref = AesNonce::from_slice(nonce);

    let ciphertext = cipher
        .encrypt(nonce_ref, plain)
        .map_err(|_| BaselineError::AeadEncrypt)?;
    let recovered = cipher
        .decrypt(nonce_ref, ciphertext.as_slice())
        .map_err(|_| BaselineError::AeadDecrypt)?;

    Ok((ciphertext, recovered))
}

/// Deterministic ChaCha20-Poly1305 encrypt/decrypt round-trip.
pub fn chacha20_poly1305_roundtrip(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), BaselineError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_ref = ChaChaNonce::from_slice(nonce);

    let ciphertext = cipher
        .encrypt(nonce_ref, plain)
        .map_err(|_| BaselineError::AeadEncrypt)?;
    let recovered = cipher
        .decrypt(nonce_ref, ciphertext.as_slice())
        .map_err(|_| BaselineError::AeadDecrypt)?;

    Ok((ciphertext, recovered))
}
