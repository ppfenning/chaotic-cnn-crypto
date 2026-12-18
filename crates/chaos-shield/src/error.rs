use core::error::Error;
use core::fmt;

use chaos_core::CoreError;
use chaos_kem::KemError;

/// Pure error type for all `chaos-shield` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShieldError {
    AuthFailed,
    InvalidChunkLength,
    InvalidHeader,
    TruncatedStream,
    TrailingBytes,
    InvalidKdfParams,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidCapsule,
    InvalidKeyFormat,
    ChecksumMismatch,
    DecryptionFailed,
    Core(CoreError),
    Kem(KemError),
}

impl fmt::Display for ShieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShieldError::AuthFailed => f.write_str("authentication failed"),
            ShieldError::InvalidChunkLength => f.write_str("invalid chunk length"),
            ShieldError::InvalidHeader => f.write_str("invalid header"),
            ShieldError::TruncatedStream => f.write_str("truncated stream"),
            ShieldError::TrailingBytes => f.write_str("trailing bytes"),
            ShieldError::InvalidKdfParams => f.write_str("invalid KDF parameters"),
            ShieldError::InvalidPublicKey => f.write_str("invalid public key"),
            ShieldError::InvalidSecretKey => f.write_str("invalid secret key"),
            ShieldError::InvalidCapsule => f.write_str("invalid capsule"),
            ShieldError::InvalidKeyFormat => f.write_str("invalid key format"),
            ShieldError::ChecksumMismatch => f.write_str("checksum mismatch"),
            ShieldError::DecryptionFailed => f.write_str("secret key decryption failed"),
            ShieldError::Core(err) => write!(f, "chaos-core error: {err}"),
            ShieldError::Kem(err) => write!(f, "chaos-kem error: {err}"),
        }
    }
}

impl Error for ShieldError {}

impl From<CoreError> for ShieldError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::AuthFailed => ShieldError::AuthFailed,
            CoreError::InvalidChunkLength => ShieldError::InvalidChunkLength,
            CoreError::InvalidHeader => ShieldError::InvalidHeader,
            CoreError::TruncatedStream => ShieldError::TruncatedStream,
            CoreError::TrailingBytes => ShieldError::TrailingBytes,
            CoreError::InvalidKdfParams => ShieldError::InvalidKdfParams,
            CoreError::InvalidRecipe => ShieldError::Core(CoreError::InvalidRecipe),
            CoreError::UnknownMapId(id) => ShieldError::Core(CoreError::UnknownMapId(id)),
        }
    }
}

impl From<KemError> for ShieldError {
    fn from(err: KemError) -> Self {
        match err {
            KemError::InvalidPublicElement => ShieldError::InvalidPublicKey,
            KemError::InvalidCapsuleLength => ShieldError::InvalidCapsule,
            KemError::InvalidKeyFormat => ShieldError::InvalidKeyFormat,
            KemError::ChecksumMismatch => ShieldError::ChecksumMismatch,
            KemError::DecryptionFailed => ShieldError::DecryptionFailed,
            KemError::ModeMismatch => ShieldError::Kem(KemError::ModeMismatch),
            KemError::PassphraseRequired => ShieldError::Kem(KemError::PassphraseRequired),
        }
    }
}
