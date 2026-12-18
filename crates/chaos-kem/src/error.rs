use core::error::Error;
use core::fmt;

/// Pure error type for all `chaos-kem` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemError {
    InvalidPublicElement,
    InvalidCapsuleLength,
    InvalidKeyFormat,
    ChecksumMismatch,
    ModeMismatch,
}

impl fmt::Display for KemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KemError::InvalidPublicElement => f.write_str("invalid public element"),
            KemError::InvalidCapsuleLength => f.write_str("invalid capsule length"),
            KemError::InvalidKeyFormat => f.write_str("invalid key format"),
            KemError::ChecksumMismatch => f.write_str("checksum mismatch"),
            KemError::ModeMismatch => f.write_str("mode mismatch"),
        }
    }
}

impl Error for KemError {}
