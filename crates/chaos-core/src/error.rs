use core::error::Error;
use core::fmt;

/// Pure error type for all `chaos-core` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    InvalidRecipe,
    UnknownMapId(u8),
    InvalidHeader,
    AuthFailed,
    TruncatedStream,
    TrailingBytes,
    InvalidChunkLength,
    InvalidKdfParams,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::InvalidRecipe => f.write_str("invalid recipe"),
            CoreError::UnknownMapId(id) => write!(f, "unknown map id: {id}"),
            CoreError::InvalidHeader => f.write_str("invalid header"),
            CoreError::AuthFailed => f.write_str("authentication failed"),
            CoreError::TruncatedStream => f.write_str("truncated stream"),
            CoreError::TrailingBytes => f.write_str("trailing bytes"),
            CoreError::InvalidChunkLength => f.write_str("invalid chunk length"),
            CoreError::InvalidKdfParams => f.write_str("invalid KDF parameters"),
        }
    }
}

impl Error for CoreError {}
