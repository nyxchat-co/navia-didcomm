use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::error::Category;

#[cfg(feature = "tracing")]
use tracing::{debug, error, trace, warn};

/// Structured error kinds with detailed categorization for better diagnostics
#[derive(thiserror::Error, Debug, Copy, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub enum ErrorKind {
    // DID Resolution Errors
    #[error("DID not resolved")]
    /// The DID could not be resolved to a DID document.
    DIDNotResolved,

    #[error("DID URL not found")]
    /// The DID URL does not name an entry of the DID document.
    DIDUrlNotFound,

    #[error("DID document invalid or malformed")]
    /// The DID document is malformed or breaks the DID Core rules.
    DIDDocumentInvalid,

    // Secret/Key Management Errors
    #[error("Secret not found")]
    /// The secrets resolver holds no secret for the key id.
    SecretNotFound,

    #[error("Key material invalid or corrupted")]
    /// A key is corrupt, of the wrong type or of the wrong length.
    InvalidKeyMaterial,

    #[error("Key derivation failed")]
    /// A key agreement or key derivation step failed.
    KeyDerivationFailed,

    // Message Processing Errors
    #[error("Message malformed or invalid")]
    /// A message or envelope does not parse or breaks the format.
    Malformed,

    #[error("Message encryption failed")]
    /// Encrypting the payload failed.
    EncryptionFailed,

    #[error("Message decryption failed")]
    /// Decrypting the payload failed: a wrong key, or a ciphertext that does not authenticate.
    DecryptionFailed,

    #[error("Message signature verification failed")]
    /// A signature does not verify.
    SignatureVerificationFailed,

    #[error("Message signature creation failed")]
    /// Creating a signature failed.
    SignatureCreationFailed,

    // Protocol Errors
    #[error("DIDComm protocol violation")]
    /// The message breaks a DIDComm rule, such as a forward that names no next hop.
    ProtocolViolation,

    #[error("Message format not supported")]
    /// The message or key format is not supported.
    UnsupportedFormat,

    #[error("Required header or field missing")]
    /// A required header or field is missing.
    MissingRequiredField,

    #[error("Sender not proven")]
    /// `unpack` found no authcrypt layer, no `from`, or a `from` that is not the DID of the key that authcrypted the message.
    SenderNotProven,

    #[error("Message expired")]
    /// The message's `expires_time` has passed.
    Expired,

    #[error("Message not valid yet")]
    /// The message's `created_time` is more than `UnpackOptions::future_skew_secs` ahead of the local clock. It clears as the clock catches up.
    NotYetValid,

    // Cryptographic Errors
    #[error("No compatible cryptographic algorithms found")]
    /// The sender and the recipient share no algorithm.
    NoCompatibleCrypto,

    #[error("Cryptographic operation failed")]
    /// A cryptographic operation failed for a reason not covered by a narrower kind.
    CryptoOperationFailed,

    #[error("Unsupported cryptographic algorithm or method")]
    /// The algorithm or method is not supported.
    Unsupported,

    // System/Runtime Errors
    #[error("IO operation failed")]
    /// An input or output operation failed.
    IoError,

    #[error("Invalid system state")]
    /// An object is in a state the call cannot work with.
    InvalidState,

    #[error("Illegal argument provided")]
    /// An argument is not allowed.
    IllegalArgument,

    #[error("Operation timeout")]
    /// An operation took too long.
    Timeout,

    #[error("Resource exhausted")]
    /// A limit on size or count was exceeded.
    ResourceExhausted,
}

/// Contextual information for enhanced error diagnostics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorContext {
    /// Operation being performed when error occurred
    pub operation: Option<String>,

    /// DID involved in the operation
    pub did: Option<String>,

    /// Message ID if applicable
    pub message_id: Option<String>,

    /// Algorithm or method being used
    pub algorithm: Option<String>,

    /// Additional key-value context
    pub details: HashMap<String, String>,
}

/// Enhanced error structure with contextual information for better diagnostics
#[derive(Debug, thiserror::Error)]
#[error("{kind}: {source:#}")]
pub struct Error {
    kind: ErrorKind,
    /// The underlying error, with the context added on the way up.
    pub source: anyhow::Error,
    /// Contextual information about the error
    pub context: Option<ErrorContext>,
}

impl Error {
    /// Get the error kind
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Get the error context if available
    pub fn context(&self) -> Option<&ErrorContext> {
        self.context.as_ref()
    }

    /// Create a new error with a source error
    pub fn new<E>(kind: ErrorKind, source: E) -> Error
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Error {
            kind,
            source: anyhow::Error::new(source),
            context: None,
        }
    }

    /// Create a new error with a message
    pub fn msg<D>(kind: ErrorKind, msg: D) -> Error
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        Error {
            kind,
            source: anyhow::Error::msg(msg),
            context: None,
        }
    }

    /// Create a new error with context
    pub fn with_context<E>(kind: ErrorKind, source: E, context: ErrorContext) -> Error
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Error {
            kind,
            source: anyhow::Error::new(source),
            context: Some(context),
        }
    }

    /// Create a new error with message and context
    pub fn msg_with_context<D>(kind: ErrorKind, msg: D, context: ErrorContext) -> Error
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        Error {
            kind,
            source: anyhow::Error::msg(msg),
            context: Some(context),
        }
    }

    /// Add context to an existing error
    pub fn add_context(mut self, context: ErrorContext) -> Self {
        self.context = Some(context);
        self
    }

    /// Check if this is a cryptographic error
    pub fn is_crypto_error(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::NoCompatibleCrypto
                | ErrorKind::CryptoOperationFailed
                | ErrorKind::EncryptionFailed
                | ErrorKind::DecryptionFailed
                | ErrorKind::SignatureVerificationFailed
                | ErrorKind::SignatureCreationFailed
                | ErrorKind::InvalidKeyMaterial
                | ErrorKind::KeyDerivationFailed
        )
    }

    /// Check if this is a protocol error
    pub fn is_protocol_error(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::ProtocolViolation
                | ErrorKind::UnsupportedFormat
                | ErrorKind::MissingRequiredField
                | ErrorKind::SenderNotProven
                | ErrorKind::Expired
                | ErrorKind::NotYetValid
                | ErrorKind::Malformed
        )
    }

    /// Check if this is a DID resolution error
    pub fn is_did_error(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::DIDNotResolved | ErrorKind::DIDUrlNotFound | ErrorKind::DIDDocumentInvalid
        )
    }

    /// Check if this error is retryable
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Timeout | ErrorKind::IoError | ErrorKind::ResourceExhausted
        )
    }

    /// Get a structured representation of the error for logging/debugging
    pub fn to_diagnostic(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": self.kind,
            "message": self.source.to_string(),
            "context": self.context,
            "is_crypto_error": self.is_crypto_error(),
            "is_protocol_error": self.is_protocol_error(),
            "is_did_error": self.is_did_error(),
            "is_retryable": self.is_retryable()
        })
    }

    /// Log this error with appropriate level based on severity
    #[cfg(feature = "tracing")]
    pub fn log(&self) {
        let diagnostic = self.to_diagnostic();

        match self.kind {
            // Critical errors that should always be logged as errors
            ErrorKind::CryptoOperationFailed
            | ErrorKind::EncryptionFailed
            | ErrorKind::DecryptionFailed
            | ErrorKind::SignatureVerificationFailed
            | ErrorKind::InvalidKeyMaterial
            | ErrorKind::ProtocolViolation => {
                error!(
                    error.kind = ?self.kind,
                    error.message = %self.source,
                    error.context = ?self.context,
                    error.diagnostic = ?diagnostic,
                    "Critical DIDComm error occurred"
                );
            }

            // Warnings for expected but problematic situations
            ErrorKind::DIDNotResolved
            | ErrorKind::SecretNotFound
            | ErrorKind::NoCompatibleCrypto
            | ErrorKind::Unsupported
            | ErrorKind::Timeout => {
                warn!(
                    error.kind = ?self.kind,
                    error.message = %self.source,
                    error.context = ?self.context,
                    "DIDComm operation warning"
                );
            }

            // Debug level for validation and input errors
            ErrorKind::Malformed
            | ErrorKind::IllegalArgument
            | ErrorKind::SenderNotProven
            | ErrorKind::Expired
            | ErrorKind::NotYetValid
            | ErrorKind::MissingRequiredField
            | ErrorKind::UnsupportedFormat => {
                debug!(
                    error.kind = ?self.kind,
                    error.message = %self.source,
                    error.context = ?self.context,
                    "DIDComm validation error"
                );
            }

            // Trace level for less critical errors
            _ => {
                trace!(
                    error.kind = ?self.kind,
                    error.message = %self.source,
                    error.context = ?self.context,
                    "DIDComm operation failed"
                );
            }
        }
    }

    /// Log this error without the tracing feature (no-op)
    #[cfg(not(feature = "tracing"))]
    pub fn log(&self) {
        // No-op when tracing is disabled
    }

    /// Create and log an error in one step
    #[cfg(feature = "tracing")]
    pub fn log_and_return<T>(
        kind: ErrorKind,
        msg: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
    ) -> Result<T> {
        let error = Self::msg(kind, msg);
        error.log();
        Err(error)
    }

    /// Create and log an error in one step (no-op without tracing)
    #[cfg(not(feature = "tracing"))]
    pub fn log_and_return<T>(
        kind: ErrorKind,
        msg: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
    ) -> Result<T> {
        Err(Self::msg(kind, msg))
    }

    /// Create and log an error with context in one step
    #[cfg(feature = "tracing")]
    pub fn log_and_return_with_context<T>(
        kind: ErrorKind,
        msg: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
        context: ErrorContext,
    ) -> Result<T> {
        let error = Self::msg_with_context(kind, msg, context);
        error.log();
        Err(error)
    }

    /// Create and log an error with context in one step (no-op without tracing)
    #[cfg(not(feature = "tracing"))]
    pub fn log_and_return_with_context<T>(
        kind: ErrorKind,
        msg: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
        context: ErrorContext,
    ) -> Result<T> {
        Err(Self::msg_with_context(kind, msg, context))
    }
}

impl ErrorContext {
    /// Create a new empty error context
    pub fn new() -> Self {
        Self {
            operation: None,
            did: None,
            message_id: None,
            algorithm: None,
            details: HashMap::new(),
        }
    }

    /// Set the operation context
    pub fn with_operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    /// Set the DID context
    pub fn with_did(mut self, did: impl Into<String>) -> Self {
        self.did = Some(did.into());
        self
    }

    /// Set the message ID context
    pub fn with_message_id(mut self, message_id: impl Into<String>) -> Self {
        self.message_id = Some(message_id.into());
        self
    }

    /// Set the algorithm context
    pub fn with_algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.algorithm = Some(algorithm.into());
        self
    }

    /// Add a detail entry
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

impl Default for ErrorContext {
    fn default() -> Self {
        Self::new()
    }
}

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Turns any `Result` into this crate's `Result` under an `ErrorKind`, keeping the original error as the source.
pub trait ResultExt<T, E> {
    /// Maps the error to an `Error` of the given kind, with `msg` as context and the original error as the source.
    fn kind<D>(self, kind: ErrorKind, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static;
}

impl<T, E> ResultExt<T, E> for std::result::Result<T, E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    fn kind<D>(self, kind: ErrorKind, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        self.map_err(|e| Error {
            kind,
            source: anyhow::Error::new(e).context(msg),
            context: None,
        })
    }
}

/// Like `ResultExt`, for an error whose own value is of no use.
pub trait ResultExtNoContext<T, E> {
    /// Replaces the error with the bare `ErrorKind`.
    fn to_error_kind(self, kind: ErrorKind) -> std::result::Result<T, ErrorKind>;

    /// Maps the error to an `Error` of the given kind with `msg` as its text; the original error is dropped.
    fn kind_no_context<D>(self, kind: ErrorKind, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static;
}

impl<T, E> ResultExtNoContext<T, E> for std::result::Result<T, E> {
    fn to_error_kind(self, kind: ErrorKind) -> std::result::Result<T, ErrorKind> {
        self.map_err(|_| kind)
    }

    fn kind_no_context<D>(self, kind: ErrorKind, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        self.map_err(|_| Error::msg(kind, msg))
    }
}

/// Adds context to an `Error` already in a `Result`, keeping its kind.
pub trait ResultContext<T> {
    /// Wraps the error with `msg` as an extra layer of context.
    fn context<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static;
}

impl<T> ResultContext<T> for Result<T> {
    fn context<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        self.map_err(|e| {
            let Error {
                kind,
                source,
                context,
            } = e;

            Error {
                kind,
                source: source.context(msg),
                context,
            }
        })
    }
}

/// Converts a `serde_json` result into this crate's `Result` with a `Malformed` error.
pub trait ToResult<T> {
    /// Maps a JSON error to `ErrorKind::Malformed` with `msg` as context.
    fn to_didcomm<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static;
}

impl<T> ToResult<T> for serde_json::Result<T> {
    fn to_didcomm<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        ResultContext::context(self.map_err(std::convert::Into::into), msg)
    }
}

impl<T> ToResult<T> for bs58::decode::Result<T> {
    fn to_didcomm<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        ResultContext::context(self.map_err(std::convert::Into::into), msg)
    }
}

impl<T> ToResult<T> for bs58::encode::Result<T> {
    fn to_didcomm<D>(self, msg: D) -> Result<T>
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        ResultContext::context(self.map_err(std::convert::Into::into), msg)
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        match err.classify() {
            Category::Io => Error::msg(ErrorKind::InvalidState, err.to_string()),
            // Eof is input that ends early, such as an empty or cut-off frame, so it is
            // malformed input just like a syntax or data error.
            _ => Error::msg(ErrorKind::Malformed, err.to_string()),
        }
    }
}

impl From<bs58::decode::Error> for Error {
    fn from(err: bs58::decode::Error) -> Self {
        match err {
            bs58::decode::Error::BufferTooSmall => {
                Error::msg(ErrorKind::InvalidState, err.to_string())
            }
            _ => Error::msg(ErrorKind::Malformed, err.to_string()),
        }
    }
}

impl From<bs58::encode::Error> for Error {
    fn from(err: bs58::encode::Error) -> Self {
        Error::msg(ErrorKind::InvalidState, err.to_string())
    }
}

/// Makes an `Error` of the given kind with `msg` as its text.
pub fn err_msg<D>(kind: ErrorKind, msg: D) -> Error
where
    D: fmt::Display + fmt::Debug + Send + Sync + 'static,
{
    Error::msg(kind, msg)
}

#[cfg(test)]
mod tests {
    use serde_json::{error::Category, Value};

    use super::{Error, ErrorKind};

    #[test]
    fn not_yet_valid_is_its_own_protocol_kind() {
        assert_ne!(ErrorKind::NotYetValid, ErrorKind::Expired);
        assert_eq!(ErrorKind::NotYetValid.to_string(), "Message not valid yet");

        let err = super::err_msg(ErrorKind::NotYetValid, "early");
        assert_eq!(err.kind(), ErrorKind::NotYetValid);
        assert!(err.is_protocol_error());
        assert!(!err.is_retryable());
    }

    #[test]
    fn serde_eof_is_malformed() {
        for input in ["", "   ", r#"{"a":"#] {
            let err = serde_json::from_str::<Value>(input).unwrap_err();
            assert_eq!(err.classify(), Category::Eof, "input {input:?}");
            assert_eq!(
                Error::from(err).kind(),
                ErrorKind::Malformed,
                "input {input:?}"
            );
        }
    }

    #[test]
    fn serde_syntax_and_data_stay_malformed() {
        let err = serde_json::from_str::<Value>("{not json").unwrap_err();
        assert_eq!(err.classify(), Category::Syntax);
        assert_eq!(Error::from(err).kind(), ErrorKind::Malformed);

        let err = serde_json::from_str::<u8>("\"x\"").unwrap_err();
        assert_eq!(err.classify(), Category::Data);
        assert_eq!(Error::from(err).kind(), ErrorKind::Malformed);
    }

    #[test]
    fn serde_io_stays_invalid_state() {
        struct FailingReader;

        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read failed"))
            }
        }

        let err = serde_json::from_reader::<_, Value>(FailingReader).unwrap_err();
        assert_eq!(err.classify(), Category::Io);
        assert_eq!(Error::from(err).kind(), ErrorKind::InvalidState);
    }
}
