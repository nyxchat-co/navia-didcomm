use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
use navia_didcomm::error::{Error as DidcommError, ErrorKind as DidcommErrorKind};
use serde::Serialize;
use serde_json::error::Category;
use std::fmt;

#[derive(thiserror::Error, Debug, Copy, Clone, Eq, PartialEq, Serialize)]
pub enum ErrorKind {
    #[error("DID not resolved")]
    DIDNotResolved,

    #[error("DID URL not found")]
    DIDUrlNotFound,

    #[error("Secret not found")]
    SecretNotFound,

    #[error("Malformed")]
    Malformed,

    #[error("IO error")]
    IoError,

    #[error("Invalid state")]
    InvalidState,

    #[error("No compatible crypto")]
    NoCompatibleCrypto,

    #[error("Unsupported crypto or method")]
    Unsupported,

    #[error("Illegal argument")]
    IllegalArgument,

    #[error("Sender not proven")]
    SenderNotProven,

    #[error("Expired")]
    Expired,

    #[error("Not yet valid")]
    NotYetValid,

    #[error("Not routable")]
    NotRoutable,
}

#[derive(Debug, thiserror::Error)]
#[error("{kind}: {source:#}")]
pub struct Error {
    kind: ErrorKind,
    /// The error underneath. For `pack_encrypted` and `unpack` failures it is navia-didcomm's
    /// `Error`; the higher-level pack helpers wrap their own messaging-level errors.
    pub source: anyhow::Error,
}

impl Error {
    /// What went wrong, as a kind a caller can branch on.
    ///
    /// For `pack_encrypted` and `unpack` failures this is the navia-didcomm kind: passed through
    /// 1:1 when both crates name it (`DIDNotResolved`, `DIDUrlNotFound`, `SecretNotFound`,
    /// `Malformed`, `IoError`, `InvalidState`, `NoCompatibleCrypto`, `Unsupported`,
    /// `IllegalArgument`, `SenderNotProven`, `Expired`, `NotYetValid`), and `InvalidState` for the
    /// navia-didcomm kinds this enum has no name for. `NotRoutable` is raised by this crate only,
    /// by `pack_routed`.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn new<E>(kind: ErrorKind, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self {
            kind,
            source: anyhow::Error::new(source),
        }
    }

    pub fn msg<D>(kind: ErrorKind, msg: D) -> Self
    where
        D: fmt::Display + fmt::Debug + Send + Sync + 'static,
    {
        Self {
            kind,
            source: anyhow::Error::msg(msg),
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        // serde_json's Display can quote the offending value, and stored values include key
        // material, so the message carries the category and position only.
        let message = format!(
            "invalid JSON ({:?}) at line {} column {}",
            err.classify(),
            err.line(),
            err.column()
        );
        match err.classify() {
            Category::Io => Error::msg(ErrorKind::InvalidState, message),
            // Eof is input that ends early, such as an empty or cut-off stored value, so it is
            // malformed input just like a syntax or data error.
            _ => Error::msg(ErrorKind::Malformed, message),
        }
    }
}

impl From<askar_storage::Error> for Error {
    fn from(err: askar_storage::Error) -> Self {
        Error::new(ErrorKind::InvalidState, err)
    }
}

impl From<DIDCacheError> for Error {
    fn from(err: DIDCacheError) -> Self {
        Error::new(ErrorKind::InvalidState, err)
    }
}

impl From<DidcommError> for Error {
    fn from(err: DidcommError) -> Self {
        Error::new(kind_from_didcomm(err.kind()), err)
    }
}

/// Maps a navia-didcomm kind onto this crate's kind.
///
/// The twelve kinds both crates name pass through unchanged. The other navia-didcomm kinds have no
/// name here and fold to `InvalidState`. Every variant is listed, so a kind added to
/// navia-didcomm stops the build here until it is placed.
fn kind_from_didcomm(kind: DidcommErrorKind) -> ErrorKind {
    match kind {
        DidcommErrorKind::DIDNotResolved => ErrorKind::DIDNotResolved,
        DidcommErrorKind::DIDUrlNotFound => ErrorKind::DIDUrlNotFound,
        DidcommErrorKind::SecretNotFound => ErrorKind::SecretNotFound,
        DidcommErrorKind::Malformed => ErrorKind::Malformed,
        DidcommErrorKind::IoError => ErrorKind::IoError,
        DidcommErrorKind::InvalidState => ErrorKind::InvalidState,
        DidcommErrorKind::NoCompatibleCrypto => ErrorKind::NoCompatibleCrypto,
        DidcommErrorKind::Unsupported => ErrorKind::Unsupported,
        DidcommErrorKind::IllegalArgument => ErrorKind::IllegalArgument,
        DidcommErrorKind::SenderNotProven => ErrorKind::SenderNotProven,
        DidcommErrorKind::Expired => ErrorKind::Expired,
        DidcommErrorKind::NotYetValid => ErrorKind::NotYetValid,
        DidcommErrorKind::DIDDocumentInvalid
        | DidcommErrorKind::InvalidKeyMaterial
        | DidcommErrorKind::KeyDerivationFailed
        | DidcommErrorKind::EncryptionFailed
        | DidcommErrorKind::DecryptionFailed
        | DidcommErrorKind::SignatureVerificationFailed
        | DidcommErrorKind::SignatureCreationFailed
        | DidcommErrorKind::ProtocolViolation
        | DidcommErrorKind::UnsupportedFormat
        | DidcommErrorKind::MissingRequiredField
        | DidcommErrorKind::CryptoOperationFailed
        | DidcommErrorKind::Timeout
        | DidcommErrorKind::ResourceExhausted => ErrorKind::InvalidState,
    }
}

/// Same as [`Error::msg`], under the name of `navia_didcomm::error::err_msg`.
///
/// It has been in the public `error` module since the local error type was added (it was
/// copied from navia-didcomm's), and nothing in the Nyx workspace calls it today. It stays so
/// that code written against that name keeps compiling across 3.x; new code uses `Error::msg`.
pub fn err_msg<D>(kind: ErrorKind, msg: D) -> Error
where
    D: fmt::Display + fmt::Debug + Send + Sync + 'static,
{
    Error::msg(kind, msg)
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of(kind: DidcommErrorKind) -> ErrorKind {
        Error::from(DidcommError::msg(kind, "test")).kind()
    }

    #[test]
    fn every_kind_both_crates_name_passes_through() {
        let shared = [
            (DidcommErrorKind::DIDNotResolved, ErrorKind::DIDNotResolved),
            (DidcommErrorKind::DIDUrlNotFound, ErrorKind::DIDUrlNotFound),
            (DidcommErrorKind::SecretNotFound, ErrorKind::SecretNotFound),
            (DidcommErrorKind::Malformed, ErrorKind::Malformed),
            (DidcommErrorKind::IoError, ErrorKind::IoError),
            (DidcommErrorKind::InvalidState, ErrorKind::InvalidState),
            (
                DidcommErrorKind::NoCompatibleCrypto,
                ErrorKind::NoCompatibleCrypto,
            ),
            (DidcommErrorKind::Unsupported, ErrorKind::Unsupported),
            (
                DidcommErrorKind::IllegalArgument,
                ErrorKind::IllegalArgument,
            ),
            (
                DidcommErrorKind::SenderNotProven,
                ErrorKind::SenderNotProven,
            ),
            (DidcommErrorKind::Expired, ErrorKind::Expired),
            (DidcommErrorKind::NotYetValid, ErrorKind::NotYetValid),
        ];

        for (didcomm, expected) in shared {
            assert_eq!(kind_of(didcomm), expected, "{didcomm:?}");
        }
    }

    #[test]
    fn a_kind_without_a_name_here_stays_invalid_state() {
        let folded = [
            DidcommErrorKind::DIDDocumentInvalid,
            DidcommErrorKind::InvalidKeyMaterial,
            DidcommErrorKind::KeyDerivationFailed,
            DidcommErrorKind::EncryptionFailed,
            DidcommErrorKind::DecryptionFailed,
            DidcommErrorKind::SignatureVerificationFailed,
            DidcommErrorKind::SignatureCreationFailed,
            DidcommErrorKind::ProtocolViolation,
            DidcommErrorKind::UnsupportedFormat,
            DidcommErrorKind::MissingRequiredField,
            DidcommErrorKind::CryptoOperationFailed,
            DidcommErrorKind::Timeout,
            DidcommErrorKind::ResourceExhausted,
        ];

        for didcomm in folded {
            assert_eq!(kind_of(didcomm), ErrorKind::InvalidState, "{didcomm:?}");
        }
    }

    #[test]
    fn the_navia_didcomm_error_stays_the_source() {
        let err = Error::from(DidcommError::msg(DidcommErrorKind::Malformed, "bad frame"));

        let via_field = err
            .source
            .downcast_ref::<DidcommError>()
            .expect("the field holds navia-didcomm's Error");
        assert_eq!(via_field.kind(), DidcommErrorKind::Malformed);

        let via_trait = std::error::Error::source(&err)
            .and_then(|source| source.downcast_ref::<DidcommError>())
            .expect("source() yields navia-didcomm's Error");
        assert_eq!(via_trait.kind(), DidcommErrorKind::Malformed);
    }

    #[test]
    fn serde_eof_is_malformed() {
        for input in ["", "   ", r#"{"a":"#] {
            let err = serde_json::from_str::<serde_json::Value>(input).unwrap_err();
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
        let err = serde_json::from_str::<serde_json::Value>("{not json").unwrap_err();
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

        let err = serde_json::from_reader::<_, serde_json::Value>(FailingReader).unwrap_err();
        assert_eq!(err.classify(), Category::Io);
        assert_eq!(Error::from(err).kind(), ErrorKind::InvalidState);
    }
}
