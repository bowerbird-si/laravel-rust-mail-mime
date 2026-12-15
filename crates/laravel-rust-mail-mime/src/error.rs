//! Error types returned by the Laravel for Rust adapter.

use laravel_rust_mail_mime_core::MailMimeError;
use thiserror::Error;

use crate::config::ConfigError;

/// Error returned when parsing incoming mail from HTTP requests or storage, or when saving parts
/// to a Laravel storage disk.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AdapterError {
    /// Core MIME parsing, decoding, or mutation error.
    #[error(transparent)]
    Core(#[from] MailMimeError),

    /// Invalid `mail_mime` configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Failed while reading the incoming HTTP request body.
    #[error("failed to read request body: {0}")]
    RequestBody(String),

    /// The incoming HTTP request body or stored email exceeded `max_input_bytes`.
    #[error("incoming mail exceeded limit of {limit} bytes")]
    PayloadTooLarge {
        /// Configured maximum input size in bytes.
        limit: usize,
    },

    /// A caller supplied an unsafe or empty storage path or directory prefix.
    #[error("invalid storage path: {path:?}")]
    InvalidStoragePath {
        /// The rejected storage path.
        path: String,
    },

    /// The Laravel storage disk operation failed.
    #[error("storage error: {0}")]
    Storage(String),
}
