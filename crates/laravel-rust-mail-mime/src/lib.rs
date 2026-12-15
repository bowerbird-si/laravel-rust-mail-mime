//! Rust port of zbateson/mail-mime-parser: streaming MIME email parser and message editor.
//!
//! Upstream: <https://github.com/zbateson/mail-mime-parser>
//!
//! ```
//! assert_eq!(laravel_rust_mail_mime::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_mail_mime::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
