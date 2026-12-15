//! Error and diagnostic types for MIME parsing and message editing.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`IErrorBag`, `Error`, `ErrorBag`),
//! BSD-2-Clause.

use std::fmt;
use thiserror::Error;

/// Error returned when parsing, decoding, or mutating a MIME message fails.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MailMimeError {
    /// An underlying I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The input stream exceeded [`crate::ParserLimits::max_input_bytes`].
    #[error("input size exceeded limit of {limit} bytes")]
    InputTooLarge {
        /// Configured maximum input size in bytes.
        limit: usize,
    },

    /// Decoded content exceeded a configured decoded-size bound.
    #[error("decoded content exceeded limit of {limit} bytes")]
    DecodedSizeExceeded {
        /// Configured maximum decoded size in bytes.
        limit: usize,
    },

    /// A caller supplied an invalid RFC 5322 header name.
    #[error("invalid header name: {name:?}")]
    InvalidHeaderName {
        /// The rejected header name.
        name: String,
    },

    /// A caller supplied a header value containing unsafe CR/LF sequences.
    #[error("invalid header value for {name:?}: bare CR or LF is not allowed")]
    InvalidHeaderValue {
        /// The header name being mutated.
        name: String,
    },

    /// A caller supplied an invalid MIME type or parameter value.
    #[error("invalid MIME parameter or type: {detail}")]
    InvalidMimeValue {
        /// Human-readable validation detail.
        detail: String,
    },

    /// A charset name is unsupported and strict charset conversion was requested.
    #[error("unsupported charset: {charset}")]
    UnsupportedCharset {
        /// The unsupported charset label.
        charset: String,
    },

    /// Random boundary generation failed.
    #[error("failed to generate MIME boundary: {detail}")]
    BoundaryGeneration {
        /// Cause detail.
        detail: String,
    },

    /// A parser resource limit (nesting depth, part count, header count/size, or token budget)
    /// was exceeded while parsing in strict mode.
    #[error("parser resource limit exceeded: {detail}")]
    LimitExceeded {
        /// Description of the limit that was exceeded.
        detail: String,
    },
}

/// Severity level for non-fatal parsing diagnostics.
///
/// Mirrors PSR-3 log levels used by PHP's `ZBateson\MailMimeParser\IErrorBag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DiagnosticLevel {
    /// Debug-level diagnostic (lowest severity).
    Debug = 0,
    /// Informational diagnostic.
    Info = 1,
    /// Notice-level diagnostic (for example, an unparseable `Date` header).
    Notice = 2,
    /// Warning-level diagnostic.
    Warning = 3,
    /// Error-level diagnostic (for example, a parser resource budget was reached).
    Error = 4,
    /// Critical diagnostic.
    Critical = 5,
    /// Alert diagnostic.
    Alert = 6,
    /// Emergency diagnostic (highest severity).
    Emergency = 7,
}

impl fmt::Display for DiagnosticLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Alert => "alert",
            Self::Emergency => "emergency",
        };
        f.write_str(name)
    }
}

/// A single diagnostic entry recorded during parsing or header validation.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Error`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diagnostic {
    /// Human-readable message describing the issue.
    pub message: String,
    /// Diagnostic severity level.
    pub level: DiagnosticLevel,
    /// Context name (such as header name or part role).
    pub context: String,
}

impl Diagnostic {
    /// Creates a new diagnostic entry.
    #[must_use]
    pub fn new(message: impl Into<String>, level: DiagnosticLevel, context: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            level,
            context: context.into(),
        }
    }

    /// Returns true if this diagnostic's severity is at least `min_level`.
    ///
    /// PHP equivalent: `Error::isPsrLevelGreaterOrEqualTo()`.
    #[must_use]
    pub fn is_level_at_least(&self, min_level: DiagnosticLevel) -> bool {
        self.level >= min_level
    }
}

/// Collection of non-fatal diagnostics recorded on a header, part, or message.
///
/// PHP equivalent: `ZBateson\MailMimeParser\ErrorBag` / `IErrorBag`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorBag {
    entries: Vec<Diagnostic>,
}

impl ErrorBag {
    /// Creates an empty error bag.
    #[must_use]
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Appends a diagnostic entry.
    ///
    /// PHP equivalent: `IErrorBag::addError()`.
    pub fn push(&mut self, diagnostic: Diagnostic) {
        self.entries.push(diagnostic);
    }

    /// Appends all diagnostics from another error bag.
    pub fn extend_from(&mut self, other: &Self) {
        self.entries.extend(other.entries.iter().cloned());
    }

    /// Returns true if any diagnostic has severity `>= min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasErrors()`.
    #[must_use]
    pub fn has_errors(&self, min_level: DiagnosticLevel) -> bool {
        self.entries.iter().any(|d| d.is_level_at_least(min_level))
    }

    /// Returns all diagnostics with severity `>= min_level`.
    ///
    /// PHP equivalent: `IErrorBag::getErrors()`.
    #[must_use]
    pub fn errors(&self, min_level: DiagnosticLevel) -> Vec<&Diagnostic> {
        self.entries
            .iter()
            .filter(|d| d.is_level_at_least(min_level))
            .collect()
    }

    /// Returns all recorded diagnostics regardless of severity.
    #[must_use]
    pub fn all(&self) -> &[Diagnostic] {
        &self.entries
    }

    /// Returns true if no diagnostics have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the total number of recorded diagnostics.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}
