//! Parser configuration and resource limits for untrusted MIME input.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`di_config.php`, `HeaderBudget`),
//! BSD-2-Clause, with additional Rust bounds on input and decoded payload sizes.

/// Default fallback charset for `text/plain` and `text/html` parts that omit a charset parameter
/// (RFC 2045).
pub const DEFAULT_FALLBACK_CHARSET: &str = "ISO-8859-1";

/// Default target charset returned by text decoding helpers (`MailMimeParser::DEFAULT_CHARSET`).
pub const DEFAULT_CHARSET: &str = "UTF-8";

/// Resource limits enforced while parsing untrusted email messages and decoding part payloads.
///
/// PHP equivalent: `HeaderBudget` and `di_config.php` limit entries (`maxMimePartDepth`,
/// `maxMessagePartCount`, `maxHeaderCount`, `maxHeaderSizeBytes`, `maxMessageHeaderCount`,
/// `maxMessageHeaderSizeBytes`, `maxCommentDepth`, `maxHeaderTokenCount`,
/// `maxMessageHeaderTokenCount`), plus input and decoded-size bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserLimits {
    /// Maximum raw input size accepted when parsing from a reader or slice (default: 64 MiB).
    pub max_input_bytes: usize,
    /// Maximum MIME multipart nesting depth (default: 64; upstream PHP defaults to 256).
    pub max_part_depth: usize,
    /// Maximum total parts (MIME and UUEncoded) parsed in one message (default: 1000).
    pub max_part_count: usize,
    /// Maximum headers parsed in a single part (default: 1000).
    pub max_header_count: usize,
    /// Maximum header bytes parsed in a single part (default: 1 MiB).
    pub max_header_size_bytes: usize,
    /// Maximum headers parsed across all parts of a message (default: 50_000).
    pub max_message_header_count: usize,
    /// Maximum header bytes parsed across all parts of a message (default: 8 MiB).
    pub max_message_header_size_bytes: usize,
    /// Maximum nesting depth of RFC 5322 parenthesized comments in a header (default: 32).
    pub max_comment_depth: usize,
    /// Maximum tokens parsed from a single header value (default: 20_000).
    pub max_header_token_count: usize,
    /// Maximum tokens parsed across all headers of a message (default: 250_000).
    pub max_message_header_token_count: usize,
    /// Maximum decoded bytes produced when decoding a single part (default: 32 MiB).
    pub max_decoded_part_bytes: usize,
    /// Maximum cumulative decoded bytes tracked across a message (default: 64 MiB).
    pub max_total_decoded_bytes: usize,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_part_depth: 64,
            max_part_count: 1000,
            max_header_count: 1000,
            max_header_size_bytes: 1_048_576,
            max_message_header_count: 50_000,
            max_message_header_size_bytes: 8_388_608,
            max_comment_depth: 32,
            max_header_token_count: 20_000,
            max_message_header_token_count: 250_000,
            max_decoded_part_bytes: 32 * 1024 * 1024,
            max_total_decoded_bytes: 64 * 1024 * 1024,
        }
    }
}

impl ParserLimits {
    /// Creates limits using the default security-hardened bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`Self::max_input_bytes`].
    #[must_use]
    pub const fn with_max_input_bytes(mut self, bytes: usize) -> Self {
        self.max_input_bytes = bytes;
        self
    }

    /// Sets [`Self::max_part_depth`].
    #[must_use]
    pub const fn with_max_part_depth(mut self, depth: usize) -> Self {
        self.max_part_depth = depth;
        self
    }

    /// Sets [`Self::max_part_count`].
    #[must_use]
    pub const fn with_max_part_count(mut self, count: usize) -> Self {
        self.max_part_count = count;
        self
    }

    /// Sets [`Self::max_header_count`].
    #[must_use]
    pub const fn with_max_header_count(mut self, count: usize) -> Self {
        self.max_header_count = count;
        self
    }

    /// Sets [`Self::max_header_size_bytes`].
    #[must_use]
    pub const fn with_max_header_size_bytes(mut self, bytes: usize) -> Self {
        self.max_header_size_bytes = bytes;
        self
    }

    /// Sets [`Self::max_message_header_count`].
    #[must_use]
    pub const fn with_max_message_header_count(mut self, count: usize) -> Self {
        self.max_message_header_count = count;
        self
    }

    /// Sets [`Self::max_message_header_size_bytes`].
    #[must_use]
    pub const fn with_max_message_header_size_bytes(mut self, bytes: usize) -> Self {
        self.max_message_header_size_bytes = bytes;
        self
    }

    /// Sets [`Self::max_comment_depth`].
    #[must_use]
    pub const fn with_max_comment_depth(mut self, depth: usize) -> Self {
        self.max_comment_depth = depth;
        self
    }

    /// Sets [`Self::max_header_token_count`].
    #[must_use]
    pub const fn with_max_header_token_count(mut self, count: usize) -> Self {
        self.max_header_token_count = count;
        self
    }

    /// Sets [`Self::max_message_header_token_count`].
    #[must_use]
    pub const fn with_max_message_header_token_count(mut self, count: usize) -> Self {
        self.max_message_header_token_count = count;
        self
    }

    /// Sets [`Self::max_decoded_part_bytes`].
    #[must_use]
    pub const fn with_max_decoded_part_bytes(mut self, bytes: usize) -> Self {
        self.max_decoded_part_bytes = bytes;
        self
    }

    /// Sets [`Self::max_total_decoded_bytes`].
    #[must_use]
    pub const fn with_max_total_decoded_bytes(mut self, bytes: usize) -> Self {
        self.max_total_decoded_bytes = bytes;
        self
    }
}

/// Configuration for [`crate::MailMimeParser`].
///
/// PHP equivalent: `MailMimeParser` constructor options and `MailMimeParser::setFallbackCharset()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserConfig {
    /// Fallback charset used for `text/plain` and `text/html` parts without a declared charset
    /// (default: `"ISO-8859-1"`).
    pub fallback_charset: String,
    /// When true, decoding content from an unsupported charset returns
    /// [`crate::MailMimeError::UnsupportedCharset`] instead of falling back to lossy UTF-8.
    pub throw_on_unsupported_charset: bool,
    /// When true, hitting any parser resource budget (nesting depth, part count, header count,
    /// header size, or header token budget) fails parsing with
    /// [`crate::MailMimeError::LimitExceeded`] instead of returning a truncated tree with
    /// diagnostics. Defaults to `false` in core to match PHP, and `true` in the Laravel adapter.
    pub strict_limits: bool,
    /// Resource limits enforced during parsing and decoding.
    pub limits: ParserLimits,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            fallback_charset: DEFAULT_FALLBACK_CHARSET.to_owned(),
            throw_on_unsupported_charset: false,
            strict_limits: false,
            limits: ParserLimits::default(),
        }
    }
}

impl ParserConfig {
    /// Creates a new configuration with RFC 2045 defaults and hardened resource limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a security-strict configuration where exceeding any parser resource limit fails
    /// parsing with [`crate::MailMimeError::LimitExceeded`].
    #[must_use]
    pub fn strict() -> Self {
        Self::default().with_strict_limits(true)
    }

    /// Overrides the fallback charset for text parts that omit a `charset` parameter.
    ///
    /// PHP equivalent: `MailMimeParser::setFallbackCharset()`.
    #[must_use]
    pub fn with_fallback_charset(mut self, charset: impl Into<String>) -> Self {
        self.fallback_charset = charset.into();
        self
    }

    /// Configures whether unsupported charsets return an error when reading part content.
    #[must_use]
    pub const fn with_throw_on_unsupported_charset(mut self, enabled: bool) -> Self {
        self.throw_on_unsupported_charset = enabled;
        self
    }

    /// Configures whether parser resource limits fail parsing with an error instead of returning
    /// a truncated tree with diagnostics.
    #[must_use]
    pub const fn with_strict_limits(mut self, enabled: bool) -> Self {
        self.strict_limits = enabled;
        self
    }

    /// Replaces the parser resource limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: ParserLimits) -> Self {
        self.limits = limits;
        self
    }
}

/// Mutable counter tracking remaining message-wide header budgets during parsing.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Message\HeaderBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderBudget {
    max_tokens: usize,
    remaining_tokens: usize,
    max_headers: usize,
    remaining_headers: usize,
    max_size_bytes: usize,
    remaining_bytes: usize,
}

impl HeaderBudget {
    /// Creates a header budget from [`ParserLimits`].
    #[must_use]
    pub const fn from_limits(limits: &ParserLimits) -> Self {
        Self {
            max_tokens: limits.max_message_header_token_count,
            remaining_tokens: limits.max_message_header_token_count,
            max_headers: limits.max_message_header_count,
            remaining_headers: limits.max_message_header_count,
            max_size_bytes: limits.max_message_header_size_bytes,
            remaining_bytes: limits.max_message_header_size_bytes,
        }
    }

    /// Returns the configured maximum header byte budget.
    #[must_use]
    pub const fn max_size_bytes(&self) -> usize {
        self.max_size_bytes
    }

    /// Returns the remaining header bytes in the budget.
    #[must_use]
    pub const fn remaining_bytes(&self) -> usize {
        self.remaining_bytes
    }

    /// Consumes `count` bytes from the budget, saturating at zero.
    pub fn consume_bytes(&mut self, count: usize) {
        self.remaining_bytes = self.remaining_bytes.saturating_sub(count);
    }

    /// Returns the configured maximum token count.
    #[must_use]
    pub const fn max_token_count(&self) -> usize {
        self.max_tokens
    }

    /// Returns the remaining tokens in the budget.
    #[must_use]
    pub const fn remaining_tokens(&self) -> usize {
        self.remaining_tokens
    }

    /// Consumes `count` tokens from the budget, saturating at zero.
    pub fn consume_tokens(&mut self, count: usize) {
        self.remaining_tokens = self.remaining_tokens.saturating_sub(count);
    }

    /// Returns the configured maximum header count.
    #[must_use]
    pub const fn max_header_count(&self) -> usize {
        self.max_headers
    }

    /// Returns the remaining headers in the budget.
    #[must_use]
    pub const fn remaining_headers(&self) -> usize {
        self.remaining_headers
    }

    /// Consumes `count` headers from the budget, saturating at zero.
    pub fn consume_headers(&mut self, count: usize) {
        self.remaining_headers = self.remaining_headers.saturating_sub(count);
    }
}

/// Cumulative decoded-byte budget for reading multiple parts from a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeBudget {
    max_total_bytes: usize,
    remaining_bytes: usize,
}

impl DecodeBudget {
    /// Creates a new decode budget capped at `max_total_bytes`.
    #[must_use]
    pub const fn new(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            remaining_bytes: max_total_bytes,
        }
    }

    /// Creates a decode budget initialized from [`ParserLimits::max_total_decoded_bytes`].
    #[must_use]
    pub const fn from_limits(limits: &ParserLimits) -> Self {
        Self::new(limits.max_total_decoded_bytes)
    }

    /// Returns the total configured limit in bytes.
    #[must_use]
    pub const fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    /// Returns the remaining byte allowance.
    #[must_use]
    pub const fn remaining_bytes(&self) -> usize {
        self.remaining_bytes
    }

    /// Charges `bytes` against the budget, returning [`crate::MailMimeError::DecodedSizeExceeded`]
    /// if the cumulative total would exceed [`Self::max_total_bytes`].
    pub fn charge(&mut self, bytes: usize) -> Result<(), crate::MailMimeError> {
        if bytes > self.remaining_bytes {
            return Err(crate::MailMimeError::DecodedSizeExceeded {
                limit: self.max_total_bytes,
            });
        }
        self.remaining_bytes -= bytes;
        Ok(())
    }
}
