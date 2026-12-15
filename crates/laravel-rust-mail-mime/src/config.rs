//! The `mail_mime` configuration section for Laravel for Rust applications.

use laravel::config::{Env, Section};
use laravel_rust_mail_mime_core::{
    DEFAULT_FALLBACK_CHARSET, ParserConfig, ParserLimits, is_supported_charset,
};

/// Invalid `mail_mime` configuration setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn read_bool_env(env: &Env, key: &str) -> Option<bool> {
    let raw: String = env.get(key)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" | "" => Some(false),
        _ => None,
    }
}

fn read_throw_unsupported_charset(env: &Env) -> Option<bool> {
    read_bool_env(env, "MAIL_MIME_THROW_UNSUPPORTED_CHARSET")
}

fn read_strict_limits(env: &Env) -> Option<bool> {
    read_bool_env(env, "MAIL_MIME_STRICT_LIMITS")
}

fn default_max_input_bytes() -> usize {
    ParserLimits::default().max_input_bytes
}

fn default_max_part_depth() -> usize {
    ParserLimits::default().max_part_depth
}

fn default_max_part_count() -> usize {
    ParserLimits::default().max_part_count
}

fn default_max_header_count() -> usize {
    ParserLimits::default().max_header_count
}

fn default_max_header_size_bytes() -> usize {
    ParserLimits::default().max_header_size_bytes
}

fn default_max_decoded_part_bytes() -> usize {
    ParserLimits::default().max_decoded_part_bytes
}

fn default_max_total_decoded_bytes() -> usize {
    ParserLimits::default().max_total_decoded_bytes
}

/// Application settings for MIME email parsing and attachment storage, read from `MAIL_MIME_*`
/// environment variables.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_mail_mime::MailMimeConfig;
///
/// let _builder = Application::configure().with_config(|config, _env| {
///     config.section_mut::<MailMimeConfig>().fallback_charset = "UTF-8".to_owned();
/// });
/// ```
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct MailMimeConfig {
    /// Fallback charset for `text/plain` and `text/html` parts that omit a charset parameter
    /// (`MAIL_MIME_FALLBACK_CHARSET`, default `"ISO-8859-1"`).
    #[env("MAIL_MIME_FALLBACK_CHARSET", default = DEFAULT_FALLBACK_CHARSET.to_owned())]
    pub fallback_charset: String,

    /// Whether unsupported charsets fail with an error when reading part content
    /// (`MAIL_MIME_THROW_UNSUPPORTED_CHARSET`, default `false`).
    #[env(with = read_throw_unsupported_charset, default = false)]
    pub throw_on_unsupported_charset: bool,

    /// Whether hitting parser resource limits (nesting depth, part count, header count/size/tokens,
    /// or ambiguous duplicate structural headers) fails parsing with an error instead of returning
    /// a truncated message tree (`MAIL_MIME_STRICT_LIMITS`, default `true`).
    #[env(with = read_strict_limits, default = true)]
    pub strict_limits: bool,

    /// Maximum raw email size accepted from requests or storage (`MAIL_MIME_MAX_INPUT_BYTES`,
    /// default `64 MiB`).
    #[env("MAIL_MIME_MAX_INPUT_BYTES", default = default_max_input_bytes())]
    pub max_input_bytes: usize,

    /// Maximum multipart nesting depth (`MAIL_MIME_MAX_PART_DEPTH`, default `64`).
    #[env("MAIL_MIME_MAX_PART_DEPTH", default = default_max_part_depth())]
    pub max_part_depth: usize,

    /// Maximum total parts parsed in one message (`MAIL_MIME_MAX_PART_COUNT`, default `1000`).
    #[env("MAIL_MIME_MAX_PART_COUNT", default = default_max_part_count())]
    pub max_part_count: usize,

    /// Maximum headers parsed per part (`MAIL_MIME_MAX_HEADER_COUNT`, default `1000`).
    #[env("MAIL_MIME_MAX_HEADER_COUNT", default = default_max_header_count())]
    pub max_header_count: usize,

    /// Maximum header bytes parsed per part (`MAIL_MIME_MAX_HEADER_SIZE_BYTES`, default `1 MiB`).
    #[env("MAIL_MIME_MAX_HEADER_SIZE_BYTES", default = default_max_header_size_bytes())]
    pub max_header_size_bytes: usize,

    /// Maximum decoded bytes allowed for a single part (`MAIL_MIME_MAX_DECODED_PART_BYTES`,
    /// default `32 MiB`).
    #[env("MAIL_MIME_MAX_DECODED_PART_BYTES", default = default_max_decoded_part_bytes())]
    pub max_decoded_part_bytes: usize,

    /// Maximum cumulative decoded bytes stored across attachments of one message
    /// (`MAIL_MIME_MAX_TOTAL_DECODED_BYTES`, default `64 MiB`).
    #[env("MAIL_MIME_MAX_TOTAL_DECODED_BYTES", default = default_max_total_decoded_bytes())]
    pub max_total_decoded_bytes: usize,

    /// Optional named Laravel filesystem disk (`MAIL_MIME_DISK`; defaults to the application's
    /// default disk when `None`).
    #[env("MAIL_MIME_DISK")]
    pub disk: Option<String>,
}

impl MailMimeConfig {
    /// Validates every setting before building a parser service.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !is_supported_charset(&self.fallback_charset) {
            return Err(ConfigError::new(format!(
                "unsupported fallback_charset: {:?}",
                self.fallback_charset
            )));
        }
        if self.max_input_bytes == 0 {
            return Err(ConfigError::new("max_input_bytes must be greater than zero"));
        }
        if self.max_part_depth == 0 {
            return Err(ConfigError::new("max_part_depth must be greater than zero"));
        }
        if self.max_part_count == 0 {
            return Err(ConfigError::new("max_part_count must be greater than zero"));
        }
        if self.max_header_count == 0 {
            return Err(ConfigError::new("max_header_count must be greater than zero"));
        }
        if self.max_header_size_bytes == 0 {
            return Err(ConfigError::new(
                "max_header_size_bytes must be greater than zero",
            ));
        }
        if self.max_decoded_part_bytes == 0 {
            return Err(ConfigError::new(
                "max_decoded_part_bytes must be greater than zero",
            ));
        }
        if self.max_total_decoded_bytes == 0 {
            return Err(ConfigError::new(
                "max_total_decoded_bytes must be greater than zero",
            ));
        }
        if self.max_total_decoded_bytes < self.max_decoded_part_bytes {
            return Err(ConfigError::new(
                "max_total_decoded_bytes must be >= max_decoded_part_bytes",
            ));
        }
        if let Some(ref disk_name) = self.disk
            && disk_name.trim().is_empty()
        {
            return Err(ConfigError::new("disk name must not be empty when set"));
        }
        Ok(())
    }

    /// Converts this Laravel configuration into a core [`ParserConfig`].
    #[must_use]
    pub fn to_parser_config(&self) -> ParserConfig {
        let limits = ParserLimits::default()
            .with_max_input_bytes(self.max_input_bytes)
            .with_max_part_depth(self.max_part_depth)
            .with_max_part_count(self.max_part_count)
            .with_max_header_count(self.max_header_count)
            .with_max_header_size_bytes(self.max_header_size_bytes)
            .with_max_decoded_part_bytes(self.max_decoded_part_bytes)
            .with_max_total_decoded_bytes(self.max_total_decoded_bytes);

        ParserConfig::new()
            .with_fallback_charset(self.fallback_charset.clone())
            .with_throw_on_unsupported_charset(self.throw_on_unsupported_charset)
            .with_strict_limits(self.strict_limits)
            .with_limits(limits)
    }
}
