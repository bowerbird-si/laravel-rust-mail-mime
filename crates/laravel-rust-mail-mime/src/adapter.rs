//! Laravel for Rust service for parsing incoming mail from HTTP requests or storage disks and
//! storing extracted MIME parts on a storage disk.

use std::collections::HashSet;
use std::error::Error as StdError;

use http_body_util::{BodyExt as _, LengthLimitError};
use laravel::axum::body::Body;
use laravel::http::Request;
use laravel::storage::{Disk, TooLarge};
use laravel_rust_mail_mime_core::{MailMimeError, MailMimeParser, Message, Part, sanitize_filename};

use crate::config::{ConfigError, MailMimeConfig};
use crate::error::AdapterError;

/// Metadata for a MIME part written to a Laravel storage [`Disk`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredPart {
    /// Full disk-relative path written (for example `"inbound/123/report.pdf"`).
    pub path: String,
    /// Sanitised filename used for the stored object.
    pub filename: String,
    /// Lowercased MIME content type of the stored part.
    pub content_type: String,
    /// Number of decoded bytes written to storage.
    pub size_bytes: usize,
}

/// Laravel service wrapping [`MailMimeParser`] with bounded request and storage helpers.
#[derive(Debug, Clone)]
pub struct MailMimeService {
    config: MailMimeConfig,
    parser: MailMimeParser,
}

impl MailMimeService {
    /// Creates a new service from `config` after validating all limits and charset settings.
    pub fn new(config: MailMimeConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let parser = MailMimeParser::with_config(config.to_parser_config());
        Ok(Self { config, parser })
    }

    /// Returns the active [`MailMimeConfig`].
    #[must_use]
    pub const fn config(&self) -> &MailMimeConfig {
        &self.config
    }

    /// Returns the underlying framework-free [`MailMimeParser`].
    #[must_use]
    pub const fn parser(&self) -> &MailMimeParser {
        &self.parser
    }

    /// Parses a raw MIME email from a byte slice.
    pub fn parse_bytes(&self, bytes: &[u8]) -> Result<Message, AdapterError> {
        Ok(self.parser.parse_bytes(bytes)?)
    }

    /// Parses a raw MIME email from a UTF-8 string.
    pub fn parse_str(&self, raw: &str) -> Result<Message, AdapterError> {
        Ok(self.parser.parse_str(raw)?)
    }

    /// Reads an incoming Laravel HTTP [`Request`] body incrementally up to
    /// [`MailMimeConfig::max_input_bytes`] and parses it as a MIME [`Message`].
    pub async fn parse_request(&self, request: Request) -> Result<Message, AdapterError> {
        let limit = self.config.max_input_bytes;
        let bytes = read_bounded_body(request.into_http().into_body(), limit).await?;
        Ok(self.parser.parse_bytes(&bytes)?)
    }

    /// Reads a stored email file from `disk` at `path` (bounded by
    /// [`MailMimeConfig::max_input_bytes`]) and parses it as a MIME [`Message`].
    pub async fn parse_stored_file(&self, disk: &Disk, path: &str) -> Result<Message, AdapterError> {
        let clean_path = validate_relative_path(path, false)?;
        let limit = self.config.max_input_bytes;
        let bytes = disk
            .get_with_limit(&clean_path, limit as u64)
            .await
            .map_err(|err| map_storage_read_error(err, limit))?;
        Ok(self.parser.parse_bytes(&bytes)?)
    }

    /// Decodes a single MIME [`Part`] and writes its binary bytes onto `disk` under `directory`.
    ///
    /// Uses `filename_override` (sanitised) when provided, otherwise falls back to the part's
    /// sanitised [`Part::filename`], and finally `"part.bin"`.
    pub async fn store_part(
        &self,
        part: &Part,
        disk: &Disk,
        directory: &str,
        filename_override: Option<&str>,
    ) -> Result<StoredPart, AdapterError> {
        let dir = validate_relative_path(directory, true)?;
        let filename = filename_override
            .and_then(sanitize_filename)
            .or_else(|| part.filename())
            .unwrap_or_else(|| "part.bin".to_owned());
        let bytes = part.binary_content()?.unwrap_or_default();
        let full_path = join_disk_path(&dir, &filename);
        disk.put(&full_path, bytes.clone())
            .await
            .map_err(|err| AdapterError::Storage(err.to_string()))?;

        Ok(StoredPart {
            path: full_path,
            filename,
            content_type: part.content_type(),
            size_bytes: bytes.len(),
        })
    }

    /// Decodes and writes every attachment part of `message` onto `disk` under `directory`.
    ///
    /// Sanitises every filename, deduplicates colliding names (`report.pdf`, `report-2.pdf`, ...),
    /// and enforces [`MailMimeConfig::max_total_decoded_bytes`] cumulatively before writing each
    /// part.
    pub async fn store_attachments(
        &self,
        message: &Message,
        disk: &Disk,
        directory: &str,
    ) -> Result<Vec<StoredPart>, AdapterError> {
        let dir = validate_relative_path(directory, true)?;
        let max_total = self.config.max_total_decoded_bytes;
        let mut cumulative: usize = 0;
        let mut used_names: HashSet<String> = HashSet::new();
        let mut stored = Vec::new();

        for (idx, part) in message.all_attachment_parts().into_iter().enumerate() {
            let bytes = part.binary_content()?.unwrap_or_default();
            cumulative = cumulative.saturating_add(bytes.len());
            if cumulative > max_total {
                return Err(AdapterError::Core(MailMimeError::DecodedSizeExceeded {
                    limit: max_total,
                }));
            }

            let base_name = part
                .filename()
                .unwrap_or_else(|| format!("attachment-{}.bin", idx + 1));
            let unique_name = deduplicate_filename(&base_name, &mut used_names);
            let full_path = join_disk_path(&dir, &unique_name);

            disk.put(&full_path, bytes.clone())
                .await
                .map_err(|err| AdapterError::Storage(err.to_string()))?;

            stored.push(StoredPart {
                path: full_path,
                filename: unique_name,
                content_type: part.content_type(),
                size_bytes: bytes.len(),
            });
        }

        Ok(stored)
    }
}

/// Parses an incoming Laravel [`Request`] body using default [`MailMimeConfig`].
pub async fn parse_request(request: Request) -> Result<Message, AdapterError> {
    let service = MailMimeService::new(MailMimeConfig::default())?;
    service.parse_request(request).await
}

/// Parses a stored email file from `disk` at `path` using default [`MailMimeConfig`].
pub async fn parse_stored_file(disk: &Disk, path: &str) -> Result<Message, AdapterError> {
    let service = MailMimeService::new(MailMimeConfig::default())?;
    service.parse_stored_file(disk, path).await
}

/// Stores a single MIME [`Part`] on `disk` under `directory` using default [`MailMimeConfig`].
pub async fn store_part(
    part: &Part,
    disk: &Disk,
    directory: &str,
    filename_override: Option<&str>,
) -> Result<StoredPart, AdapterError> {
    let service = MailMimeService::new(MailMimeConfig::default())?;
    service.store_part(part, disk, directory, filename_override).await
}

/// Stores all attachments of `message` on `disk` under `directory` using default
/// [`MailMimeConfig`].
pub async fn store_attachments(
    message: &Message,
    disk: &Disk,
    directory: &str,
) -> Result<Vec<StoredPart>, AdapterError> {
    let service = MailMimeService::new(MailMimeConfig::default())?;
    service.store_attachments(message, disk, directory).await
}

async fn read_bounded_body(mut body: Body, cap: usize) -> Result<Vec<u8>, AdapterError> {
    let mut payload = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| {
            let mut source: Option<&(dyn StdError + 'static)> = Some(&err);
            while let Some(cur) = source {
                if cur.is::<LengthLimitError>() {
                    return AdapterError::PayloadTooLarge { limit: cap };
                }
                source = cur.source();
            }
            AdapterError::RequestBody(err.to_string())
        })?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > cap.saturating_sub(payload.len()) {
            return Err(AdapterError::PayloadTooLarge { limit: cap });
        }
        payload.extend_from_slice(&data);
    }
    Ok(payload)
}

fn map_storage_read_error(err: laravel::Error, limit: usize) -> AdapterError {
    if err.downcast_ref::<TooLarge>().is_some() {
        return AdapterError::PayloadTooLarge { limit };
    }
    AdapterError::Storage(err.to_string())
}

fn validate_relative_path(raw: &str, allow_empty: bool) -> Result<String, AdapterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(AdapterError::InvalidStoragePath { path: raw.to_owned() });
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(AdapterError::InvalidStoragePath { path: raw.to_owned() });
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(AdapterError::InvalidStoragePath { path: raw.to_owned() });
        }
        parts.push(seg);
    }
    if parts.is_empty() && !allow_empty {
        return Err(AdapterError::InvalidStoragePath { path: raw.to_owned() });
    }
    Ok(parts.join("/"))
}

fn join_disk_path(dir: &str, filename: &str) -> String {
    if dir.is_empty() {
        filename.to_owned()
    } else {
        format!("{dir}/{filename}")
    }
}

fn deduplicate_filename(base: &str, used: &mut HashSet<String>) -> String {
    let lower = base.to_ascii_lowercase();
    if used.insert(lower) {
        return base.to_owned();
    }

    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (base, None),
    };

    let mut counter = 2usize;
    loop {
        let candidate = match ext {
            Some(e) => format!("{stem}-{counter}.{e}"),
            None => format!("{stem}-{counter}"),
        };
        let key = candidate.to_ascii_lowercase();
        if used.insert(key) {
            return candidate;
        }
        counter += 1;
    }
}
