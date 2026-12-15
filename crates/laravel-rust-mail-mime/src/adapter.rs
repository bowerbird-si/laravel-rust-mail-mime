//! Laravel for Rust service for parsing incoming mail from HTTP requests or storage disks and
//! storing extracted MIME parts on a storage disk.

use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt::Write as _;

use http_body_util::{BodyExt as _, LengthLimitError};
use laravel::axum::body::Body;
use laravel::http::Request;
use laravel::storage::{self, Disk, TooLarge};
use laravel_rust_mail_mime_core::{
    DecodeBudget, MAX_FILENAME_BYTES, MailMimeError, MailMimeParser, Message, Part, sanitize_filename,
};

use crate::config::{ConfigError, MailMimeConfig};
use crate::error::AdapterError;

/// Metadata for a MIME part written to a Laravel storage [`Disk`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredPart {
    /// Full disk-relative storage key written (for example
    /// `"inbound/<random-batch-id>/report.pdf"`).
    pub path: String,
    /// Sanitised display filename associated with the stored object.
    pub filename: String,
    /// Lowercased MIME content type of the stored part.
    pub content_type: String,
    /// Number of bytes written to storage.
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

    /// Resolves the configured Laravel storage [`Disk`] (`MAIL_MIME_DISK`, or the application's
    /// default disk when unset).
    ///
    /// Must be called within an active Laravel application context.
    pub fn configured_disk(&self) -> Result<Disk, AdapterError> {
        let disk = match self.config.disk.as_deref() {
            Some(name) => storage::disk(name),
            None => storage::default_disk(),
        };
        disk.map_err(|err| AdapterError::Storage(err.to_string()))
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
    ///
    /// Checks object metadata size via [`Disk::size`] before reading so oversized objects on
    /// read-through disks with promotion enabled are rejected before any fallback copy occurs.
    pub async fn parse_stored_file(&self, disk: &Disk, path: &str) -> Result<Message, AdapterError> {
        let clean_path = validate_relative_path(path, false)?;
        let limit = self.config.max_input_bytes;
        let declared_size = disk
            .size(&clean_path)
            .await
            .map_err(|err| map_storage_read_error(err, limit))?;
        if declared_size > limit as u64 {
            return Err(AdapterError::PayloadTooLarge { limit });
        }
        let bytes = disk
            .get_with_limit(&clean_path, limit as u64)
            .await
            .map_err(|err| map_storage_read_error(err, limit))?;
        Ok(self.parser.parse_bytes(&bytes)?)
    }

    /// Parses a stored email file from the configured disk (`MAIL_MIME_DISK` or application
    /// default).
    pub async fn parse_from_configured_disk(&self, path: &str) -> Result<Message, AdapterError> {
        let disk = self.configured_disk()?;
        self.parse_stored_file(&disk, path).await
    }

    /// Extracts a single MIME [`Part`] and writes its bytes onto `disk` under `directory`.
    ///
    /// - Enforces [`MailMimeConfig::max_decoded_part_bytes`] even if `part` was parsed with looser
    ///   core limits.
    /// - For multipart parts (such as attached `multipart/*` containers), exports the complete
    ///   serialized MIME entity rather than an empty/preamble-only body.
    /// - Uses `filename_override` (sanitised) when provided, otherwise falls back to the part's
    ///   sanitised [`Part::filename`], and finally `"part.bin"`.
    /// - If the target key already exists on `disk`, deduplicates the stored key (`name-2.ext`,
    ///   ...) so existing files are never silently overwritten.
    pub async fn store_part(
        &self,
        part: &Part,
        disk: &Disk,
        directory: &str,
        filename_override: Option<&str>,
    ) -> Result<StoredPart, AdapterError> {
        let dir = validate_relative_path(directory, true)?;
        let display_name = filename_override
            .and_then(sanitize_filename)
            .or_else(|| part.filename())
            .unwrap_or_else(|| "part.bin".to_owned());
        let bytes = extract_part_storage_bytes(part, self.config.max_decoded_part_bytes)?;
        let size_bytes = bytes.len();

        let (stored_name, full_path) = allocate_non_existing_path(disk, &dir, &display_name).await?;
        disk.put(&full_path, bytes)
            .await
            .map_err(|err| AdapterError::Storage(err.to_string()))?;

        Ok(StoredPart {
            path: full_path,
            filename: stored_name,
            content_type: part.content_type(),
            size_bytes,
        })
    }

    /// Stores a single MIME [`Part`] on the configured disk (`MAIL_MIME_DISK` or application
    /// default).
    pub async fn store_part_to_configured_disk(
        &self,
        part: &Part,
        directory: &str,
        filename_override: Option<&str>,
    ) -> Result<StoredPart, AdapterError> {
        let disk = self.configured_disk()?;
        self.store_part(part, &disk, directory, filename_override).await
    }

    /// Extracts and writes every attachment part of `message` onto `disk` under a fresh
    /// CSPRNG per-message namespace beneath `directory` (`<directory>/<batch-id>/<filename>`).
    ///
    /// Security and atomicity guarantees:
    /// - Decodes and validates **every** attachment against both
    ///   [`MailMimeConfig::max_decoded_part_bytes`] and cumulative
    ///   [`MailMimeConfig::max_total_decoded_bytes`] **before** writing any file to `disk` (no
    ///   partial writes on size overflow).
    /// - Attached multipart containers export their complete serialized MIME entity instead of
    ///   silently writing zero bytes.
    /// - Every call writes into a fresh 128-bit random batch subdirectory so concurrent or
    ///   repeated messages stored into a shared `directory` never overwrite one another's files,
    ///   while [`StoredPart::filename`] retains the sanitised display name (deduplicated within
    ///   the message).
    /// - If a storage write fails mid-batch, any files already written in this call are deleted
    ///   on a best-effort basis before returning the error.
    pub async fn store_attachments(
        &self,
        message: &Message,
        disk: &Disk,
        directory: &str,
    ) -> Result<Vec<StoredPart>, AdapterError> {
        let dir = validate_relative_path(directory, true)?;
        let max_total = self.config.max_total_decoded_bytes;
        let max_part = self.config.max_decoded_part_bytes;
        let mut budget = DecodeBudget::new(max_total);
        let mut used_names: HashSet<String> = HashSet::new();

        // Phase 1: Decode and validate all attachments before touching storage.
        let mut staged: Vec<(String, String, Vec<u8>)> = Vec::new();
        for (idx, part) in message.all_attachment_parts().into_iter().enumerate() {
            let remaining = budget.remaining_bytes();
            let effective_cap = remaining.min(max_part);
            let bytes = extract_part_storage_bytes(part, effective_cap).map_err(|err| match err {
                AdapterError::Core(MailMimeError::DecodedSizeExceeded { .. }) if remaining < max_part => {
                    AdapterError::Core(MailMimeError::DecodedSizeExceeded { limit: max_total })
                }
                other => other,
            })?;
            budget.charge(bytes.len())?;

            let base_name = part
                .filename()
                .unwrap_or_else(|| format!("attachment-{}.bin", idx + 1));
            let unique_name = deduplicate_filename(&base_name, &mut used_names);
            staged.push((unique_name, part.content_type(), bytes));
        }

        if staged.is_empty() {
            return Ok(Vec::new());
        }

        // Phase 2: Write into a fresh CSPRNG batch namespace with best-effort rollback on error.
        let batch_id = generate_batch_id()?;
        let batch_dir = join_disk_path(&dir, &batch_id);
        let mut stored: Vec<StoredPart> = Vec::with_capacity(staged.len());

        for (unique_name, content_type, bytes) in staged {
            let full_path = join_disk_path(&batch_dir, &unique_name);
            let size_bytes = bytes.len();
            if let Err(err) = disk.put(&full_path, bytes).await {
                for prev in &stored {
                    let _ = disk.delete(&prev.path).await;
                }
                return Err(AdapterError::Storage(err.to_string()));
            }
            stored.push(StoredPart {
                path: full_path,
                filename: unique_name,
                content_type,
                size_bytes,
            });
        }

        Ok(stored)
    }

    /// Stores all attachments of `message` on the configured disk (`MAIL_MIME_DISK` or
    /// application default).
    pub async fn store_attachments_to_configured_disk(
        &self,
        message: &Message,
        directory: &str,
    ) -> Result<Vec<StoredPart>, AdapterError> {
        let disk = self.configured_disk()?;
        self.store_attachments(message, &disk, directory).await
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

fn extract_part_storage_bytes(part: &Part, max_bytes: usize) -> Result<Vec<u8>, AdapterError> {
    if part.is_multipart() {
        let entity = part.to_mime_bytes()?;
        if entity.len() > max_bytes {
            return Err(AdapterError::Core(MailMimeError::DecodedSizeExceeded {
                limit: max_bytes,
            }));
        }
        return Ok(entity);
    }
    Ok(part.binary_content_with_limit(max_bytes)?.unwrap_or_default())
}

fn generate_batch_id() -> Result<String, AdapterError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| {
        AdapterError::Core(MailMimeError::BoundaryGeneration {
            detail: err.to_string(),
        })
    })?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

async fn allocate_non_existing_path(
    disk: &Disk,
    dir: &str,
    base: &str,
) -> Result<(String, String), AdapterError> {
    let initial_path = join_disk_path(dir, base);
    if !disk
        .exists(&initial_path)
        .await
        .map_err(|err| AdapterError::Storage(err.to_string()))?
    {
        return Ok((base.to_owned(), initial_path));
    }

    for counter in 2usize..=1000 {
        let candidate = suffixed_filename(base, &format!("-{counter}"));
        let full_path = join_disk_path(dir, &candidate);
        if !disk
            .exists(&full_path)
            .await
            .map_err(|err| AdapterError::Storage(err.to_string()))?
        {
            return Ok((candidate, full_path));
        }
    }

    let nonce = generate_batch_id()?;
    let candidate = suffixed_filename(base, &format!("-{}", &nonce[..12]));
    let full_path = join_disk_path(dir, &candidate);
    Ok((candidate, full_path))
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

fn suffixed_filename(base: &str, suffix: &str) -> String {
    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (base, None),
    };
    let ext_total = ext.map_or(0, |e| e.len() + 1);
    let max_stem = MAX_FILENAME_BYTES.saturating_sub(suffix.len() + ext_total);
    let mut end = stem.len().min(max_stem);
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    let trimmed_stem = &stem[..end];
    match ext {
        Some(e) => format!("{trimmed_stem}{suffix}.{e}"),
        None => format!("{trimmed_stem}{suffix}"),
    }
}

fn deduplicate_filename(base: &str, used: &mut HashSet<String>) -> String {
    let lower = base.to_ascii_lowercase();
    if used.insert(lower) {
        return base.to_owned();
    }

    let mut counter = 2usize;
    loop {
        let candidate = suffixed_filename(base, &format!("-{counter}"));
        let key = candidate.to_ascii_lowercase();
        if used.insert(key) {
            return candidate;
        }
        counter += 1;
    }
}
