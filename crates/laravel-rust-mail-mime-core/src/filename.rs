//! Attachment filename sanitisation.
//!
//! Strips path separators, traversal segments, NUL bytes, and ASCII control characters from
//! untrusted `Content-Disposition` / `Content-Type` / UUEncode filenames.

/// Maximum length in bytes of a sanitised filename.
pub const MAX_FILENAME_BYTES: usize = 255;

/// Sanitises an untrusted attachment filename into a safe single path component.
///
/// - Removes NUL bytes (`\0`) and ASCII control characters (`0x00..=0x1F`, `0x7F`).
/// - Splits on both Unix (`/`) and Windows (`\`) path separators and keeps only the final
///   non-empty component.
/// - Strips Windows drive-letter prefixes (e.g. `C:foo.txt` -> `foo.txt`), surrounding whitespace,
///   and leading dots (preventing hidden dotfiles like `.htaccess`).
/// - Rejects empty strings, `.`, and `..` by returning `None`.
/// - Truncates to [`MAX_FILENAME_BYTES`] on a valid UTF-8 character boundary.
#[must_use]
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let stripped: String = raw
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            cp >= 0x20 && cp != 0x7F
        })
        .collect();

    // Take the final non-empty segment across both `/` and `\` separators.
    let mut candidate = stripped
        .split(['/', '\\'])
        .rfind(|seg| !seg.trim().is_empty())?
        .trim();

    // Strip any leading Windows drive-letter prefix like `C:` or `C:file.txt`.
    if candidate.len() >= 2
        && candidate.as_bytes()[0].is_ascii_alphabetic()
        && candidate.as_bytes()[1] == b':'
    {
        candidate = &candidate[2..];
    }

    // Iteratively strip leading whitespace and dots so alternating patterns like `" . .htaccess"`
    // cannot leave a leading dot behind.
    candidate = strip_leading_dots_and_ws(candidate);

    if candidate.is_empty() || candidate == "." || candidate == ".." {
        return None;
    }

    let truncated = truncate_utf8(candidate, MAX_FILENAME_BYTES);
    let final_name = strip_leading_dots_and_ws(truncated);
    if final_name.is_empty() || final_name == "." || final_name == ".." || final_name.starts_with('.') {
        return None;
    }
    Some(final_name.to_owned())
}

fn strip_leading_dots_and_ws(mut s: &str) -> &str {
    loop {
        let next = s.trim().trim_start_matches('.');
        if next == s {
            return next;
        }
        s = next;
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_normal_unicode_filenames() {
        assert_eq!(
            sanitize_filename("café-2026.pdf").as_deref(),
            Some("café-2026.pdf")
        );
        assert_eq!(
            sanitize_filename("quarterly report.pdf").as_deref(),
            Some("quarterly report.pdf")
        );
    }

    #[test]
    fn strips_path_traversal_and_separators() {
        assert_eq!(sanitize_filename("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(
            sanitize_filename(r"C:\Users\alice\secret.txt").as_deref(),
            Some("secret.txt")
        );
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("."), None);
        assert_eq!(sanitize_filename("///"), None);
    }

    #[test]
    fn strips_nul_and_control_characters() {
        assert_eq!(
            sanitize_filename("report\0.pdf\r\n").as_deref(),
            Some("report.pdf")
        );
        assert_eq!(sanitize_filename("\x00\x01\x1f\x7f"), None);
    }
}
