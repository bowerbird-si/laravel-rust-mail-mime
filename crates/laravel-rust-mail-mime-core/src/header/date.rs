//! RFC 5322 / RFC 2822 date parsing for `DateHeader` and `ReceivedHeader`.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`DateHeader`, `DatePart`),
//! BSD-2-Clause.

use std::fmt;

/// Parsed RFC 5322 date-time value with UTC timestamp and original timezone offset.
///
/// PHP equivalent: `DateHeader::getDateTime()` / `DateHeader::getDateTimeImmutable()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    /// Seconds since the Unix epoch (`1970-01-01T00:00:00Z`).
    timestamp: i64,
    /// Original timezone offset in seconds east of UTC (e.g. `+3600` for `+0100`, `-14400` for
    /// `-0400`).
    offset_seconds: i32,
}

impl DateTime {
    /// Creates a `DateTime` from a Unix timestamp (seconds) and timezone offset (seconds).
    #[must_use]
    pub const fn from_timestamp(timestamp: i64, offset_seconds: i32) -> Self {
        Self {
            timestamp,
            offset_seconds,
        }
    }

    /// Returns the Unix timestamp in seconds.
    #[must_use]
    pub const fn timestamp(&self) -> i64 {
        self.timestamp
    }

    /// Returns the original timezone offset in seconds east of UTC.
    #[must_use]
    pub const fn offset_seconds(&self) -> i32 {
        self.offset_seconds
    }

    /// Formats the instant in ISO-8601 / RFC 3339 UTC form (`YYYY-MM-DDTHH:MM:SS+00:00`),
    /// matching PHP's `DateTimeInterface::ATOM` in UTC.
    #[must_use]
    pub fn to_iso8601_utc(&self) -> String {
        let days = self.timestamp.div_euclid(86_400);
        let secs_of_day = self.timestamp.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = secs_of_day / 3600;
        let minute = (secs_of_day % 3600) / 60;
        let second = secs_of_day % 60;
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_iso8601_utc())
    }
}

/// Parses an RFC 5322 / RFC 2822 date string (with comments already removed or inline).
#[must_use]
pub fn parse_rfc5322_date(input: &str) -> Option<DateTime> {
    let cleaned = input.trim();
    if cleaned.is_empty() {
        return None;
    }

    // Strip optional leading weekday (`Tue, `).
    let rest = if let Some(comma) = cleaned.find(',') {
        let dow = cleaned[..comma].trim();
        if is_weekday(dow) {
            cleaned[comma + 1..].trim()
        } else {
            cleaned
        }
    } else {
        cleaned
    };

    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }

    let day: u32 = tokens[0].parse().ok()?;
    let month: u32 = parse_month(tokens[1])?;
    let raw_year: i32 = tokens[2].parse().ok()?;
    let year: i64 = match tokens[2].len() {
        1 | 2 => {
            if raw_year >= 70 {
                i64::from(1900 + raw_year)
            } else {
                i64::from(2000 + raw_year)
            }
        }
        3 => i64::from(1900 + raw_year),
        4 => i64::from(raw_year),
        _ => return None,
    };

    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }

    let (hour, minute, second) = parse_hms(tokens[3])?;
    let offset_seconds = if let Some(tz_token) = tokens.get(4) {
        parse_timezone(tz_token)?
    } else {
        0
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc_timestamp = local_secs.checked_sub(i64::from(offset_seconds))?;

    Some(DateTime::from_timestamp(utc_timestamp, offset_seconds))
}

fn is_weekday(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "mon"
            | "tue"
            | "wed"
            | "thu"
            | "fri"
            | "sat"
            | "sun"
            | "monday"
            | "tuesday"
            | "wednesday"
            | "thursday"
            | "friday"
            | "saturday"
            | "sunday"
    )
}

fn parse_month(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = match parts.next() {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some((h, m, sec.min(59)))
}

fn parse_timezone(tz: &str) -> Option<i32> {
    let s = tz.trim();
    let bytes = s.as_bytes();
    if bytes.len() == 5
        && (bytes[0] == b'+' || bytes[0] == b'-')
        && bytes[1..5].iter().all(u8::is_ascii_digit)
    {
        let sign = if bytes[0] == b'-' { -1 } else { 1 };
        let hours = i32::from(bytes[1] - b'0') * 10 + i32::from(bytes[2] - b'0');
        let mins = i32::from(bytes[3] - b'0') * 10 + i32::from(bytes[4] - b'0');
        if hours > 23 || mins > 59 {
            return None;
        }
        return Some(sign * (hours * 3600 + mins * 60));
    }
    match s.to_ascii_uppercase().as_str() {
        "UTC" | "UT" | "GMT" | "Z" => Some(0),
        "EDT" => Some(-4 * 3600),
        "EST" | "CDT" => Some(-5 * 3600),
        "CST" | "MDT" => Some(-6 * 3600),
        "MST" | "PDT" => Some(-7 * 3600),
        "PST" => Some(-8 * 3600),
        "CET" => Some(3600),
        "CEST" => Some(2 * 3600),
        "BST" => Some(3600),
        _ => None,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc5322_and_two_digit_years() {
        let dt = parse_rfc5322_date("Tue, 15 Dec 2026 10:30:00 +0100");
        assert_eq!(dt.map(|d| d.timestamp()), Some(1_797_327_000));
        assert_eq!(
            dt.map(|d| d.to_iso8601_utc()).as_deref(),
            Some("2026-12-15T09:30:00+00:00")
        );

        let dt99 = parse_rfc5322_date("Mon, 01 Jan 99 00:00:00 GMT");
        assert_eq!(dt99.map(|d| d.timestamp()), Some(915_148_800));
    }
}
