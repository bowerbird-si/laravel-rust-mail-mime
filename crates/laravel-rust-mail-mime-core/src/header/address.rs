//! RFC 5322 address list and address group parsing (`AddressHeader`).
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`AddressHeader`, `AddressPart`,
//! `AddressGroupPart`, `AddressBaseConsumerService`), BSD-2-Clause.

use crate::header::encoded_word::decode_encoded_words;

/// A single parsed email mailbox (`name` + `email`).
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\Part\AddressPart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// Decoded display name (empty string if none was present).
    pub name: String,
    /// Email address (angle brackets stripped).
    pub email: String,
}

impl Address {
    /// Creates a new address.
    #[must_use]
    pub fn new(name: impl Into<String>, email: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            email: email.into(),
        }
    }

    /// Formats the decoded address representation (`Name <email>` or `email`).
    #[must_use]
    pub fn decoded_display(&self) -> String {
        if self.name.is_empty() {
            self.email.clone()
        } else {
            format!("{} <{}>", self.name, self.email)
        }
    }
}

/// A parsed RFC 5322 named address group (`GroupName: a@example.com, b@example.test;`).
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\Part\AddressGroupPart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressGroup {
    /// Decoded group display name.
    pub name: String,
    /// Addresses contained in this group.
    pub addresses: Vec<Address>,
}

impl AddressGroup {
    /// Returns the address at `index`, if present.
    ///
    /// PHP equivalent: `AddressGroupPart::getAddress()`.
    #[must_use]
    pub fn address(&self, index: usize) -> Option<&Address> {
        self.addresses.get(index)
    }

    /// Formats the decoded group representation (`Name: addr1, addr2;`).
    #[must_use]
    pub fn decoded_display(&self) -> String {
        let inner: Vec<String> = self.addresses.iter().map(Address::decoded_display).collect();
        format!("{}: {};", self.name, inner.join(", "))
    }
}

/// Parsed representation of an [`AddressHeader`](crate::Header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddressHeader {
    /// Top-level items in source order (for `value()` and `decoded_value()`).
    pub items: Vec<AddressItem>,
    /// Flattened list of all addresses (including those inside groups).
    pub addresses: Vec<Address>,
    /// Named address groups found in the header.
    pub groups: Vec<AddressGroup>,
}

/// Top-level element of an address header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressItem {
    /// Standalone mailbox address.
    Address(Address),
    /// Named group of mailbox addresses.
    Group(AddressGroup),
}

impl ParsedAddressHeader {
    /// Returns the value of the first parsed part (email for an address, name for a group).
    #[must_use]
    pub fn first_value(&self) -> Option<&str> {
        match self.items.first()? {
            AddressItem::Address(a) => Some(a.email.as_str()),
            AddressItem::Group(g) => Some(g.name.as_str()),
        }
    }

    /// Returns the first email address (including inside groups), if any.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.addresses.first().map(|a| a.email.as_str())
    }

    /// Returns the first address's display name (may be `Some("")`), or `None` if there are no
    /// addresses.
    #[must_use]
    pub fn person_name(&self) -> Option<&str> {
        self.addresses.first().map(|a| a.name.as_str())
    }

    /// Returns true if any address matches `email` case-insensitively.
    #[must_use]
    pub fn has_address(&self, email: &str) -> bool {
        self.addresses.iter().any(|a| a.email.eq_ignore_ascii_case(email))
    }

    /// Returns the reconstructed decoded header value matching `AddressHeader::getDecodedValue()`.
    #[must_use]
    pub fn decoded_value(&self) -> String {
        let parts: Vec<String> = self
            .items
            .iter()
            .map(|item| match item {
                AddressItem::Address(a) => a.decoded_display(),
                AddressItem::Group(g) => g.decoded_display(),
            })
            .collect();
        parts.join(", ")
    }
}

/// Parses an RFC 5322 address list (comments already stripped into `comments` by the caller).
#[must_use]
pub fn parse_address_list(uncommented: &str) -> ParsedAddressHeader {
    let mut items = Vec::new();
    let mut addresses = Vec::new();
    let mut groups = Vec::new();

    let bytes = uncommented.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Skip leading whitespace and stray commas/semicolons.
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',' || bytes[i] == b';') {
            i += 1;
        }
        if i >= len {
            break;
        }

        // Scan to next top-level `,` or `:` (outside quotes and angle brackets).
        let start = i;
        let mut in_quotes = false;
        let mut escaped = false;
        let mut in_angle = false;
        let mut found_colon = None;
        let mut found_comma = None;

        while i < len {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if in_quotes {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => in_quotes = true,
                b'<' => in_angle = true,
                b'>' => in_angle = false,
                b':' if !in_angle => {
                    found_colon = Some(i);
                    break;
                }
                b',' if !in_angle => {
                    found_comma = Some(i);
                    break;
                }
                _ => {}
            }
            i += 1;
        }

        if let Some(colon_pos) = found_colon {
            let group_name = clean_display_name(&uncommented[start..colon_pos]);
            let mut j = colon_pos + 1;
            let mut g_in_quotes = false;
            let mut g_escaped = false;
            while j < len {
                let b = bytes[j];
                if g_escaped {
                    g_escaped = false;
                    j += 1;
                    continue;
                }
                if g_in_quotes {
                    if b == b'\\' {
                        g_escaped = true;
                    } else if b == b'"' {
                        g_in_quotes = false;
                    }
                    j += 1;
                    continue;
                }
                if b == b'"' {
                    g_in_quotes = true;
                } else if b == b';' {
                    break;
                }
                j += 1;
            }

            let group_body = &uncommented[colon_pos + 1..j];
            let group_addrs = parse_plain_address_segment_list(group_body);
            addresses.extend(group_addrs.iter().cloned());
            let group = AddressGroup {
                name: group_name,
                addresses: group_addrs,
            };
            groups.push(group.clone());
            items.push(AddressItem::Group(group));
            i = if j < len && bytes[j] == b';' { j + 1 } else { j };
        } else {
            let end = found_comma.unwrap_or(len);
            if let Some(addr) = parse_single_address(&uncommented[start..end]) {
                addresses.push(addr.clone());
                items.push(AddressItem::Address(addr));
            }
            i = if found_comma.is_some() { end + 1 } else { end };
        }
    }

    ParsedAddressHeader {
        items,
        addresses,
        groups,
    }
}

fn parse_plain_address_segment_list(segment: &str) -> Vec<Address> {
    let mut out = Vec::new();
    let bytes = segment.as_bytes();
    let len = bytes.len();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_angle = false;

    while i <= len {
        if i == len || (!in_quotes && !in_angle && bytes[i] == b',') {
            if let Some(addr) = parse_single_address(&segment[start..i]) {
                out.push(addr);
            }
            start = i + 1;
            i += 1;
            continue;
        }
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else {
            match b {
                b'"' => in_quotes = true,
                b'<' => in_angle = true,
                b'>' => in_angle = false,
                _ => {}
            }
        }
        i += 1;
    }

    out
}

fn parse_single_address(raw: &str) -> Option<Address> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Find `<...>` outside double quotes.
    let bytes = trimmed.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut lt_pos = None;
    let mut gt_pos = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'<' if lt_pos.is_none() => lt_pos = Some(idx),
            b'>' if lt_pos.is_some() => {
                gt_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }

    if let (Some(lt), Some(gt)) = (lt_pos, gt_pos) {
        let name = clean_display_name(&trimmed[..lt]);
        let email = strip_ws(&trimmed[lt + 1..gt]);
        if email.is_empty() && name.is_empty() {
            return None;
        }
        return Some(Address { name, email });
    }

    // Bare address (`alice@example.com`).
    let email = strip_ws(trimmed);
    if email.is_empty() {
        return None;
    }
    Some(Address {
        name: String::new(),
        email,
    })
}

fn clean_display_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let unquoted = unquote_and_unescape(trimmed);
    let decoded = decode_encoded_words(&unquoted);
    collapse_spaces(&decoded)
}

fn unquote_and_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
            }
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn collapse_spaces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}
