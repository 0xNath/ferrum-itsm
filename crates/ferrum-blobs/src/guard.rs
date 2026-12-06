#![forbid(unsafe_code)]

use std::cmp::Reverse;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretGuardPolicy {
    Off,
    Warn,
    #[default]
    Redact,
    Block,
}

impl SecretGuardPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "redact" => Some(Self::Redact),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Iban,
    PaymentCard,
    FrenchNir,
    ApiToken,
    PrivateKey,
    ConnectionString,
    BearerToken,
}

impl SecretKind {
    pub fn redaction_label(&self) -> &'static str {
        match self {
            Self::Iban => "[REDACTED:IBAN]",
            Self::PaymentCard => "[REDACTED:CARD]",
            Self::FrenchNir => "[REDACTED:NIR]",
            Self::ApiToken => "[REDACTED:TOKEN]",
            Self::PrivateKey => "[REDACTED:PRIVATE_KEY]",
            Self::ConnectionString => "[REDACTED:CONNECTION_STRING]",
            Self::BearerToken => "[REDACTED:BEARER_TOKEN]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: SecretKind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    pub policy: SecretGuardPolicy,
    pub findings: Vec<SecretFinding>,
    pub output: String,
    pub blocked: bool,
}

impl ScanOutcome {
    pub fn redacted_count(&self) -> usize {
        if self.policy == SecretGuardPolicy::Redact {
            self.findings.len()
        } else {
            0
        }
    }
}

/// 100% zero-egress, pure-Rust sensitive-data scanner and redactor.
#[derive(Debug, Clone)]
pub struct SecretGuard {
    policy: SecretGuardPolicy,
}

impl Default for SecretGuard {
    fn default() -> Self {
        Self::new(SecretGuardPolicy::Redact)
    }
}

impl SecretGuard {
    pub fn new(policy: SecretGuardPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> SecretGuardPolicy {
        self.policy
    }

    /// Scans `input` and applies the configured policy using single-pass byte-offset
    /// preservation so overlapping detections never mangle the text.
    pub fn scan(&self, input: &str) -> ScanOutcome {
        if self.policy == SecretGuardPolicy::Off || input.is_empty() {
            return ScanOutcome {
                policy: self.policy,
                findings: Vec::new(),
                output: input.to_string(),
                blocked: false,
            };
        }

        let mut raw = Vec::new();
        detect_private_keys(input, &mut raw);
        detect_connection_strings(input, &mut raw);
        detect_bearer_tokens(input, &mut raw);
        detect_api_tokens(input, &mut raw);
        detect_ibans(input, &mut raw);
        detect_french_nir(input, &mut raw);
        detect_payment_cards(input, &mut raw);

        // Sort by earliest start; on equal start, prefer the longer match (e.g. PEM block).
        raw.sort_by_key(|f| (f.start, Reverse(f.end - f.start)));

        let mut findings: Vec<SecretFinding> = Vec::with_capacity(raw.len());
        for f in raw {
            if f.end > input.len() || f.start >= f.end {
                continue;
            }
            if let Some(last) = findings.last_mut()
                && f.start < last.end
            {
                if f.end > last.end {
                    last.end = f.end;
                    if f.kind == SecretKind::PrivateKey {
                        last.kind = SecretKind::PrivateKey;
                    }
                }
                continue;
            }
            findings.push(f);
        }

        match self.policy {
            SecretGuardPolicy::Off => unreachable!(),
            SecretGuardPolicy::Warn => ScanOutcome {
                policy: self.policy,
                findings,
                output: input.to_string(),
                blocked: false,
            },
            SecretGuardPolicy::Block => {
                let blocked = !findings.is_empty();
                ScanOutcome {
                    policy: self.policy,
                    findings,
                    output: input.to_string(),
                    blocked,
                }
            }
            SecretGuardPolicy::Redact => {
                if findings.is_empty() {
                    return ScanOutcome {
                        policy: self.policy,
                        findings,
                        output: input.to_string(),
                        blocked: false,
                    };
                }
                let mut out = String::with_capacity(input.len());
                let mut pos = 0usize;
                for f in &findings {
                    out.push_str(&input[pos..f.start]);
                    out.push_str(f.kind.redaction_label());
                    pos = f.end;
                }
                out.push_str(&input[pos..]);
                ScanOutcome {
                    policy: self.policy,
                    findings,
                    output: out,
                    blocked: false,
                }
            }
        }
    }
}

/// Returns `true` if an attachment should be scanned as UTF-8 text by `SecretGuard`.
pub fn is_scannable_text(filename: &str, content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct.starts_with("text/")
        || matches!(
            ct.as_str(),
            "application/json"
                | "application/xml"
                | "application/toml"
                | "application/x-yaml"
                | "application/yaml"
                | "message/rfc822"
        )
    {
        return true;
    }

    let lower = filename.trim().to_ascii_lowercase();
    if lower == ".env" || lower.ends_with("/.env") {
        return true;
    }
    if let Some((_, ext)) = lower.rsplit_once('.') {
        return matches!(
            ext,
            "txt"
                | "log"
                | "json"
                | "toml"
                | "env"
                | "eml"
                | "csv"
                | "md"
                | "yaml"
                | "yml"
                | "xml"
                | "ini"
                | "conf"
                | "cfg"
                | "sh"
                | "sql"
        );
    }
    false
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn is_word_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || !(bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_')
}

// --- 1. PEM Private Keys ---

fn detect_private_keys(input: &str, out: &mut Vec<SecretFinding>) {
    let mut offset = 0usize;
    while let Some(rel) = input[offset..].find("-----BEGIN ") {
        let start = offset + rel;
        let after_begin = start + "-----BEGIN ".len();
        let Some(header_end_rel) = input[after_begin..].find("-----") else {
            break;
        };
        let label = &input[after_begin..after_begin + header_end_rel];
        if label.contains("PRIVATE KEY") && label.len() <= 40 && !label.contains('\n') {
            let search_from = after_begin + header_end_rel + 5;
            let end_marker = format!("-----END {label}-----");
            let end = if let Some(end_rel) = input[search_from..].find(&end_marker) {
                search_from + end_rel + end_marker.len()
            } else {
                input.len()
            };
            out.push(SecretFinding {
                kind: SecretKind::PrivateKey,
                start,
                end,
            });
            offset = end;
        } else {
            offset = after_begin;
        }
    }
}

// --- 2. Connection Strings with Embedded Credentials ---

fn detect_connection_strings(input: &str, out: &mut Vec<SecretFinding>) {
    const SCHEMES: &[&str] = &[
        "postgresql://",
        "postgres://",
        "mysql://",
        "mariadb://",
        "mongodb+srv://",
        "mongodb://",
        "rediss://",
        "redis://",
        "amqps://",
        "amqp://",
    ];
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();

    for scheme in SCHEMES {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(scheme) {
            let start = search + rel;
            let after_scheme = start + scheme.len();
            if !is_word_boundary_before(bytes, start) {
                search = after_scheme;
                continue;
            }
            let mut end = after_scheme;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b';')
            {
                end += 1;
            }
            let authority_and_rest = &input[after_scheme..end];
            if let Some(at_pos) = authority_and_rest.find('@') {
                let userinfo = &authority_and_rest[..at_pos];
                if let Some((_user, pass)) = userinfo.split_once(':')
                    && !pass.is_empty()
                {
                    out.push(SecretFinding {
                        kind: SecretKind::ConnectionString,
                        start,
                        end,
                    });
                }
            }
            search = end.max(after_scheme);
        }
    }
}

// --- 3. Bearer Tokens ---

fn detect_bearer_tokens(input: &str, out: &mut Vec<SecretFinding>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i + 7 < bytes.len() {
        if is_word_boundary_before(bytes, i) && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            let mut tok_start = i + 7;
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            let mut end = tok_start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || matches!(bytes[end], b'.' | b'_' | b'-' | b'~' | b'+' | b'/' | b'='))
            {
                end += 1;
            }
            if end - tok_start >= 20 {
                out.push(SecretFinding {
                    kind: SecretKind::BearerToken,
                    start: i,
                    end,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

// --- 4. API Tokens ---

fn detect_api_tokens(input: &str, out: &mut Vec<SecretFinding>) {
    let bytes = input.as_bytes();
    let prefixes: &[(&[u8], usize, bool)] = &[
        (b"github_pat_", 20, true),
        (b"ghp_", 20, false),
        (b"gho_", 20, false),
        (b"ghu_", 20, false),
        (b"ghs_", 20, false),
        (b"ghr_", 20, false),
        (b"glpat-", 16, true),
        (b"xoxb-", 16, true),
        (b"xoxp-", 16, true),
        (b"xoxa-", 16, true),
        (b"xoxr-", 16, true),
        (b"xoxs-", 16, true),
        (b"sk-", 20, true),
    ];

    let mut i = 0usize;
    while i < bytes.len() {
        if !is_word_boundary_before(bytes, i) {
            i += 1;
            continue;
        }

        // AWS Access Key ID: AKIA + 16 uppercase alphanumeric chars.
        if i + 20 <= bytes.len()
            && &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && is_word_boundary_after(bytes, i + 20)
        {
            out.push(SecretFinding {
                kind: SecretKind::ApiToken,
                start: i,
                end: i + 20,
            });
            i += 20;
            continue;
        }

        let mut matched = false;
        for &(prefix, min_tail, allow_dash_underscore) in prefixes {
            if bytes[i..].starts_with(prefix) {
                let mut end = i + prefix.len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || (allow_dash_underscore && matches!(bytes[end], b'-' | b'_')))
                {
                    end += 1;
                }
                if end - (i + prefix.len()) >= min_tail {
                    out.push(SecretFinding {
                        kind: SecretKind::ApiToken,
                        start: i,
                        end,
                    });
                    i = end;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            i += 1;
        }
    }
}

// --- 5. IBAN (ISO 13616 mod-97, check digits 02..=98) ---

fn expected_iban_len(country: [u8; 2]) -> Option<usize> {
    match &country {
        b"NO" => Some(15),
        b"BE" => Some(16),
        b"DK" | b"FI" | b"NL" => Some(18),
        b"AT" | b"EE" | b"LU" => Some(20),
        b"CH" | b"LI" => Some(21),
        b"DE" | b"GB" | b"IE" => Some(22),
        b"ES" | b"CZ" | b"SE" | b"SK" => Some(24),
        b"PT" => Some(25),
        b"FR" | b"IT" | b"MC" => Some(27),
        b"PL" | b"GR" => Some(28),
        _ => None,
    }
}

fn iban_mod97_valid(compact_upper: &[u8]) -> bool {
    if compact_upper.len() < 15 || compact_upper.len() > 34 {
        return false;
    }
    if !compact_upper[0].is_ascii_uppercase() || !compact_upper[1].is_ascii_uppercase() {
        return false;
    }
    if !compact_upper[2].is_ascii_digit() || !compact_upper[3].is_ascii_digit() {
        return false;
    }
    let check = (compact_upper[2] - b'0') * 10 + (compact_upper[3] - b'0');
    if !(2..=98).contains(&check) {
        return false;
    }
    if let Some(expected) = expected_iban_len([compact_upper[0], compact_upper[1]])
        && compact_upper.len() != expected
    {
        return false;
    }

    let mut rem: u32 = 0;
    for &b in compact_upper[4..].iter().chain(&compact_upper[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn detect_ibans(input: &str, out: &mut Vec<SecretFinding>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i + 15 <= bytes.len() {
        if is_word_boundary_before(bytes, i)
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1].is_ascii_alphabetic()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            let mut compact = Vec::with_capacity(34);
            let mut j = i;
            let mut last_was_sep = false;
            let mut best_end: Option<usize> = None;
            let country = [
                bytes[i].to_ascii_uppercase(),
                bytes[i + 1].to_ascii_uppercase(),
            ];
            let max_len = expected_iban_len(country).unwrap_or(34);

            while j < bytes.len() && compact.len() < max_len {
                let b = bytes[j];
                if b.is_ascii_alphanumeric() {
                    compact.push(b.to_ascii_uppercase());
                    j += 1;
                    let last_alnum_end = j;
                    last_was_sep = false;
                    if (15..=34).contains(&compact.len())
                        && is_word_boundary_after(bytes, last_alnum_end)
                        && iban_mod97_valid(&compact)
                    {
                        best_end = Some(last_alnum_end);
                        if expected_iban_len(country).is_some() {
                            break;
                        }
                    }
                } else if matches!(b, b' ' | b'-') && !last_was_sep && compact.len() >= 4 {
                    last_was_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }

            if let Some(end) = best_end {
                out.push(SecretFinding {
                    kind: SecretKind::Iban,
                    start: i,
                    end,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

// --- 6. French NIR (15 chars + mod-97 key, including Corsican 2A / 2B) ---

fn french_nir_valid(compact: &[u8]) -> bool {
    if compact.len() != 15 {
        return false;
    }
    // Sex: 1 or 2
    if !matches!(compact[0], b'1' | b'2') {
        return false;
    }
    // Year: 2 digits
    if !compact[1].is_ascii_digit() || !compact[2].is_ascii_digit() {
        return false;
    }
    // Month: 01..=12 or INSEE special 20, 30..=42, 50..=99
    if !compact[3].is_ascii_digit() || !compact[4].is_ascii_digit() {
        return false;
    }
    let month = (compact[3] - b'0') * 10 + (compact[4] - b'0');
    if !((1..=12).contains(&month) || month == 20 || (30..=42).contains(&month) || month >= 50) {
        return false;
    }
    // Department: 01..=95, 97, 98, 99, or 2A / 2B
    let (d1, d2) = (
        compact[5].to_ascii_uppercase(),
        compact[6].to_ascii_uppercase(),
    );
    let dept_num: u64 = if d1 == b'2' && d2 == b'A' {
        19
    } else if d1 == b'2' && d2 == b'B' {
        18
    } else if d1.is_ascii_digit() && d2.is_ascii_digit() {
        let d = u64::from((d1 - b'0') * 10 + (d2 - b'0'));
        if d == 0 || d == 96 {
            return false;
        }
        d
    } else {
        return false;
    };

    // Commune (3 digits) + Order (3 digits) + Key (2 digits)
    if !compact[7..15].iter().all(u8::is_ascii_digit) {
        return false;
    }

    let key = u64::from((compact[13] - b'0') * 10 + (compact[14] - b'0'));
    if !(1..=97).contains(&key) {
        return false;
    }

    // Build 13-digit numeric value: [sex][yy][mm][dept_num][commune][order]
    let mut num: u64 = u64::from(compact[0] - b'0');
    for &b in &compact[1..5] {
        num = num * 10 + u64::from(b - b'0');
    }
    num = num * 100 + dept_num;
    for &b in &compact[7..13] {
        num = num * 10 + u64::from(b - b'0');
    }

    let expected_key = 97 - (num % 97);
    key == expected_key
}

fn detect_french_nir(input: &str, out: &mut Vec<SecretFinding>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i + 15 <= bytes.len() {
        if is_word_boundary_before(bytes, i) && matches!(bytes[i], b'1' | b'2') {
            let mut compact = Vec::with_capacity(15);
            let mut j = i;
            let mut last_end = i;
            let mut last_was_sep = false;

            while j < bytes.len() && compact.len() < 15 {
                let b = bytes[j];
                if b.is_ascii_digit()
                    || (compact.len() == 6
                        && compact[5] == b'2'
                        && matches!(b.to_ascii_uppercase(), b'A' | b'B'))
                {
                    compact.push(b.to_ascii_uppercase());
                    j += 1;
                    last_end = j;
                    last_was_sep = false;
                } else if matches!(b, b' ' | b'-') && !last_was_sep && !compact.is_empty() {
                    last_was_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }

            if compact.len() == 15
                && is_word_boundary_after(bytes, last_end)
                && french_nir_valid(&compact)
            {
                out.push(SecretFinding {
                    kind: SecretKind::FrenchNir,
                    start: i,
                    end: last_end,
                });
                i = last_end;
                continue;
            }
        }
        i += 1;
    }
}

// --- 7. Payment Cards (IIN/BIN + length + Luhn) ---

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn valid_card_iin_and_length(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let p1 = digits[0] - b'0';
    let p2 = p1 * 10 + (digits[1] - b'0');
    let p3 = u16::from(p2) * 10 + u16::from(digits[2] - b'0');
    let p4 = p3 * 10 + u16::from(digits[3] - b'0');

    // Visa: 4, lengths 13, 16, 19
    if p1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51-55 or 2221-2720, length 16
    if len == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // American Express: 34 or 37, length 15
    if len == 15 && (p2 == 34 || p2 == 37) {
        return true;
    }
    // Discover: 6011, 644-649, 65, lengths 16 or 19
    if matches!(len, 16 | 19) && (p4 == 6011 || (644..=649).contains(&p3) || p2 == 65) {
        return true;
    }
    // JCB: 3528-3589, lengths 16..=19
    if (16..=19).contains(&len) && (3528..=3589).contains(&p4) {
        return true;
    }
    // Diners Club: 300-305, 36, 38-39, lengths 14..=16
    if (14..=16).contains(&len) && ((300..=305).contains(&p3) || p2 == 36 || p2 == 38 || p2 == 39) {
        return true;
    }
    // UnionPay: 62, lengths 16..=19
    if (16..=19).contains(&len) && p2 == 62 {
        return true;
    }
    false
}

fn detect_payment_cards(input: &str, out: &mut Vec<SecretFinding>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i + 13 <= bytes.len() {
        if is_word_boundary_before(bytes, i) && bytes[i].is_ascii_digit() {
            // Avoid matching inside hyphenated tokens like UUIDs or ticket IDs preceded by '-'.
            if i > 0 && bytes[i - 1] == b'-' {
                i += 1;
                continue;
            }
            let mut digits = Vec::with_capacity(20);
            let mut j = i;
            let mut last_digit_end = i;
            let mut last_was_sep = false;
            let mut sep_count = 0usize;

            while j < bytes.len() && digits.len() <= 19 {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digits.push(b);
                    j += 1;
                    last_digit_end = j;
                    last_was_sep = false;
                } else if matches!(b, b' ' | b'-') && !last_was_sep && !digits.is_empty() {
                    last_was_sep = true;
                    sep_count += 1;
                    j += 1;
                } else {
                    break;
                }
            }

            // Reject if immediately followed by hyphen+alnum (e.g. UUID) or word char.
            let followed_by_hyphen_word = last_digit_end + 1 < bytes.len()
                && bytes[last_digit_end] == b'-'
                && bytes[last_digit_end + 1].is_ascii_alphanumeric();

            // Reject 14-digit French SIRET formatted as "3 3 3 5" or bare 14-digit numbers
            // starting with Diners prefixes unless grouped like a card or >= 15 digits.
            let likely_siret = digits.len() == 14 && (sep_count == 0 || sep_count == 3);

            if !followed_by_hyphen_word
                && !likely_siret
                && is_word_boundary_after(bytes, last_digit_end)
                && valid_card_iin_and_length(&digits)
                && luhn_valid(&digits)
            {
                out.push(SecretFinding {
                    kind: SecretKind::PaymentCard,
                    start: i,
                    end: last_digit_end,
                });
                i = last_digit_end;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_valid_ibans_in_various_formats() {
        let guard = SecretGuard::new(SecretGuardPolicy::Redact);
        let text = "Pay FR76 3000 6000 0112 3456 7890 189 or de89-3704-0044-0532-0130-00 today.";
        let res = guard.scan(text);
        assert_eq!(res.findings.len(), 2);
        assert!(res.findings.iter().all(|f| f.kind == SecretKind::Iban));
        assert_eq!(res.output, "Pay [REDACTED:IBAN] or [REDACTED:IBAN] today.");

        // Invalid check digits (00, 01, 99) or bad mod-97 must NOT match.
        let bad = "FR0030006000011234567890189 FR0130006000011234567890189 FR9930006000011234567890189 FR7630006000011234567890188";
        assert!(guard.scan(bad).findings.is_empty());
    }

    #[test]
    fn detects_payment_cards_and_rejects_false_positives() {
        let guard = SecretGuard::new(SecretGuardPolicy::Redact);
        // Synthetic test card numbers (Visa 4532..., Amex 3782...).
        let text = "Visa 4532-0151-1283-0366 and Amex 3782 822463 10005.";
        let res = guard.scan(text);
        assert_eq!(res.findings.len(), 2);
        assert!(
            res.findings
                .iter()
                .all(|f| f.kind == SecretKind::PaymentCard)
        );
        assert_eq!(res.output, "Visa [REDACTED:CARD] and Amex [REDACTED:CARD].");

        // False positives: Unix timestamps, YYYYMMDDHHMMSS, French SIRET, ticket IDs, invalid Luhn.
        let benign = "ts=1735689600000 dt=20261204064512 siret=36252187900034 ticket=#4532015112830367 badluhn=4532015112830367";
        let res_benign = guard.scan(benign);
        assert!(
            res_benign.findings.is_empty(),
            "unexpected false positives: {:?}",
            res_benign.findings
        );
    }

    #[test]
    fn detects_french_nir_including_corsica_2a_and_2b() {
        let guard = SecretGuard::new(SecretGuardPolicy::Redact);
        // Standard NIR: 1 85 05 78 006 084 -> 1850578006084 % 97 = 61 -> key = 97 - 61 = 36
        // Corsica 2A: 2 76 03 2A 123 456 -> 2760319123456 % 97 = 95 -> key = 97 - 95 = 02
        // Corsica 2B: 1 90 11 2B 001 002 -> 1901118001002 % 97 = 16 -> key = 97 - 16 = 81
        let key_std = 97 - (1_850_578_006_084u64 % 97);
        let key_2a = 97 - (2_760_319_123_456u64 % 97);
        let key_2b = 97 - (1_901_118_001_002u64 % 97);

        let text = format!(
            "NIR1: 1 85 05 78 006 084 {key_std:02}, CorseA: 2 76 03 2A 123 456 {key_2a:02}, CorseB: 190112b001002{key_2b:02}"
        );
        let res = guard.scan(&text);
        assert_eq!(res.findings.len(), 3, "findings: {:?}", res.findings);
        assert!(res.findings.iter().all(|f| f.kind == SecretKind::FrenchNir));
        assert_eq!(
            res.output,
            "NIR1: [REDACTED:NIR], CorseA: [REDACTED:NIR], CorseB: [REDACTED:NIR]"
        );

        // Wrong mod-97 key must not match.
        let bad_nir = format!("1 85 05 78 006 084 {:02}", (key_std % 97) + 1);
        assert!(guard.scan(&bad_nir).findings.is_empty());
    }

    #[test]
    fn detects_tokens_keys_connection_strings_and_bearer() {
        let guard = SecretGuard::new(SecretGuardPolicy::Redact);
        let text = concat!(
            "ghp_1234567890abcdef1234567890abcdef1234 ",
            "glpat-abcdef1234567890abcd ",
            "AKIAIOSFODNN7EXAMPLE ",
            "postgres://ferrum:s3cr3tPass@db.internal:5432/itsm ",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        );
        let res = guard.scan(text);
        assert_eq!(res.findings.len(), 6, "findings: {:?}", res.findings);
        assert!(!res.output.contains("s3cr3tPass"));
        assert!(!res.output.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!res.output.contains("MIIEowIBAAKCAQEA"));
        assert!(!res.output.contains("eyJhbGci"));
        assert!(res.output.contains("[REDACTED:TOKEN]"));
        assert!(res.output.contains("[REDACTED:CONNECTION_STRING]"));
        assert!(res.output.contains("[REDACTED:BEARER_TOKEN]"));
        assert!(res.output.contains("[REDACTED:PRIVATE_KEY]"));

        // Connection string without password must NOT be redacted.
        let no_pass = "postgres://db.internal:5432/itsm";
        assert!(guard.scan(no_pass).findings.is_empty());
    }

    #[test]
    fn respects_off_warn_redact_and_block_policies() {
        let secret = "token ghp_1234567890abcdef1234567890abcdef1234";

        let off = SecretGuard::new(SecretGuardPolicy::Off).scan(secret);
        assert!(off.findings.is_empty());
        assert_eq!(off.output, secret);
        assert!(!off.blocked);

        let warn = SecretGuard::new(SecretGuardPolicy::Warn).scan(secret);
        assert_eq!(warn.findings.len(), 1);
        assert_eq!(warn.output, secret);
        assert!(!warn.blocked);
        assert_eq!(warn.redacted_count(), 0);

        let redact = SecretGuard::new(SecretGuardPolicy::Redact).scan(secret);
        assert_eq!(redact.findings.len(), 1);
        assert_eq!(redact.output, "token [REDACTED:TOKEN]");
        assert!(!redact.blocked);
        assert_eq!(redact.redacted_count(), 1);

        let block = SecretGuard::new(SecretGuardPolicy::Block).scan(secret);
        assert_eq!(block.findings.len(), 1);
        assert!(block.blocked);
    }

    #[test]
    fn scannable_text_classification() {
        assert!(is_scannable_text("app.log", "application/octet-stream"));
        assert!(is_scannable_text(".env", "application/octet-stream"));
        assert!(is_scannable_text("dump.json", "application/json"));
        assert!(is_scannable_text("mail.eml", "message/rfc822"));
        assert!(is_scannable_text("export.csv", "text/csv; charset=utf-8"));
        assert!(!is_scannable_text("screenshot.png", "image/png"));
        assert!(!is_scannable_text("archive.zip", "application/zip"));
    }
}
