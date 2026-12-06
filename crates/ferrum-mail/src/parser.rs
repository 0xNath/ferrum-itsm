#![forbid(unsafe_code)]

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use uuid::Uuid;

use crate::sender::MailError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEmail {
    pub from_address: String,
    pub from_name: Option<String>,
    pub to: Vec<String>,
    pub subject: String,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub return_path: Option<String>,
    pub auto_submitted: Option<String>,
    pub x_auto_response_suppress: Option<String>,
    pub precedence: Option<String>,
    pub body: String,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketRef {
    Uuid(Uuid),
    Number(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoReplyReason {
    AutoSubmitted(String),
    AutoResponseSuppress(String),
    Precedence(String),
    EmptyReturnPath,
    SubjectPattern(&'static str),
}

impl std::fmt::Display for AutoReplyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AutoSubmitted(v) => write!(f, "Auto-Submitted: {v}"),
            Self::AutoResponseSuppress(v) => write!(f, "X-Auto-Response-Suppress: {v}"),
            Self::Precedence(v) => write!(f, "Precedence: {v}"),
            Self::EmptyReturnPath => write!(f, "empty Return-Path <>"),
            Self::SubjectPattern(p) => write!(f, "OOO subject pattern '{p}'"),
        }
    }
}

/// Parses a raw RFC 5322 / MIME email message into structured headers and decoded text body.
pub fn parse_email(raw: &[u8]) -> Result<ParsedEmail, MailError> {
    let text = String::from_utf8_lossy(raw);
    let normalized = text.replace("\r\n", "\n");
    let (header_block, body_raw) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => (normalized.as_str(), ""),
    };

    let headers = parse_headers(header_block);
    let raw_from = headers.get("from").cloned().unwrap_or_default();
    let (from_name, from_address) = parse_address(&decode_rfc2047(&raw_from));
    if from_address.is_empty() {
        return Err(MailError::Parse("missing From address".into()));
    }

    let to = headers
        .get("to")
        .map(|v| {
            v.split(',')
                .map(|part| parse_address(&decode_rfc2047(part)).1)
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let subject = headers
        .get("subject")
        .map(|s| decode_rfc2047(s).trim().to_string())
        .unwrap_or_default();

    let message_id = headers.get("message-id").map(|s| s.trim().to_string());
    let in_reply_to = headers.get("in-reply-to").map(|s| s.trim().to_string());
    let references = headers
        .get("references")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    let content_type = headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("text/plain; charset=utf-8");
    let transfer_encoding = headers
        .get("content-transfer-encoding")
        .map(String::as_str)
        .unwrap_or("7bit");

    let body = extract_body(content_type, transfer_encoding, body_raw);

    Ok(ParsedEmail {
        from_address,
        from_name,
        to,
        subject,
        message_id,
        in_reply_to,
        references,
        return_path: headers.get("return-path").map(|s| s.trim().to_string()),
        auto_submitted: headers.get("auto-submitted").map(|s| s.trim().to_string()),
        x_auto_response_suppress: headers
            .get("x-auto-response-suppress")
            .map(|s| s.trim().to_string()),
        precedence: headers.get("precedence").map(|s| s.trim().to_string()),
        body: body.trim().to_string(),
        headers,
    })
}

/// Checks RFC 3834 / Exchange / bounce headers and OOO subject patterns to prevent mail loops.
pub fn check_auto_reply(email: &ParsedEmail) -> Option<AutoReplyReason> {
    if let Some(val) = &email.auto_submitted {
        let lower = val.trim().to_ascii_lowercase();
        if !lower.is_empty() && lower != "no" {
            return Some(AutoReplyReason::AutoSubmitted(val.clone()));
        }
    }
    if let Some(val) = &email.x_auto_response_suppress
        && !val.trim().is_empty()
    {
        return Some(AutoReplyReason::AutoResponseSuppress(val.clone()));
    }
    if let Some(val) = &email.precedence {
        let lower = val.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "bulk" | "junk" | "auto_reply" | "list") {
            return Some(AutoReplyReason::Precedence(val.clone()));
        }
    }
    if let Some(rp) = &email.return_path
        && rp.trim() == "<>"
    {
        return Some(AutoReplyReason::EmptyReturnPath);
    }

    let subj_lower = email.subject.to_ascii_lowercase();
    const OOO_PATTERNS: &[&str] = &[
        "out of office",
        "automatic reply",
        "auto-reply",
        "auto reply",
        "autoreply",
        "absence du bureau",
        "réponse automatique",
        "reponse automatique",
        "abwesenheitsnotiz",
        "automatische antwort",
        "undeliverable:",
        "mail delivery failed",
        "delivery status notification",
    ];
    for pattern in OOO_PATTERNS {
        if subj_lower.contains(pattern) {
            return Some(AutoReplyReason::SubjectPattern(pattern));
        }
    }
    None
}

/// Extracts a ticket reference from `In-Reply-To`, `References`, or `[#number]` in `Subject`.
pub fn extract_thread_ref(email: &ParsedEmail) -> Option<TicketRef> {
    for candidate in email.in_reply_to.iter().chain(email.references.iter()) {
        if let Some(uuid) = extract_ticket_uuid_from_msgid(candidate) {
            return Some(TicketRef::Uuid(uuid));
        }
    }
    if let Some(num) = extract_ticket_number_from_subject(&email.subject) {
        return Some(TicketRef::Number(num));
    }
    None
}

fn extract_ticket_uuid_from_msgid(msgid: &str) -> Option<Uuid> {
    let lower = msgid.to_ascii_lowercase();
    let idx = lower.find("ticket-")?;
    let rest = &lower[idx + "ticket-".len()..];
    if rest.len() >= 36 {
        Uuid::parse_str(&rest[..36]).ok()
    } else {
        None
    }
}

fn extract_ticket_number_from_subject(subject: &str) -> Option<i64> {
    let bytes = subject.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'#' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 2 && j < bytes.len() && bytes[j] == b']' {
                return subject[i + 2..j].parse::<i64>().ok();
            }
        }
        i += 1;
    }
    None
}

fn parse_headers(block: &str) -> HashMap<String, String> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in block.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else if !line.is_empty() {
            unfolded.push(line.to_string());
        }
    }
    let mut map = HashMap::new();
    for line in unfolded {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            map.entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push(' ');
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }
    map
}

fn parse_address(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.rfind('>'))
        && lt < gt
    {
        let name = trimmed[..lt].trim().trim_matches('"').trim();
        let addr = trimmed[lt + 1..gt].trim().to_ascii_lowercase();
        let opt_name = if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        };
        return (opt_name, addr);
    }
    if trimmed.contains('@') {
        (None, trimmed.to_ascii_lowercase())
    } else {
        (None, String::new())
    }
}

/// Decodes RFC 2047 encoded words (`=?charset?Q?...?=` and `=?charset?B?...?=`).
pub fn decode_rfc2047(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        let after_start = &rest[start + 2..];
        let Some(q1) = after_start.find('?') else {
            out.push_str(rest);
            return out;
        };
        let after_charset = &after_start[q1 + 1..];
        let Some(q2) = after_charset.find('?') else {
            out.push_str(rest);
            return out;
        };
        let encoding = &after_charset[..q2];
        let after_enc = &after_charset[q2 + 1..];
        let Some(end) = after_enc.find("?=") else {
            out.push_str(rest);
            return out;
        };
        let encoded = &after_enc[..end];

        // RFC 2047 §6.2: whitespace between adjacent encoded-words is ignored.
        if !(out.ends_with('\u{0}') || (prefix.chars().all(char::is_whitespace) && !out.is_empty()))
        {
            out.push_str(prefix);
        }

        let decoded_bytes = match encoding.to_ascii_uppercase().as_str() {
            "B" => B64.decode(encoded.as_bytes()).ok(),
            "Q" => Some(decode_q_encoding(encoded)),
            _ => None,
        };
        if let Some(bytes) = decoded_bytes {
            out.push_str(&String::from_utf8_lossy(&bytes));
        } else {
            out.push_str(&rest[start..start + 2 + q1 + 1 + q2 + 1 + end + 2]);
        }
        rest = &after_enc[end + 2..];
    }
    out.push_str(rest);
    out
}

fn parse_hex_byte(bytes: &[u8], idx: usize) -> Option<u8> {
    let slice = bytes.get(idx..idx + 2)?;
    let hex = std::str::from_utf8(slice).ok()?;
    u8::from_str_radix(hex, 16).ok()
}

fn decode_q_encoding(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' => {
                if let Some(v) = parse_hex_byte(bytes, i + 1) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'=');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if let Some(v) = parse_hex_byte(bytes, i + 1) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_transfer(encoding: &str, body: &str) -> String {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            B64.decode(compact.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_else(|_| body.to_string())
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_string(),
    }
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn extract_body(content_type: &str, transfer_encoding: &str, raw_body: &str) -> String {
    let ct_lower = content_type.to_ascii_lowercase();
    if ct_lower.starts_with("multipart/")
        && let Some(boundary) = extract_boundary(content_type)
    {
        let delim = format!("--{boundary}");
        let mut plain_text: Option<String> = None;
        let mut html_fallback: Option<String> = None;

        for part in raw_body.split(&delim).skip(1) {
            let part = part.trim_start_matches('\n');
            if part.starts_with("--") {
                break;
            }
            let (ph, pb) = match part.split_once("\n\n") {
                Some((h, b)) => (h, b),
                None => continue,
            };
            let pheaders = parse_headers(ph);
            let pct = pheaders
                .get("content-type")
                .map(String::as_str)
                .unwrap_or("text/plain");
            let pte = pheaders
                .get("content-transfer-encoding")
                .map(String::as_str)
                .unwrap_or("7bit");
            let pct_lower = pct.to_ascii_lowercase();
            if pct_lower.starts_with("multipart/") {
                let nested = extract_body(pct, pte, pb);
                if !nested.trim().is_empty() && plain_text.is_none() {
                    plain_text = Some(nested);
                }
            } else if pct_lower.starts_with("text/plain") && plain_text.is_none() {
                plain_text = Some(decode_transfer(pte, pb.trim_end_matches('\n')));
            } else if pct_lower.starts_with("text/html") && html_fallback.is_none() {
                html_fallback = Some(strip_html_tags(&decode_transfer(
                    pte,
                    pb.trim_end_matches('\n'),
                )));
            }
        }
        return plain_text.or(html_fallback).unwrap_or_default();
    }

    let decoded = decode_transfer(transfer_encoding, raw_body);
    if ct_lower.starts_with("text/html") {
        strip_html_tags(&decoded)
    } else {
        decoded
    }
}

fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multipart_and_rfc2047_headers_with_threading() {
        let tid = Uuid::new_v4();
        let raw = format!(
            "From: =?UTF-8?Q?Ren=C3=A9_Dupont?= <rene@example.org>\r\n\
             To: support@ferrum.local\r\n\
             Subject: =?UTF-8?B?UmU6IFsjNDJdIFZQTiBwYW5uZSDDqWNyYW4=?=\r\n\
             Message-ID: <reply-1@example.org>\r\n\
             In-Reply-To: <ticket-{tid}@ferrum.local>\r\n\
             Content-Type: multipart/alternative; boundary=\"b1\"\r\n\
             \r\n\
             --b1\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\
             \r\n\
             Bonjour =C3=A9quipe, le VPN est revenu.\r\n\
             --b1\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             \r\n\
             <p>Bonjour</p>\r\n\
             --b1--\r\n"
        );

        let parsed = parse_email(raw.as_bytes()).unwrap();
        assert_eq!(parsed.from_address, "rene@example.org");
        assert_eq!(parsed.from_name.as_deref(), Some("René Dupont"));
        assert_eq!(parsed.subject, "Re: [#42] VPN panne écran");
        assert_eq!(parsed.body, "Bonjour équipe, le VPN est revenu.");
        assert!(check_auto_reply(&parsed).is_none());
        assert_eq!(extract_thread_ref(&parsed), Some(TicketRef::Uuid(tid)));
    }

    #[test]
    fn extracts_subject_number_when_no_in_reply_to() {
        let raw = b"From: alice@example.org\r\nSubject: Re: [#107] Printer jam\r\n\r\nStill stuck.";
        let parsed = parse_email(raw).unwrap();
        assert_eq!(extract_thread_ref(&parsed), Some(TicketRef::Number(107)));
    }

    #[test]
    fn anti_loop_guard_blocks_all_ooo_and_auto_replies() {
        let cases = [
            "From: a@b.c\r\nAuto-Submitted: auto-replied\r\nSubject: Hi\r\n\r\nAway",
            "From: a@b.c\r\nX-Auto-Response-Suppress: OOF\r\nSubject: Hi\r\n\r\nAway",
            "From: a@b.c\r\nPrecedence: bulk\r\nSubject: Digest\r\n\r\nNews",
            "From: mailer-daemon@b.c\r\nReturn-Path: <>\r\nSubject: Bounce\r\n\r\nFailed",
            "From: a@b.c\r\nSubject: Automatic reply: [#12] VPN\r\n\r\nOn vacation",
            "From: a@b.c\r\nSubject: Absence du bureau\r\n\r\nEn congés",
        ];
        for raw in cases {
            let parsed = parse_email(raw.as_bytes()).unwrap();
            assert!(
                check_auto_reply(&parsed).is_some(),
                "expected auto-reply detection for: {raw}"
            );
        }

        // Auto-Submitted: no is explicitly human-originated per RFC 3834.
        let human = parse_email(
            b"From: a@b.c\r\nAuto-Submitted: no\r\nSubject: Help\r\n\r\nPlease assist.",
        )
        .unwrap();
        assert!(check_auto_reply(&human).is_none());
    }
}
