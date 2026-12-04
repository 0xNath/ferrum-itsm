#![forbid(unsafe_code)]

//! Email gateway for `ferrum-itsm`:
//! - Outbound SMTP over TLS (`MailSender`, `SmtpSender`, `MockMailSender`)
//! - Pure-Rust RFC 5322 / MIME parser with RFC 2047 Q/B decoding and threading
//! - Strict out-of-office / auto-reply anti-loop guard
//! - HMAC-SHA256 webhook ingestion signature verification (300s replay window)
//! - Configurable IMAP/TLS polling collector (`ImapCollector`)

pub mod imap;
pub mod ingest;
pub mod parser;
pub mod sender;

pub use imap::{ImapCollector, ImapConfig, ImapMailboxClient, MockImapClient};
pub use ingest::{
    INGEST_MAX_SKEW_SECS, IngestAuthError, sign_ingest_payload, verify_ingest_signature,
};
pub use parser::{
    AutoReplyReason, ParsedEmail, TicketRef, check_auto_reply, decode_rfc2047, extract_thread_ref,
    parse_email,
};
pub use sender::{
    MailError, MailSender, MockMailSender, OutboundEmail, SmtpConfig, SmtpSender,
    format_followup_message_id, format_ticket_message_id, format_ticket_subject,
};
