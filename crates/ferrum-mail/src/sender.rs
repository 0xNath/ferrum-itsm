#![forbid(unsafe_code)]

use std::time::Duration;

use async_trait::async_trait;
use lettre::message::header::{InReplyTo, MessageId, References};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Default network I/O timeout for outbound SMTP delivery.
pub const DEFAULT_SMTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum MailError {
    #[error("mail configuration error: {0}")]
    Config(String),
    #[error("mail parse error: {0}")]
    Parse(String),
    #[error("mail send error: {0}")]
    Send(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    #[serde(default)]
    pub enabled: bool,
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub from: String,
    #[serde(default = "default_domain")]
    pub message_id_domain: String,
    /// Use implicit TLS (SMTPS, port 465) if true; STARTTLS (port 587) if false.
    /// Plaintext SMTP without TLS is intentionally unsupported.
    #[serde(default)]
    pub implicit_tls: bool,
}

fn default_smtp_port() -> u16 {
    587
}

fn default_domain() -> String {
    "ferrum.local".to_string()
}

impl SmtpConfig {
    pub fn validate(&self) -> Result<(), MailError> {
        if !self.enabled {
            return Ok(());
        }
        if self.host.trim().is_empty() {
            return Err(MailError::Config("mail.smtp.host must not be empty".into()));
        }
        if self.port == 0 {
            return Err(MailError::Config("mail.smtp.port must be > 0".into()));
        }
        if !self.from.contains('@') {
            return Err(MailError::Config(
                "mail.smtp.from must be a valid email address".into(),
            ));
        }
        if self.message_id_domain.trim().is_empty() {
            return Err(MailError::Config(
                "mail.smtp.message_id_domain must not be empty".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEmail {
    pub to: String,
    pub subject: String,
    pub body: String,
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
}

/// Deterministic root `Message-ID` for a ticket thread.
pub fn format_ticket_message_id(ticket_id: Uuid, domain: &str) -> String {
    format!("<ticket-{ticket_id}@{domain}>")
}

/// Deterministic `Message-ID` for a public followup notification.
pub fn format_followup_message_id(ticket_id: Uuid, followup_id: Uuid, domain: &str) -> String {
    format!("<ticket-{ticket_id}-followup-{followup_id}@{domain}>")
}

/// Validates that outbound email header fields contain no CR/LF header-injection characters.
pub fn validate_outbound_email(email: &OutboundEmail) -> Result<(), MailError> {
    let has_crlf = |s: &str| s.contains('\r') || s.contains('\n');
    if has_crlf(&email.to) {
        return Err(MailError::Send("invalid CR/LF in recipient header".into()));
    }
    if has_crlf(&email.subject) {
        return Err(MailError::Send("invalid CR/LF in subject header".into()));
    }
    if has_crlf(&email.message_id) {
        return Err(MailError::Send("invalid CR/LF in message_id header".into()));
    }
    if let Some(reply) = &email.in_reply_to
        && has_crlf(reply)
    {
        return Err(MailError::Send(
            "invalid CR/LF in in_reply_to header".into(),
        ));
    }
    for reference in &email.references {
        if has_crlf(reference) {
            return Err(MailError::Send("invalid CR/LF in references header".into()));
        }
    }
    Ok(())
}

/// Formats a ticket email subject with a threading tag `[#<number>]`.
pub fn format_ticket_subject(ticket_number: i64, title: &str) -> String {
    let clean = title.replace(['\r', '\n'], " ");
    format!("[#{ticket_number}] {clean}")
}

#[async_trait]
pub trait MailSender: Send + Sync {
    async fn send(&self, email: &OutboundEmail) -> Result<(), MailError>;
}

/// Real outbound SMTP sender enforcing TLS (STARTTLS or implicit SMTPS via rustls).
pub struct SmtpSender {
    from: String,
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl SmtpSender {
    pub fn new(config: &SmtpConfig) -> Result<Self, MailError> {
        config.validate()?;
        let mut builder = if config.implicit_tls {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
                .map_err(|e| MailError::Config(e.to_string()))?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
                .map_err(|e| MailError::Config(e.to_string()))?
        };
        builder = builder
            .port(config.port)
            .timeout(Some(DEFAULT_SMTP_TIMEOUT));
        if let (Some(u), Some(p)) = (&config.username, &config.password)
            && !u.is_empty()
        {
            builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
        }
        Ok(Self {
            from: config.from.clone(),
            transport: builder.build(),
        })
    }
}

#[async_trait]
impl MailSender for SmtpSender {
    async fn send(&self, email: &OutboundEmail) -> Result<(), MailError> {
        validate_outbound_email(email)?;
        let mut builder = Message::builder()
            .from(
                self.from
                    .parse()
                    .map_err(|e| MailError::Send(format!("invalid from: {e}")))?,
            )
            .to(email
                .to
                .parse()
                .map_err(|e| MailError::Send(format!("invalid to: {e}")))?)
            .subject(&email.subject)
            .header(MessageId::from(email.message_id.clone()));

        if let Some(reply) = &email.in_reply_to {
            builder = builder.header(InReplyTo::from(reply.clone()));
        }
        if !email.references.is_empty() {
            builder = builder.header(References::from(email.references.join(" ")));
        }

        let msg = builder
            .body(email.body.clone())
            .map_err(|e| MailError::Send(e.to_string()))?;

        self.transport
            .send(msg)
            .await
            .map_err(|e| MailError::Send(e.to_string()))?;
        Ok(())
    }
}

/// Deterministic in-memory sender for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockMailSender {
    sent: Mutex<Vec<OutboundEmail>>,
}

impl MockMailSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn sent(&self) -> Vec<OutboundEmail> {
        self.sent.lock().await.clone()
    }

    pub async fn clear(&self) {
        self.sent.lock().await.clear();
    }
}

#[async_trait]
impl MailSender for MockMailSender {
    async fn send(&self, email: &OutboundEmail) -> Result<(), MailError> {
        self.sent.lock().await.push(email.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_email() -> OutboundEmail {
        OutboundEmail {
            to: "user@example.org".into(),
            subject: "[#1] VPN down".into(),
            body: "Hello".into(),
            message_id: "<ticket-1@ferrum.local>".into(),
            in_reply_to: Some("<ticket-0@ferrum.local>".into()),
            references: vec!["<ticket-0@ferrum.local>".into()],
        }
    }

    #[test]
    fn validate_outbound_email_blocks_crlf_header_injection() {
        assert!(validate_outbound_email(&sample_email()).is_ok());

        for mut bad in [
            {
                let mut e = sample_email();
                e.to = "user@example.org\r\nBcc: evil@attacker.tld".into();
                e
            },
            {
                let mut e = sample_email();
                e.subject = "Subject\nX-Injected: 1".into();
                e
            },
            {
                let mut e = sample_email();
                e.message_id = "<id@a>\r\nBcc: evil@attacker.tld".into();
                e
            },
            {
                let mut e = sample_email();
                e.in_reply_to = Some("<id@a>\nInjected: true".into());
                e
            },
            {
                let mut e = sample_email();
                e.references = vec!["<ok@a>".into(), "<bad@a>\rInjected: 1".into()];
                e
            },
        ] {
            assert!(
                validate_outbound_email(&bad).is_err(),
                "expected CR/LF rejection for {bad:?}"
            );
            bad.to = "clean@example.org".into();
        }
    }
}
