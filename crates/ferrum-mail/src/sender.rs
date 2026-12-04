#![forbid(unsafe_code)]

use async_trait::async_trait;
use lettre::message::header::{InReplyTo, MessageId, References};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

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
        builder = builder.port(config.port);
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
