#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::sender::MailError;

/// Configuration for the IMAP/TLS mailbox polling collector (`[mail.imap]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapConfig {
    #[serde(default)]
    pub enabled: bool,
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// TLS is strictly enforced; setting this to `false` fails validation.
    #[serde(default = "default_true")]
    pub require_tls: bool,
    #[serde(default = "default_entity_path")]
    pub default_entity_path: String,
}

fn default_imap_port() -> u16 {
    993
}

fn default_mailbox() -> String {
    "INBOX".to_string()
}

fn default_poll_interval() -> u64 {
    60
}

fn default_true() -> bool {
    true
}

fn default_entity_path() -> String {
    "/root/".to_string()
}

impl ImapConfig {
    pub fn validate(&self) -> Result<(), MailError> {
        if !self.enabled {
            return Ok(());
        }
        if !self.require_tls {
            return Err(MailError::Config(
                "mail.imap.require_tls must be true (plaintext IMAP is forbidden)".into(),
            ));
        }
        if self.host.trim().is_empty() {
            return Err(MailError::Config("mail.imap.host must not be empty".into()));
        }
        if self.port == 0 {
            return Err(MailError::Config("mail.imap.port must be > 0".into()));
        }
        if self.username.trim().is_empty() || self.password.is_empty() {
            return Err(MailError::Config(
                "mail.imap.username and mail.imap.password must not be empty".into(),
            ));
        }
        if self.poll_interval_secs < 5 {
            return Err(MailError::Config(
                "mail.imap.poll_interval_secs must be at least 5".into(),
            ));
        }
        Ok(())
    }
}

/// Pluggable IMAP/TLS mailbox client abstraction.
#[async_trait]
pub trait ImapMailboxClient: Send + Sync {
    async fn fetch_unseen(&self) -> Result<Vec<Vec<u8>>, MailError>;
}

/// Default timeout applied to each IMAP `fetch_unseen` poll cycle.
pub const DEFAULT_IMAP_POLL_TIMEOUT: Duration = Duration::from_secs(30);

/// Background polling collector that drains unseen RFC 5322 messages on a schedule.
pub struct ImapCollector<C: ImapMailboxClient + 'static> {
    config: ImapConfig,
    client: Arc<C>,
    timeout: Duration,
}

impl<C: ImapMailboxClient + 'static> ImapCollector<C> {
    pub fn new(config: ImapConfig, client: Arc<C>) -> Result<Self, MailError> {
        config.validate()?;
        Ok(Self {
            config,
            client,
            timeout: DEFAULT_IMAP_POLL_TIMEOUT,
        })
    }

    /// Overrides the per-poll network timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn fetch_unseen_bounded(&self) -> Result<Vec<Vec<u8>>, MailError> {
        tokio::time::timeout(self.timeout, self.client.fetch_unseen())
            .await
            .map_err(|_| MailError::Send("IMAP poll timed out".into()))?
    }

    /// Runs a single poll cycle and passes each raw email to `handler`.
    pub async fn poll_once<F, Fut>(&self, mut handler: F) -> Result<usize, MailError>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let messages = self.fetch_unseen_bounded().await?;
        let count = messages.len();
        for raw in messages {
            handler(raw).await;
        }
        Ok(count)
    }

    /// Spawns the periodic background polling task.
    pub fn spawn<F, Fut>(self, handler: F) -> tokio::task::JoinHandle<()>
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let interval = Duration::from_secs(self.config.poll_interval_secs.max(5));
        let host = self.config.host.clone();
        let mailbox = self.config.mailbox.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            info!(host = %host, mailbox = %mailbox, "IMAP/TLS collector started");
            loop {
                ticker.tick().await;
                match self.fetch_unseen_bounded().await {
                    Ok(msgs) => {
                        for raw in msgs {
                            handler(raw).await;
                        }
                    }
                    Err(err) => {
                        warn!(host = %host, error = %err, "IMAP poll cycle failed");
                    }
                }
            }
        })
    }
}

/// Deterministic mock IMAP client for unit tests.
#[derive(Debug, Default)]
pub struct MockImapClient {
    queue: Mutex<Vec<Vec<u8>>>,
}

impl MockImapClient {
    pub fn with_messages(messages: Vec<Vec<u8>>) -> Self {
        Self {
            queue: Mutex::new(messages),
        }
    }
}

#[async_trait]
impl ImapMailboxClient for MockImapClient {
    async fn fetch_unseen(&self) -> Result<Vec<Vec<u8>>, MailError> {
        let mut q = self.queue.lock().await;
        Ok(std::mem::take(&mut *q))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imap_config_enforces_tls() {
        let mut cfg = ImapConfig {
            enabled: true,
            host: "imap.example.org".into(),
            port: 993,
            username: "support@example.org".into(),
            password: "secret".into(),
            mailbox: "INBOX".into(),
            poll_interval_secs: 60,
            require_tls: false,
            default_entity_path: "/root/".into(),
        };
        assert!(cfg.validate().is_err());

        cfg.require_tls = true;
        assert!(cfg.validate().is_ok());
    }

    #[tokio::test]
    async fn collector_drains_unseen_messages() {
        let cfg = ImapConfig {
            enabled: true,
            host: "imap.example.org".into(),
            port: 993,
            username: "support@example.org".into(),
            password: "secret".into(),
            mailbox: "INBOX".into(),
            poll_interval_secs: 30,
            require_tls: true,
            default_entity_path: "/root/".into(),
        };
        let client = Arc::new(MockImapClient::with_messages(vec![
            b"From: a@b.c\r\nSubject: One\r\n\r\nBody1".to_vec(),
            b"From: d@e.f\r\nSubject: Two\r\n\r\nBody2".to_vec(),
        ]));
        let collector = ImapCollector::new(cfg, client).unwrap();
        let mut seen = Vec::new();
        let count = collector
            .poll_once(|raw| {
                seen.push(raw);
                async {}
            })
            .await
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(seen.len(), 2);
    }

    struct HangingImapClient;

    #[async_trait]
    impl ImapMailboxClient for HangingImapClient {
        async fn fetch_unseen(&self) -> Result<Vec<Vec<u8>>, MailError> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn collector_enforces_poll_timeout_on_hanging_server() {
        let cfg = ImapConfig {
            enabled: true,
            host: "imap.example.org".into(),
            port: 993,
            username: "support@example.org".into(),
            password: "secret".into(),
            mailbox: "INBOX".into(),
            poll_interval_secs: 30,
            require_tls: true,
            default_entity_path: "/root/".into(),
        };
        let collector = ImapCollector::new(cfg, Arc::new(HangingImapClient))
            .unwrap()
            .with_timeout(Duration::from_millis(50));
        let err = collector.poll_once(|_| async {}).await.unwrap_err();
        assert!(
            matches!(err, MailError::Send(ref m) if m.contains("timed out")),
            "expected IMAP poll timeout error, got {err:?}"
        );
    }
}
