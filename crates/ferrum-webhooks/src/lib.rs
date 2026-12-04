#![forbid(unsafe_code)]

//! Outbound HMAC-SHA256 signed webhook dispatcher with SSRF URL guard,
//! event allowlist, and bounded exponential retry policy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ferrum_core::config::WebhookTargetConfig;
use ferrum_core::{DomainEvent, EventBus};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebhookError {
    #[error("invalid webhook URL: {0}")]
    InvalidUrl(String),
    #[error("webhook URL blocked by SSRF guard: {0}")]
    SsrfBlocked(String),
}

/// Validates a webhook target URL against SSRF vectors.
/// Blocks non-HTTP(S) schemes, loopback, RFC1918 private networks, link-local,
/// unspecified addresses, and local hostnames unless `allow_private_dev` is true.
pub fn validate_webhook_url(raw: &str, allow_private_dev: bool) -> Result<Url, WebhookError> {
    let parsed = Url::parse(raw).map_err(|e| WebhookError::InvalidUrl(e.to_string()))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_private_dev => {}
        "http" => {
            return Err(WebhookError::SsrfBlocked(
                "plain http:// webhooks require allow_private_webhooks_dev = true".into(),
            ));
        }
        other => {
            return Err(WebhookError::SsrfBlocked(format!(
                "unsupported scheme '{other}'"
            )));
        }
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| WebhookError::InvalidUrl("missing host".into()))?;

    if !allow_private_dev {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
        {
            return Err(WebhookError::SsrfBlocked(format!(
                "local hostname '{host}' is blocked"
            )));
        }

        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
            && is_disallowed_ip(ip)
        {
            return Err(WebhookError::SsrfBlocked(format!(
                "non-public IP '{ip}' is blocked"
            )));
        }
    }

    Ok(parsed)
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => is_disallowed_v6(v6),
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // unique local fc00::/7
        || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
        || ip
            .to_ipv4_mapped()
            .is_some_and(is_disallowed_v4)
}

/// Computes `sha256=<hex>` over `<timestamp>.<body>` using HMAC-SHA256.
pub fn sign_payload(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Clone)]
pub struct WebhookDispatcher {
    targets: Vec<WebhookTargetConfig>,
    allow_private_dev: bool,
    client: reqwest::Client,
}

impl WebhookDispatcher {
    pub fn new(
        targets: Vec<WebhookTargetConfig>,
        allow_private_dev: bool,
    ) -> Result<Self, WebhookError> {
        for target in &targets {
            validate_webhook_url(&target.url, allow_private_dev)?;
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client build");
        Ok(Self {
            targets,
            allow_private_dev,
            client,
        })
    }

    pub fn spawn<B: EventBus + 'static>(self, bus: Arc<B>) -> JoinHandle<()> {
        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        self.dispatch_event(&event).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(skipped = n, "webhook dispatcher lagged on event bus");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    pub async fn dispatch_event(&self, event: &DomainEvent) {
        if self.targets.is_empty() || event.is_private_followup() {
            return;
        }
        let event_name = event.event_name();
        let Ok(body) = serde_json::to_vec(event) else {
            return;
        };

        for target in &self.targets {
            if !target.events.is_empty() && !target.events.iter().any(|e| e == event_name) {
                continue;
            }
            if let Err(err) = validate_webhook_url(&target.url, self.allow_private_dev) {
                warn!(target = %target.name, error = %err, "skipping blocked webhook target");
                continue;
            }
            self.deliver_with_retry(target, event_name, &body).await;
        }
    }

    async fn deliver_with_retry(
        &self,
        target: &WebhookTargetConfig,
        event_name: &str,
        body: &[u8],
    ) {
        let max_attempts = target.max_retries.clamp(1, 5);
        for attempt in 1..=max_attempts {
            let ts = Utc::now().timestamp();
            let sig = sign_payload(&target.secret, ts, body);
            let res = self
                .client
                .post(&target.url)
                .header("Content-Type", "application/json")
                .header("X-Ferrum-Event", event_name)
                .header("X-Ferrum-Timestamp", ts.to_string())
                .header("X-Ferrum-Signature", sig)
                .body(body.to_vec())
                .send()
                .await;

            match res {
                Ok(resp) if resp.status().is_success() => {
                    debug!(target = %target.name, event = event_name, "webhook delivered");
                    return;
                }
                Ok(resp) => {
                    warn!(
                        target = %target.name,
                        status = %resp.status(),
                        attempt,
                        "webhook delivery failed"
                    );
                }
                Err(err) => {
                    warn!(target = %target.name, error = %err, attempt, "webhook request error");
                }
            }
            if attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt))).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_private_and_loopback_urls() {
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook", false).is_err());
        assert!(validate_webhook_url("https://127.0.0.1/hook", false).is_err());
        assert!(validate_webhook_url("https://10.0.0.5/hook", false).is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_webhook_url("https://localhost/hook", false).is_err());
        assert!(validate_webhook_url("https://svc.internal/hook", false).is_err());
        assert!(validate_webhook_url("https://[::1]/hook", false).is_err());
        assert!(validate_webhook_url("file:///etc/passwd", false).is_err());

        assert!(validate_webhook_url("https://hooks.example.org/ferrum", false).is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook", true).is_ok());
    }

    #[test]
    fn hmac_signature_is_deterministic() {
        let sig1 = sign_payload("top-secret", 1_700_000_000, b"{\"ok\":true}");
        let sig2 = sign_payload("top-secret", 1_700_000_000, b"{\"ok\":true}");
        let sig3 = sign_payload("other-secret", 1_700_000_000, b"{\"ok\":true}");
        assert!(sig1.starts_with("sha256="));
        assert_eq!(sig1, sig2);
        assert_ne!(sig1, sig3);
    }
}
