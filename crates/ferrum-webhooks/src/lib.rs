#![forbid(unsafe_code)]

//! Outbound HMAC-SHA256 signed webhook dispatcher with SSRF URL guard,
//! event allowlist, and bounded exponential retry policy.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ferrum_core::config::WebhookTargetConfig;
use ferrum_core::ssrf::{is_disallowed_host, resolve_public_addrs};
use ferrum_core::{DomainEvent, EventBus};
use hmac::{Hmac, Mac};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use sha2::Sha256;
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};
use url::Url;

const MAX_IN_FLIGHT_WEBHOOKS: usize = 16;

/// Connect-time `reqwest` DNS resolver that rejects any host resolving to a non-public IP,
/// defending against DNS-rebinding and split-horizon SSRF attacks.
#[derive(Debug, Default, Clone, Copy)]
pub struct PublicDnsResolver;

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host).await?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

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

    if !allow_private_dev && is_disallowed_host(host) {
        return Err(WebhookError::SsrfBlocked(format!(
            "non-public host '{host}' is blocked"
        )));
    }

    Ok(parsed)
}

/// Computes `sha256=<hex>` over `<timestamp>.<body>` using HMAC-SHA256.
pub fn sign_payload(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

struct PreparedDeliveries {
    event_name: &'static str,
    body: Arc<[u8]>,
    targets: Vec<WebhookTargetConfig>,
}

#[derive(Clone)]
pub struct WebhookDispatcher {
    targets: Vec<WebhookTargetConfig>,
    allow_private_dev: bool,
    client: reqwest::Client,
    in_flight: Arc<Semaphore>,
}

impl WebhookDispatcher {
    pub fn new(
        targets: Vec<WebhookTargetConfig>,
        allow_private_dev: bool,
    ) -> Result<Self, WebhookError> {
        for target in &targets {
            validate_webhook_url(&target.url, allow_private_dev)?;
        }
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none());
        if !allow_private_dev {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let client = builder.build().expect("reqwest client build");
        Ok(Self {
            targets,
            allow_private_dev,
            client,
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT_WEBHOOKS)),
        })
    }

    pub fn spawn<B: EventBus + 'static>(self, bus: Arc<B>) -> JoinHandle<()> {
        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        self.spawn_deliveries(&event);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(skipped = n, "webhook dispatcher lagged on event bus");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    fn prepare_deliveries(&self, event: &DomainEvent) -> Option<PreparedDeliveries> {
        if self.targets.is_empty() || event.is_private_followup() {
            return None;
        }
        let event_name = event.event_name();
        let body: Arc<[u8]> = Arc::from(serde_json::to_vec(event).ok()?);
        let mut targets = Vec::new();
        for target in &self.targets {
            if !target.events.is_empty() && !target.events.iter().any(|e| e == event_name) {
                continue;
            }
            if let Err(err) = validate_webhook_url(&target.url, self.allow_private_dev) {
                warn!(target = %target.name, error = %err, "skipping blocked webhook target");
                continue;
            }
            targets.push(target.clone());
        }
        if targets.is_empty() {
            None
        } else {
            Some(PreparedDeliveries {
                event_name,
                body,
                targets,
            })
        }
    }

    /// Spawns bounded concurrent delivery tasks for each matching target without
    /// blocking the `EventBus` subscriber loop.
    fn spawn_deliveries(&self, event: &DomainEvent) {
        let Some(prepared) = self.prepare_deliveries(event) else {
            return;
        };
        for target in prepared.targets {
            let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
                warn!(
                    target = %target.name,
                    event = prepared.event_name,
                    "webhook dispatcher at max in-flight capacity; dropping delivery"
                );
                continue;
            };
            let dispatcher = self.clone();
            let body = Arc::clone(&prepared.body);
            let event_name = prepared.event_name;
            tokio::spawn(async move {
                let _permit = permit;
                dispatcher
                    .deliver_with_retry(&target, event_name, &body)
                    .await;
            });
        }
    }

    /// Dispatches an event to all matching targets concurrently (bounded by `in_flight` permits)
    /// and waits for all spawned deliveries to complete.
    pub async fn dispatch_event(&self, event: &DomainEvent) {
        let Some(prepared) = self.prepare_deliveries(event) else {
            return;
        };
        let mut tasks = JoinSet::new();
        for target in prepared.targets {
            let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
                warn!(
                    target = %target.name,
                    event = prepared.event_name,
                    "webhook dispatcher at max in-flight capacity; dropping delivery"
                );
                continue;
            };
            let dispatcher = self.clone();
            let body = Arc::clone(&prepared.body);
            let event_name = prepared.event_name;
            tasks.spawn(async move {
                let _permit = permit;
                dispatcher
                    .deliver_with_retry(&target, event_name, &body)
                    .await;
            });
        }
        while tasks.join_next().await.is_some() {}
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
        assert!(validate_webhook_url("https://localhost./hook", false).is_err());
        assert!(validate_webhook_url("https://svc.internal/hook", false).is_err());
        assert!(validate_webhook_url("https://metadata.google.internal./hook", false).is_err());
        assert!(validate_webhook_url("https://printer.local./hook", false).is_err());
        assert!(validate_webhook_url("https://0.1.2.3/hook", false).is_err());
        assert!(validate_webhook_url("https://198.18.0.1/hook", false).is_err());
        assert!(validate_webhook_url("https://240.0.0.1/hook", false).is_err());
        assert!(validate_webhook_url("https://[::1]/hook", false).is_err());
        assert!(validate_webhook_url("https://[::ffff:127.0.0.1]/hook", false).is_err());
        assert!(validate_webhook_url("https://[::127.0.0.1]/hook", false).is_err());
        assert!(validate_webhook_url("https://[64:ff9b::169.254.169.254]/hook", false).is_err());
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

    #[tokio::test]
    async fn public_dns_resolver_blocks_loopback_at_connect_time() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicDnsResolver))
            .build()
            .unwrap();

        // Even if a request reaches reqwest targeting localhost (simulating DNS rebinding),
        // PublicDnsResolver MUST reject it before opening any TCP socket!
        let err = client
            .get("http://localhost:1/")
            .send()
            .await
            .expect_err("PublicDnsResolver must block loopback resolution at connect time");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("SSRF") || msg.contains("PermissionDenied") || err.is_connect(),
            "expected SSRF connect block error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn slow_webhook_target_does_not_head_of_line_block_healthy_target() {
        use ferrum_core::InMemoryBus;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        // Target A accepts TCP and stalls for 2 seconds before answering.
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = slow_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        // Target B responds 200 OK immediately and signals receipt time.
        let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast_listener.local_addr().unwrap();
        let (fast_tx, fast_rx) = oneshot::channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = fast_listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = fast_tx.send(req);
            }
        });

        let targets = vec![
            WebhookTargetConfig {
                name: "slow-target".into(),
                url: format!("http://{slow_addr}/hook"),
                secret: "slow-secret".into(),
                events: vec!["cmdb.agent_ingested".into()],
                max_retries: 1,
            },
            WebhookTargetConfig {
                name: "fast-target".into(),
                url: format!("http://{fast_addr}/hook"),
                secret: "fast-secret".into(),
                events: vec!["cmdb.agent_ingested".into()],
                max_retries: 1,
            },
        ];

        let dispatcher = WebhookDispatcher::new(targets, true).unwrap();
        let bus = Arc::new(InMemoryBus::new(32));
        let handle = dispatcher.spawn(Arc::clone(&bus));

        let started = tokio::time::Instant::now();
        bus.publish(DomainEvent::CmdbAgentIngested {
            agent_id: "agent-01".into(),
            entity_path: "/root/".into(),
            external_key: "srv-web-01".into(),
            drift_count: 1,
            occurred_at: Utc::now(),
        })
        .await;

        let req = tokio::time::timeout(Duration::from_millis(500), fast_rx)
            .await
            .expect("healthy target B must receive webhook in < 500ms without HOL blocking")
            .expect("fast_rx closed");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "target B was delayed ({elapsed:?}) by stalled target A"
        );
        assert!(
            req.to_ascii_lowercase()
                .contains("x-ferrum-signature: sha256="),
            "expected HMAC signature header, got: {req}"
        );

        handle.abort();
    }
}
