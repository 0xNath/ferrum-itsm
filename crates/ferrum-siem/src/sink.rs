#![forbid(unsafe_code)]

//! Outbound SIEM sinks: HTTPS/SSRF-guarded `HttpSink` (Dynatrace Grail / collector),
//! `SyslogSink` (TCP/UDP RFC 5424), `JsonlFileSink`, and deterministic `MockSink`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ferrum_webhooks::{PublicDnsResolver, validate_webhook_url};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use crate::SiemError;
use crate::format::{
    EnrichedAuditRecord, SiemExportFormat, format_dynatrace_grail, format_json,
    format_rfc5424_syslog,
};

#[async_trait]
pub trait SiemSink: Send + Sync {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError>;
}

/// HTTPS + SSRF-guarded HTTP collector sink (supports Dynatrace Grail Log Ingest or generic JSON).
#[derive(Clone)]
pub struct HttpSink {
    url: String,
    bearer_token: Option<String>,
    format: SiemExportFormat,
    client: reqwest::Client,
}

impl HttpSink {
    pub fn new(
        url: &str,
        bearer_token: Option<String>,
        format: SiemExportFormat,
        allow_private_dev: bool,
    ) -> Result<Self, SiemError> {
        validate_webhook_url(url, allow_private_dev)
            .map_err(|e| SiemError::Sink(format!("SSRF guard rejected SIEM sink URL: {e}")))?;
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if !allow_private_dev {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let client = builder
            .build()
            .map_err(|e| SiemError::Sink(e.to_string()))?;
        Ok(Self {
            url: url.to_string(),
            bearer_token,
            format,
            client,
        })
    }
}

#[async_trait]
impl SiemSink for HttpSink {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError> {
        if records.is_empty() {
            return Ok(0);
        }
        let body = match self.format {
            SiemExportFormat::Grail => format_dynatrace_grail(records),
            _ => format_json(records),
        };
        let mut req = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json; charset=utf-8")
            .body(body);
        if let Some(tok) = &self.bearer_token {
            req = req.header("Authorization", format!("Api-Token {tok}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SiemError::Sink(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(SiemError::Sink(format!(
                "SIEM HTTP collector returned status {}",
                resp.status()
            )));
        }
        Ok(records.len())
    }
}

const DEFAULT_SYSLOG_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogTransport {
    Tcp,
    Udp,
}

/// RFC 5424 Syslog sink over TCP or UDP with bounded network timeouts.
#[derive(Debug, Clone)]
pub struct SyslogSink {
    addr: String,
    transport: SyslogTransport,
    timeout: Duration,
}

impl SyslogSink {
    pub fn new(addr: impl Into<String>, transport: SyslogTransport) -> Self {
        Self {
            addr: addr.into(),
            transport,
            timeout: DEFAULT_SYSLOG_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl SiemSink for SyslogSink {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError> {
        if records.is_empty() {
            return Ok(0);
        }
        let payload = format_rfc5424_syslog(records);
        let delivery = async {
            match self.transport {
                SyslogTransport::Tcp => {
                    let mut stream = TcpStream::connect(&self.addr)
                        .await
                        .map_err(|e| SiemError::Sink(e.to_string()))?;
                    for line in payload.lines() {
                        stream
                            .write_all(line.as_bytes())
                            .await
                            .map_err(|e| SiemError::Sink(e.to_string()))?;
                        stream
                            .write_all(b"\n")
                            .await
                            .map_err(|e| SiemError::Sink(e.to_string()))?;
                    }
                    stream
                        .flush()
                        .await
                        .map_err(|e| SiemError::Sink(e.to_string()))?;
                }
                SyslogTransport::Udp => {
                    let socket = UdpSocket::bind("0.0.0.0:0")
                        .await
                        .map_err(|e| SiemError::Sink(e.to_string()))?;
                    for line in payload.lines() {
                        socket
                            .send_to(line.as_bytes(), &self.addr)
                            .await
                            .map_err(|e| SiemError::Sink(e.to_string()))?;
                    }
                }
            }
            Ok::<(), SiemError>(())
        };

        tokio::time::timeout(self.timeout, delivery)
            .await
            .map_err(|_| SiemError::Sink("syslog delivery timed out".into()))??;
        Ok(records.len())
    }
}

/// Append-only JSONL file sink for air-gapped SIEM log shippers (Filebeat/Vector/FluentBit).
#[derive(Debug, Clone)]
pub struct JsonlFileSink {
    path: PathBuf,
}

impl JsonlFileSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[async_trait]
impl SiemSink for JsonlFileSink {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError> {
        if records.is_empty() {
            return Ok(0);
        }
        let mut buf = String::new();
        for r in records {
            let line = serde_json::to_string(r).map_err(|e| SiemError::Sink(e.to_string()))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
            .map_err(|e| SiemError::Sink(e.to_string()))?;
        file.write_all(buf.as_bytes())
            .await
            .map_err(|e| SiemError::Sink(e.to_string()))?;
        file.flush()
            .await
            .map_err(|e| SiemError::Sink(e.to_string()))?;
        Ok(records.len())
    }
}

/// Deterministic in-memory mock sink for tests.
#[derive(Debug, Clone, Default)]
pub struct MockSink {
    delivered: Arc<Mutex<Vec<EnrichedAuditRecord>>>,
}

impl MockSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn delivered(&self) -> Vec<EnrichedAuditRecord> {
        self.delivered.lock().expect("mock sink lock").clone()
    }
}

#[async_trait]
impl SiemSink for MockSink {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError> {
        let mut guard = self.delivered.lock().expect("mock sink lock");
        guard.extend(records.iter().cloned());
        Ok(records.len())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use chrono::Utc;
    use ferrum_core::AuditEntry;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;
    use crate::format::scrub_and_enrich;

    #[tokio::test]
    async fn http_sink_does_not_follow_ssrf_redirects() {
        let trap_hit = Arc::new(AtomicBool::new(false));
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let trap_flag = trap_hit.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = trap_listener.accept().await {
                trap_flag.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let redirector = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redirector.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirector.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/internal\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let sink = HttpSink::new(
            &format!("http://{redir_addr}/ingest"),
            None,
            SiemExportFormat::Json,
            true,
        )
        .unwrap();

        let rec = scrub_and_enrich(
            &AuditEntry {
                id: Uuid::new_v4(),
                seq: 1,
                created_at: Utc::now(),
                actor_id: None,
                entity_path: "/root/".into(),
                action: "ticket.create".into(),
                target_type: "ticket".into(),
                target_id: "1".into(),
                payload_json: "{}".into(),
                entry_hash: "abc".into(),
                prev_hash: "000".into(),
            },
            None,
        );

        let res = sink.send_batch(&[rec]).await;
        assert!(res.is_err(), "302 redirect must be rejected, not followed");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "HttpSink must NEVER follow HTTP redirects to internal targets"
        );
    }

    fn sample_record() -> EnrichedAuditRecord {
        scrub_and_enrich(
            &AuditEntry {
                id: Uuid::new_v4(),
                seq: 1,
                created_at: Utc::now(),
                actor_id: None,
                entity_path: "/root/".into(),
                action: "ticket.create".into(),
                target_type: "ticket".into(),
                target_id: "42".into(),
                payload_json: "{}".into(),
                entry_hash: "abc".into(),
                prev_hash: "000".into(),
            },
            None,
        )
    }

    #[tokio::test]
    async fn syslog_sink_delivers_tcp_and_enforces_timeout_on_stalled_peer() {
        // 1. Healthy TCP listener receives the formatted RFC 5424 syslog message.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.unwrap();
            String::from_utf8(buf).unwrap()
        });

        let rec = sample_record();
        let ok_sink = SyslogSink::new(addr.to_string(), SyslogTransport::Tcp)
            .with_timeout(Duration::from_secs(2));
        let sent = ok_sink
            .send_batch(std::slice::from_ref(&rec))
            .await
            .unwrap();
        assert_eq!(sent, 1);

        let received = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("syslog server timeout")
            .unwrap();
        assert!(
            received.contains("ticket.create"),
            "expected RFC 5424 payload containing action, got: {received}"
        );

        // 2. Stalled peer that accepts TCP but never drains reads triggers the bounded timeout.
        let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();
        let stalled_server = tokio::spawn(async move {
            if let Ok((_sock, _)) = stalled_listener.accept().await {
                // Intentionally hold socket open without reading so write buffers saturate.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let mut padded = rec;
        padded.scrubbed_payload = "x".repeat(16 * 1024);
        let large_batch = vec![padded; 512];
        let timeout_sink = SyslogSink::new(stalled_addr.to_string(), SyslogTransport::Tcp)
            .with_timeout(Duration::from_millis(100));
        let started = tokio::time::Instant::now();
        let err = timeout_sink
            .send_batch(&large_batch)
            .await
            .expect_err("SyslogSink must time out against stalled peer");
        stalled_server.abort();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
    }
}
