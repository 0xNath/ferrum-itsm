#![forbid(unsafe_code)]

//! Outbound SIEM sinks: HTTPS/SSRF-guarded `HttpSink` (Dynatrace Grail / collector),
//! `SyslogSink` (TCP/UDP RFC 5424), `JsonlFileSink`, and deterministic `MockSink`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ferrum_webhooks::validate_webhook_url;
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
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogTransport {
    Tcp,
    Udp,
}

/// RFC 5424 Syslog sink over TCP or UDP.
#[derive(Debug, Clone)]
pub struct SyslogSink {
    addr: String,
    transport: SyslogTransport,
}

impl SyslogSink {
    pub fn new(addr: impl Into<String>, transport: SyslogTransport) -> Self {
        Self {
            addr: addr.into(),
            transport,
        }
    }
}

#[async_trait]
impl SiemSink for SyslogSink {
    async fn send_batch(&self, records: &[EnrichedAuditRecord]) -> Result<usize, SiemError> {
        if records.is_empty() {
            return Ok(0);
        }
        let payload = format_rfc5424_syslog(records);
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
