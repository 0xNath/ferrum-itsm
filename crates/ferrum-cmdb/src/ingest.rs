#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::drift::LiveSnapshot;

type HmacSha256 = Hmac<Sha256>;

pub const AGENT_SIGNATURE_HEADER: &str = "X-Ferrum-Agent-Signature";
pub const AGENT_TIMESTAMP_HEADER: &str = "X-Ferrum-Agent-Timestamp";
pub const AGENT_MAX_SKEW_SECS: i64 = 300;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentAuthError {
    #[error("missing or invalid X-Ferrum-Agent-Timestamp header")]
    InvalidTimestamp,
    #[error("agent timestamp outside allowed 300s replay window")]
    TimestampExpired,
    #[error("missing or invalid X-Ferrum-Agent-Signature header")]
    InvalidSignature,
}

/// Canonical wire schema for `glpi-agent-rs` Native Ferrum Protocol (`POST /api/v1/cmdb/ingest`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTelemetryPayload {
    pub agent_id: String,
    pub hostname: String,
    #[serde(default)]
    pub fqdn: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub os_name: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub cpu_cores: Option<i64>,
    #[serde(default)]
    pub memory_mb: Option<i64>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub listening_ports: Vec<u16>,
    #[serde(default)]
    pub storage_summary: Option<String>,
    #[serde(default)]
    pub container_runtime: Option<String>,
    #[serde(default)]
    pub cert_alerts: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub observed_at: DateTime<Utc>,
}

impl AgentTelemetryPayload {
    /// Deterministic external key used to correlate live telemetry with CMDB CIs:
    /// prefers `fqdn`, then `serial`, then `hostname`.
    pub fn external_key(&self) -> String {
        if let Some(fqdn) = self
            .fqdn
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return fqdn.to_ascii_lowercase();
        }
        if let Some(serial) = self
            .serial
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return serial.to_string();
        }
        self.hostname.trim().to_ascii_lowercase()
    }

    /// Converts the canonical wire payload into a normalized `LiveSnapshot` for drift evaluation.
    pub fn to_live_snapshot(&self) -> LiveSnapshot {
        let mut attrs = Map::new();
        if let Some(v) = &self.os_name {
            attrs.insert("os_name".into(), Value::String(v.clone()));
        }
        if let Some(v) = &self.os_version {
            attrs.insert("os_version".into(), Value::String(v.clone()));
        }
        if let Some(v) = self.cpu_cores {
            attrs.insert("cpu_cores".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.memory_mb {
            attrs.insert("memory_mb".into(), Value::Number(v.into()));
        }
        if !self.ip_addresses.is_empty() {
            let mut ips = self.ip_addresses.clone();
            ips.sort();
            ips.dedup();
            attrs.insert(
                "ip_addresses".into(),
                Value::Array(ips.into_iter().map(Value::String).collect()),
            );
        }
        if !self.listening_ports.is_empty() {
            let mut ports = self.listening_ports.clone();
            ports.sort_unstable();
            ports.dedup();
            attrs.insert(
                "listening_ports".into(),
                Value::Array(
                    ports
                        .into_iter()
                        .map(|p| Value::String(p.to_string()))
                        .collect(),
                ),
            );
        }
        if let Some(v) = &self.storage_summary {
            attrs.insert("storage_summary".into(), Value::String(v.clone()));
        }
        if let Some(v) = &self.container_runtime {
            attrs.insert("container_runtime".into(), Value::String(v.clone()));
        }
        if !self.cert_alerts.is_empty() {
            attrs.insert(
                "cert_alerts".into(),
                Value::Array(
                    self.cert_alerts
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !self.tags.is_empty() {
            attrs.insert(
                "tags".into(),
                Value::Array(self.tags.iter().cloned().map(Value::String).collect()),
            );
        }

        LiveSnapshot {
            source: "glpi-agent-rs".into(),
            external_key: self.external_key(),
            name: self.hostname.trim().to_string(),
            ci_type_slug: "server".into(),
            attributes: attrs,
            observed_at: self.observed_at,
        }
    }
}

/// Computes lowercase hex HMAC-SHA256 over `"{timestamp}.{body}"`.
pub fn sign_agent_payload(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies `X-Ferrum-Agent-Signature` (raw hex or `sha256=<hex>`) and
/// `X-Ferrum-Agent-Timestamp` in constant time within `max_skew_secs` (default 300s).
pub fn verify_agent_signature(
    secret: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now_unix_secs: i64,
    max_skew_secs: i64,
) -> Result<(), AgentAuthError> {
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| AgentAuthError::InvalidTimestamp)?;

    if (now_unix_secs - ts).abs() > max_skew_secs {
        return Err(AgentAuthError::TimestampExpired);
    }

    let provided_hex = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(signature_header.trim());
    let provided = hex::decode(provided_hex).map_err(|_| AgentAuthError::InvalidSignature)?;

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected = mac.finalize().into_bytes();

    if provided.len() == expected.len()
        && bool::from(provided.as_slice().ct_eq(expected.as_slice()))
    {
        Ok(())
    } else {
        Err(AgentAuthError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_hmac_signature_and_anti_replay_window() {
        let secret = b"agent-hmac-shared-secret-32bytes";
        let body = br#"{"agent_id":"a1","hostname":"prd-db-01"}"#;
        let now = 1_760_000_000i64;
        let sig = sign_agent_payload(secret, now, body);

        assert!(
            verify_agent_signature(
                secret,
                &now.to_string(),
                &sig,
                body,
                now + 45,
                AGENT_MAX_SKEW_SECS
            )
            .is_ok()
        );

        // Also accepts sha256= prefix
        assert!(
            verify_agent_signature(
                secret,
                &now.to_string(),
                &format!("sha256={sig}"),
                body,
                now,
                AGENT_MAX_SKEW_SECS
            )
            .is_ok()
        );

        // Expired replay (> 300s)
        let old_ts = now - 301;
        let old_sig = sign_agent_payload(secret, old_ts, body);
        assert_eq!(
            verify_agent_signature(
                secret,
                &old_ts.to_string(),
                &old_sig,
                body,
                now,
                AGENT_MAX_SKEW_SECS
            ),
            Err(AgentAuthError::TimestampExpired)
        );

        // Tampered body
        assert_eq!(
            verify_agent_signature(
                secret,
                &now.to_string(),
                &sig,
                b"{}",
                now,
                AGENT_MAX_SKEW_SECS
            ),
            Err(AgentAuthError::InvalidSignature)
        );
    }
}
