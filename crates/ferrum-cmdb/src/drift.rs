#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::model::{CiItem, CiStatus, DriftKind, ReconciliationAction};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DriftError {
    #[error("invalid Dynatrace URL: {0}")]
    InvalidUrl(String),
    #[error("Dynatrace URL blocked by HTTPS/SSRF guard: {0}")]
    SsrfBlocked(String),
    #[error("Dynatrace HTTP request failed: {0}")]
    Http(String),
    #[error("invalid Dynatrace Entities API v2 payload: {0}")]
    InvalidPayload(String),
}

/// Normalized live telemetry snapshot from either `glpi-agent-rs` or Dynatrace Entities API v2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSnapshot {
    pub source: String,
    pub external_key: String,
    pub name: String,
    pub ci_type_slug: String,
    pub attributes: Map<String, Value>,
    pub observed_at: DateTime<Utc>,
}

/// Human-in-the-loop (HITL) reconciliation proposal.
/// Ferrum CMDB NEVER auto-deletes CIs on drift; every change requires explicit approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationProposal {
    pub external_key: String,
    pub ci_id: Option<Uuid>,
    pub ci_name: String,
    pub ci_type_slug: String,
    pub source: String,
    pub drift_kind: DriftKind,
    pub action: ReconciliationAction,
    pub diff: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftEvaluation {
    pub kind: DriftKind,
    pub proposal: Option<ReconciliationProposal>,
    pub diff: Value,
}

/// Compares a live telemetry snapshot against an optional CMDB record.
/// Respects `ignored_fields` so noisy attributes (e.g. ephemeral ports) do not cause alert fatigue.
pub fn evaluate_snapshot(
    existing: Option<&CiItem>,
    snapshot: &LiveSnapshot,
    ignored_fields: &[String],
) -> DriftEvaluation {
    let ignored: BTreeSet<&str> = ignored_fields.iter().map(String::as_str).collect();

    let Some(ci) = existing else {
        let mut observed = Map::new();
        for (k, v) in &snapshot.attributes {
            if !ignored.contains(k.as_str()) {
                observed.insert(k.clone(), v.clone());
            }
        }
        let diff = json!({ "observed_attributes": Value::Object(observed) });
        return DriftEvaluation {
            kind: DriftKind::ShadowIt,
            proposal: Some(ReconciliationProposal {
                external_key: snapshot.external_key.clone(),
                ci_id: None,
                ci_name: snapshot.name.clone(),
                ci_type_slug: snapshot.ci_type_slug.clone(),
                source: snapshot.source.clone(),
                drift_kind: DriftKind::ShadowIt,
                action: ReconciliationAction::CreateCi,
                diff: diff.clone(),
            }),
            diff,
        };
    };

    let existing_map = ci.attributes.as_object();
    let mut diffs = Map::new();

    for (k, observed_val) in &snapshot.attributes {
        if ignored.contains(k.as_str()) {
            continue;
        }
        let cmdb_val = existing_map
            .and_then(|m| m.get(k))
            .cloned()
            .unwrap_or(Value::Null);
        if &cmdb_val != observed_val {
            diffs.insert(
                k.clone(),
                json!({
                    "cmdb": cmdb_val,
                    "observed": observed_val,
                }),
            );
        }
    }

    if diffs.is_empty() {
        DriftEvaluation {
            kind: DriftKind::InSync,
            proposal: None,
            diff: json!({}),
        }
    } else {
        let diff = Value::Object(diffs);
        DriftEvaluation {
            kind: DriftKind::AttributeDrift,
            proposal: Some(ReconciliationProposal {
                external_key: ci.external_key.clone(),
                ci_id: Some(ci.id),
                ci_name: ci.name.clone(),
                ci_type_slug: ci.ci_type_slug.clone(),
                source: snapshot.source.clone(),
                drift_kind: DriftKind::AttributeDrift,
                action: ReconciliationAction::UpdateAttributes,
                diff: diff.clone(),
            }),
            diff,
        }
    }
}

/// Detects active CIs that have not been seen beyond `stale_threshold_hours`.
/// Proposes `MarkRetired` (HITL) — NEVER deletes any CI.
pub fn detect_ghost_cis(
    cis: &[CiItem],
    now: DateTime<Utc>,
    stale_threshold_hours: i64,
) -> Vec<ReconciliationProposal> {
    let cutoff = now - chrono::Duration::hours(stale_threshold_hours.max(1));
    let mut proposals = Vec::new();
    for ci in cis {
        if ci.status != CiStatus::Active {
            continue;
        }
        if let Some(last_seen) = ci.last_seen_at
            && last_seen < cutoff
        {
            let stale_hours = (now - last_seen).num_hours();
            proposals.push(ReconciliationProposal {
                external_key: ci.external_key.clone(),
                ci_id: Some(ci.id),
                ci_name: ci.name.clone(),
                ci_type_slug: ci.ci_type_slug.clone(),
                source: "stale-scan".into(),
                drift_kind: DriftKind::GhostCi,
                action: ReconciliationAction::MarkRetired,
                diff: json!({
                    "last_seen_at": last_seen.to_rfc3339(),
                    "stale_hours": stale_hours,
                    "threshold_hours": stale_threshold_hours,
                }),
            });
        }
    }
    proposals
}

/// Strict HTTPS + SSRF guard for read-only Dynatrace Entities API v2 base URLs.
pub fn validate_dynatrace_url(raw: &str) -> Result<Url, DriftError> {
    let parsed = Url::parse(raw).map_err(|e| DriftError::InvalidUrl(e.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(DriftError::SsrfBlocked(
            "Dynatrace adapter requires https://".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| DriftError::InvalidUrl("missing host".into()))?;
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(DriftError::SsrfBlocked(format!(
            "local hostname '{host}' is blocked"
        )));
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && is_disallowed_ip(ip)
    {
        return Err(DriftError::SsrfBlocked(format!(
            "non-public IP '{ip}' is blocked"
        )));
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
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000) == 64)
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || ip.to_ipv4_mapped().is_some_and(is_disallowed_v4)
}

/// Parses a Dynatrace Entities API v2 JSON response (`GET /api/v2/entities`) into
/// normalized `LiveSnapshot`s.
pub fn parse_dynatrace_entities_v2(
    payload: &Value,
    observed_at: DateTime<Utc>,
) -> Result<Vec<LiveSnapshot>, DriftError> {
    let entities = payload
        .get("entities")
        .and_then(Value::as_array)
        .ok_or_else(|| DriftError::InvalidPayload("missing 'entities' array".into()))?;

    let mut out = Vec::with_capacity(entities.len());
    for ent in entities {
        let Some(entity_id) = ent.get("entityId").and_then(Value::as_str) else {
            continue;
        };
        let display_name = ent
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or(entity_id);
        let dt_type = ent.get("type").and_then(Value::as_str).unwrap_or("HOST");
        let ci_type_slug = match dt_type {
            "HOST" => "server",
            "SERVICE" | "PROCESS_GROUP" => "application",
            "APPLICATION" => "business_service",
            _ => "server",
        };

        let mut attrs = Map::new();
        if let Some(props) = ent.get("properties").and_then(Value::as_object) {
            if let Some(os) = props.get("osType").and_then(Value::as_str) {
                attrs.insert("os_name".into(), Value::String(os.to_string()));
            }
            if let Some(os_ver) = props.get("osVersion").and_then(Value::as_str) {
                attrs.insert("os_version".into(), Value::String(os_ver.to_string()));
            }
            if let Some(cores) = props.get("cpuCores").and_then(Value::as_i64) {
                attrs.insert("cpu_cores".into(), Value::Number(cores.into()));
            }
            if let Some(mem_bytes) = props.get("memoryTotal").and_then(Value::as_i64) {
                attrs.insert(
                    "memory_mb".into(),
                    Value::Number((mem_bytes / (1024 * 1024)).into()),
                );
            }
            if let Some(ips) = props.get("ipAddress").and_then(Value::as_array) {
                let ip_list: Vec<Value> = ips
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                if !ip_list.is_empty() {
                    attrs.insert("ip_addresses".into(), Value::Array(ip_list));
                }
            }
        }

        let external_key = ent
            .get("properties")
            .and_then(|p| p.get("detectedName"))
            .and_then(Value::as_str)
            .unwrap_or(entity_id)
            .to_string();

        out.push(LiveSnapshot {
            source: "dynatrace".into(),
            external_key,
            name: display_name.to_string(),
            ci_type_slug: ci_type_slug.into(),
            attributes: attrs,
            observed_at,
        });
    }
    Ok(out)
}

/// Read-only Dynatrace Entities API v2 client with strict HTTPS + SSRF protection.
#[derive(Clone)]
pub struct DynatraceClient {
    base_url: Url,
    api_token: String,
    http: reqwest::Client,
}

impl DynatraceClient {
    pub fn new(base_url: &str, api_token: impl Into<String>) -> Result<Self, DriftError> {
        let parsed = validate_dynatrace_url(base_url)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| DriftError::Http(e.to_string()))?;
        Ok(Self {
            base_url: parsed,
            api_token: api_token.into(),
            http,
        })
    }

    /// Read-only `GET /api/v2/entities` query.
    pub async fn fetch_entities(
        &self,
        entity_selector: &str,
    ) -> Result<Vec<LiveSnapshot>, DriftError> {
        let mut endpoint = self
            .base_url
            .join("/api/v2/entities")
            .map_err(|e| DriftError::InvalidUrl(e.to_string()))?;
        endpoint
            .query_pairs_mut()
            .append_pair("entitySelector", entity_selector)
            .append_pair("fields", "+properties");

        let resp = self
            .http
            .get(endpoint)
            .header("Authorization", format!("Api-Token {}", self.api_token))
            .send()
            .await
            .map_err(|e| DriftError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(DriftError::Http(format!("HTTP {}", resp.status())));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| DriftError::InvalidPayload(e.to_string()))?;
        parse_dynatrace_entities_v2(&body, Utc::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_core::EntityPath;

    fn sample_ci() -> CiItem {
        let now = Utc::now();
        CiItem {
            id: Uuid::new_v4(),
            entity_id: Uuid::new_v4(),
            entity_path: EntityPath::root(),
            ci_type_slug: "server".into(),
            name: "prd-db-01".into(),
            external_key: "prd-db-01.corp.local".into(),
            status: CiStatus::Active,
            criticality: crate::model::Criticality::Critical,
            attributes: json!({
                "os_name": "Debian",
                "memory_mb": 32768,
                "listening_ports": ["5432"]
            }),
            last_seen_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn classifies_shadow_it_attribute_drift_in_sync_and_ghost_ci() {
        let now = Utc::now();
        let mut attrs = Map::new();
        attrs.insert("os_name".into(), json!("Debian"));
        attrs.insert("memory_mb".into(), json!(65536));
        attrs.insert("listening_ports".into(), json!(["5432", "9100"]));

        let snap = LiveSnapshot {
            source: "glpi-agent-rs".into(),
            external_key: "prd-db-01.corp.local".into(),
            name: "prd-db-01".into(),
            ci_type_slug: "server".into(),
            attributes: attrs,
            observed_at: now,
        };

        // Missing in CMDB -> ShadowIt
        let shadow = evaluate_snapshot(None, &snap, &[]);
        assert_eq!(shadow.kind, DriftKind::ShadowIt);
        assert_eq!(
            shadow.proposal.as_ref().unwrap().action,
            ReconciliationAction::CreateCi
        );

        // Existing CI with diverged memory_mb and listening_ports -> AttributeDrift
        let ci = sample_ci();
        let drift = evaluate_snapshot(Some(&ci), &snap, &["listening_ports".into()]);
        assert_eq!(drift.kind, DriftKind::AttributeDrift);
        assert!(drift.diff.get("memory_mb").is_some());
        assert!(
            drift.diff.get("listening_ports").is_none(),
            "ignored_fields must be excluded from drift diff"
        );

        // Ignore both changed fields -> InSync
        let synced = evaluate_snapshot(
            Some(&ci),
            &snap,
            &["memory_mb".into(), "listening_ports".into()],
        );
        assert_eq!(synced.kind, DriftKind::InSync);
        assert!(synced.proposal.is_none());

        // Ghost CI detection (stale > 72h)
        let mut old_ci = ci;
        old_ci.last_seen_at = Some(now - chrono::Duration::hours(96));
        let ghosts = detect_ghost_cis(&[old_ci], now, 72);
        assert_eq!(ghosts.len(), 1);
        assert_eq!(ghosts[0].drift_kind, DriftKind::GhostCi);
        assert_eq!(ghosts[0].action, ReconciliationAction::MarkRetired);
    }

    #[test]
    fn dynatrace_ssrf_guard_and_parser() {
        assert!(validate_dynatrace_url("http://abc12345.live.dynatrace.com").is_err());
        assert!(validate_dynatrace_url("https://127.0.0.1/api").is_err());
        assert!(validate_dynatrace_url("https://10.0.0.5/api").is_err());
        assert!(validate_dynatrace_url("https://metadata.internal/api").is_err());
        assert!(validate_dynatrace_url("https://abc12345.live.dynatrace.com").is_ok());

        let payload = json!({
            "entities": [{
                "entityId": "HOST-12345",
                "displayName": "prd-app-01",
                "type": "HOST",
                "properties": {
                    "detectedName": "prd-app-01.corp.local",
                    "osType": "LINUX",
                    "osVersion": "Debian 12",
                    "cpuCores": 8,
                    "memoryTotal": 17179869184i64,
                    "ipAddress": ["10.10.2.15"]
                }
            }]
        });
        let snaps = parse_dynatrace_entities_v2(&payload, Utc::now()).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].external_key, "prd-app-01.corp.local");
        assert_eq!(snaps[0].ci_type_slug, "server");
        assert_eq!(snaps[0].attributes["cpu_cores"], json!(8));
        assert_eq!(snaps[0].attributes["memory_mb"], json!(16384));
    }
}
