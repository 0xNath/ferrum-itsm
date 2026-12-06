#![forbid(unsafe_code)]

//! Unconditional `SecretGuard` scrubbing and multi-format SIEM serialization:
//! JSON, CEF (Common Event Format), RFC 5424 Syslog, and Dynatrace Grail Log Ingest JSON.

use chrono::{DateTime, Utc};
use ferrum_blobs::{SecretGuard, SecretGuardPolicy};
use ferrum_core::AuditEntry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::compliance::{ComplianceMapping, map_compliance};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiemExportFormat {
    Json,
    Cef,
    Syslog,
    Grail,
}

impl SiemExportFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "cef" => Some(Self::Cef),
            "syslog" | "rfc5424" => Some(Self::Syslog),
            "grail" | "dynatrace" => Some(Self::Grail),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cef => "cef",
            Self::Syslog => "syslog",
            Self::Grail => "grail",
        }
    }

    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Json | Self::Grail => "application/json; charset=utf-8",
            Self::Cef | Self::Syslog => "text/plain; charset=utf-8",
        }
    }
}

/// Scrubbed, compliance-enriched audit record safe for external SIEM transmission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedAuditRecord {
    pub id: Uuid,
    pub seq: i64,
    pub actor_id: Option<Uuid>,
    pub entity_path: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub scrubbed_payload: String,
    pub redacted_secrets_count: usize,
    pub created_at: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub compliance: ComplianceMapping,
    pub legal_hold: bool,
    pub legal_hold_reason: Option<String>,
}

/// Unconditionally scrubs an `AuditEntry` through `SecretGuard` (Redact policy)
/// and enriches it with NIS2 / ISO 27001 / SOC 2 controls.
pub fn scrub_and_enrich(
    entry: &AuditEntry,
    legal_hold_reason: Option<String>,
) -> EnrichedAuditRecord {
    let guard = SecretGuard::new(SecretGuardPolicy::Redact);
    let payload_scan = guard.scan(&entry.payload_json);
    let target_scan = guard.scan(&entry.target_id);
    let action_scan = guard.scan(&entry.action);
    let redacted_count =
        payload_scan.findings.len() + target_scan.findings.len() + action_scan.findings.len();

    let compliance = map_compliance(entry);
    EnrichedAuditRecord {
        id: entry.id,
        seq: entry.seq,
        actor_id: entry.actor_id,
        entity_path: entry.entity_path.clone(),
        action: action_scan.output,
        target_type: entry.target_type.clone(),
        target_id: target_scan.output,
        scrubbed_payload: payload_scan.output,
        redacted_secrets_count: redacted_count,
        created_at: entry.created_at,
        prev_hash: entry.prev_hash.clone(),
        entry_hash: entry.entry_hash.clone(),
        compliance,
        legal_hold: legal_hold_reason.is_some(),
        legal_hold_reason,
    }
}

fn cef_escape_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn cef_escape_ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace(['\r', '\n'], " ")
}

fn sd_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
        .replace(['\r', '\n'], " ")
}

pub fn format_records(records: &[EnrichedAuditRecord], format: SiemExportFormat) -> String {
    match format {
        SiemExportFormat::Json => format_json(records),
        SiemExportFormat::Cef => format_cef(records),
        SiemExportFormat::Syslog => format_rfc5424_syslog(records),
        SiemExportFormat::Grail => format_dynatrace_grail(records),
    }
}

pub fn format_json(records: &[EnrichedAuditRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".into())
}

pub fn format_cef(records: &[EnrichedAuditRecord]) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut lines = Vec::with_capacity(records.len());
    for r in records {
        let sig = cef_escape_header(&r.action);
        let nis2 = cef_escape_ext(&r.compliance.nis2.join(";"));
        let iso = cef_escape_ext(&r.compliance.iso27001.join(";"));
        let soc2 = cef_escape_ext(&r.compliance.soc2.join(";"));
        let msg = cef_escape_ext(&r.scrubbed_payload);
        let actor = r
            .actor_id
            .map(|u| u.to_string())
            .unwrap_or_else(|| "system".into());
        lines.push(format!(
            "CEF:0|FerrumITSM|ferrum-itsm|{version}|{sig}|{sig}|{}|rt={} externalId={} suser={} cs1Label=entityPath cs1={} cs2Label=entryHash cs2={} cs3Label=compliance cs3={} / {} / {} legalHold={} msg={}",
            r.compliance.severity,
            r.created_at.timestamp_millis(),
            r.seq,
            cef_escape_ext(&actor),
            cef_escape_ext(&r.entity_path),
            cef_escape_ext(&r.entry_hash),
            nis2,
            iso,
            soc2,
            r.legal_hold,
            msg
        ));
    }
    lines.join("\n")
}

pub fn format_rfc5424_syslog(records: &[EnrichedAuditRecord]) -> String {
    let mut lines = Vec::with_capacity(records.len());
    for r in records {
        // Facility 10 (security/authpriv) * 8 + severity (Notice=5, Warning=4, Informational=6)
        let syslog_sev = if r.compliance.severity >= 7 {
            4
        } else if r.compliance.severity >= 5 {
            5
        } else {
            6
        };
        let pri = 10 * 8 + syslog_sev;
        let ts = r.created_at.to_rfc3339();
        let sd = format!(
            "[ferrum@32473 entity=\"{}\" action=\"{}\" category=\"{}\" hash=\"{}\" legalHold=\"{}\" nis2=\"{}\" iso27001=\"{}\" soc2=\"{}\"]",
            sd_escape(&r.entity_path),
            sd_escape(&r.action),
            sd_escape(r.compliance.category.as_str()),
            sd_escape(&r.entry_hash),
            r.legal_hold,
            sd_escape(&r.compliance.nis2.join(";")),
            sd_escape(&r.compliance.iso27001.join(";")),
            sd_escape(&r.compliance.soc2.join(";")),
        );
        let msg = r.scrubbed_payload.replace(['\r', '\n'], " ");
        lines.push(format!(
            "<{pri}>1 {ts} ferrum-itsm ferrum-siem - seq-{} {sd} {msg}",
            r.seq
        ));
    }
    lines.join("\n")
}

pub fn format_dynatrace_grail(records: &[EnrichedAuditRecord]) -> String {
    let items: Vec<serde_json::Value> = records
        .iter()
        .map(|r| {
            let level = if r.compliance.severity >= 7 {
                "WARN"
            } else {
                "INFO"
            };
            json!({
                "timestamp": r.created_at.to_rfc3339(),
                "content": format!("{} ({}:{}) {}", r.action, r.target_type, r.target_id, r.scrubbed_payload),
                "severity": level,
                "log.source": "ferrum-itsm",
                "service.name": "ferrum-itsm",
                "ferrum.audit_seq": r.seq,
                "ferrum.entity_path": r.entity_path,
                "ferrum.action": r.action,
                "ferrum.category": r.compliance.category.as_str(),
                "ferrum.entry_hash": r.entry_hash,
                "ferrum.legal_hold": r.legal_hold,
                "ferrum.redacted_secrets": r.redacted_secrets_count,
                "compliance.nis2": r.compliance.nis2,
                "compliance.iso27001": r.compliance.iso27001,
                "compliance.soc2": r.compliance.soc2,
            })
        })
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
}
