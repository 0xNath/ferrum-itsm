#![forbid(unsafe_code)]

//! Compliance control mapping for NIS2 (EU 2022/2555 Art. 21.2),
//! ISO/IEC 27001:2022 (Annex A.5 / A.8), and SOC 2 Trust Services Criteria (CC6 / CC7 / CC8).

use std::collections::BTreeSet;

use ferrum_core::AuditEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditCategory {
    Authentication,
    AccessControl,
    IncidentManagement,
    ChangeManagement,
    SecretVault,
    AssetCmdb,
    SovereignAi,
    ComplianceGovernance,
    GeneralOperations,
}

impl AuditCategory {
    pub fn is_security_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Authentication
                | Self::AccessControl
                | Self::SecretVault
                | Self::ComplianceGovernance
                | Self::IncidentManagement
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::AccessControl => "access_control",
            Self::IncidentManagement => "incident_management",
            Self::ChangeManagement => "change_management",
            Self::SecretVault => "secret_vault",
            Self::AssetCmdb => "asset_cmdb",
            Self::SovereignAi => "sovereign_ai",
            Self::ComplianceGovernance => "compliance_governance",
            Self::GeneralOperations => "general_operations",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceMapping {
    pub category: AuditCategory,
    /// CEF severity 0..=10
    pub severity: u8,
    pub nis2: Vec<String>,
    pub iso27001: Vec<String>,
    pub soc2: Vec<String>,
}

/// Maps any Ferrum `AuditEntry` action to structured NIS2, ISO/IEC 27001:2022, and SOC 2 controls.
pub fn map_compliance(entry: &AuditEntry) -> ComplianceMapping {
    let a = entry.action.as_str();
    if a.starts_with("vault.") {
        let severity = match a {
            "vault.burned" | "vault.breakglass_approved" => 7,
            "vault.expired" => 5,
            _ => 6,
        };
        return ComplianceMapping {
            category: AuditCategory::SecretVault,
            severity,
            nis2: vec![
                "NIS2 Art. 21.2(h) Cryptography & Encryption".into(),
                "NIS2 Art. 21.2(i) Access Control & Asset Management".into(),
            ],
            iso27001: vec![
                "ISO27001 A.8.24 Use of Cryptography".into(),
                "ISO27001 A.5.17 Authentication Information".into(),
                "ISO27001 A.8.15 Logging".into(),
            ],
            soc2: vec![
                "SOC2 CC6.1 Logical Access Security".into(),
                "SOC2 CC6.7 Encryption of Data".into(),
            ],
        };
    }
    if a.starts_with("siem.") || a.starts_with("audit.") {
        return ComplianceMapping {
            category: AuditCategory::ComplianceGovernance,
            severity: 6,
            nis2: vec![
                "NIS2 Art. 21.2(b) Incident Handling".into(),
                "NIS2 Art. 21.2(f) Effectiveness Assessment".into(),
            ],
            iso27001: vec![
                "ISO27001 A.8.15 Logging".into(),
                "ISO27001 A.5.28 Collection of Evidence".into(),
            ],
            soc2: vec![
                "SOC2 CC7.2 System Monitoring".into(),
                "SOC2 CC7.3 Security Event Evaluation".into(),
            ],
        };
    }
    if a.starts_with("auth.") || a.starts_with("oidc.") || a.starts_with("session.") {
        return ComplianceMapping {
            category: AuditCategory::Authentication,
            severity: 5,
            nis2: vec![
                "NIS2 Art. 21.2(i) Access Control".into(),
                "NIS2 Art. 21.2(j) Multi-Factor & Continuous Auth".into(),
            ],
            iso27001: vec![
                "ISO27001 A.5.15 Access Control".into(),
                "ISO27001 A.8.5 Secure Authentication".into(),
            ],
            soc2: vec![
                "SOC2 CC6.1 Logical Access Security".into(),
                "SOC2 CC6.2 User Registration & Auth".into(),
            ],
        };
    }
    if a.starts_with("role.") || a.starts_with("entity.") || a.starts_with("user.") {
        return ComplianceMapping {
            category: AuditCategory::AccessControl,
            severity: 6,
            nis2: vec!["NIS2 Art. 21.2(i) Access Control Policies".into()],
            iso27001: vec![
                "ISO27001 A.5.15 Access Control".into(),
                "ISO27001 A.5.18 Access Rights".into(),
            ],
            soc2: vec![
                "SOC2 CC6.2 User Provisioning".into(),
                "SOC2 CC6.3 Role-Based Access".into(),
            ],
        };
    }
    if a.starts_with("workflow.") || a.starts_with("change.") || a.starts_with("project.") {
        return ComplianceMapping {
            category: AuditCategory::ChangeManagement,
            severity: 5,
            nis2: vec!["NIS2 Art. 21.2(e) System Acquisition, Development & Maintenance".into()],
            iso27001: vec![
                "ISO27001 A.8.32 Change Management".into(),
                "ISO27001 A.8.15 Logging".into(),
            ],
            soc2: vec![
                "SOC2 CC8.1 Change Management".into(),
                "SOC2 CC7.2 System Monitoring".into(),
            ],
        };
    }
    if a.starts_with("cmdb.") {
        return ComplianceMapping {
            category: AuditCategory::AssetCmdb,
            severity: 4,
            nis2: vec![
                "NIS2 Art. 21.2(a) Risk Analysis & Asset Inventory".into(),
                "NIS2 Art. 21.2(d) Supply Chain Security".into(),
            ],
            iso27001: vec![
                "ISO27001 A.5.9 Inventory of Information & Assets".into(),
                "ISO27001 A.8.9 Configuration Management".into(),
            ],
            soc2: vec![
                "SOC2 CC6.1 Asset Scope".into(),
                "SOC2 CC7.1 Configuration & Drift Detection".into(),
            ],
        };
    }
    if a.starts_with("ai.") {
        return ComplianceMapping {
            category: AuditCategory::SovereignAi,
            severity: 4,
            nis2: vec![
                "NIS2 Art. 21.2(a) Risk Analysis".into(),
                "NIS2 Art. 21.2(d) Supply Chain & Data Sovereignty".into(),
            ],
            iso27001: vec![
                "ISO27001 A.5.12 Classification of Information".into(),
                "ISO27001 A.8.12 Data Leakage Prevention".into(),
            ],
            soc2: vec![
                "SOC2 CC6.1 Logical Access".into(),
                "SOC2 CC6.7 Confidentiality & Transmission".into(),
            ],
        };
    }
    if a.starts_with("ticket.") {
        return ComplianceMapping {
            category: AuditCategory::IncidentManagement,
            severity: 4,
            nis2: vec!["NIS2 Art. 21.2(b) Incident Handling".into()],
            iso27001: vec![
                "ISO27001 A.5.24 Incident Management Planning".into(),
                "ISO27001 A.5.26 Response to Security Incidents".into(),
            ],
            soc2: vec![
                "SOC2 CC7.3 Security Event Evaluation".into(),
                "SOC2 CC7.4 Incident Response".into(),
            ],
        };
    }

    ComplianceMapping {
        category: AuditCategory::GeneralOperations,
        severity: 3,
        nis2: vec!["NIS2 Art. 21.2(a) Security Governance".into()],
        iso27001: vec!["ISO27001 A.8.15 Logging".into()],
        soc2: vec!["SOC2 CC7.2 System Monitoring".into()],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceSummary {
    pub total_events: usize,
    pub mapped_events: usize,
    pub coverage_pct: u8,
    pub nis2_controls: Vec<String>,
    pub iso27001_controls: Vec<String>,
    pub soc2_controls: Vec<String>,
}

pub fn summarize_compliance(entries: &[AuditEntry]) -> ComplianceSummary {
    let mut nis2 = BTreeSet::new();
    let mut iso = BTreeSet::new();
    let mut soc2 = BTreeSet::new();
    let mut mapped = 0usize;

    for e in entries {
        let m = map_compliance(e);
        if !m.nis2.is_empty() || !m.iso27001.is_empty() || !m.soc2.is_empty() {
            mapped += 1;
        }
        nis2.extend(m.nis2);
        iso.extend(m.iso27001);
        soc2.extend(m.soc2);
    }

    let coverage_pct = if entries.is_empty() {
        100
    } else {
        ((mapped * 100) / entries.len()).min(100) as u8
    };

    ComplianceSummary {
        total_events: entries.len(),
        mapped_events: mapped,
        coverage_pct,
        nis2_controls: nis2.into_iter().collect(),
        iso27001_controls: iso.into_iter().collect(),
        soc2_controls: soc2.into_iter().collect(),
    }
}
