#![forbid(unsafe_code)]

//! `ferrum-siem`: Compliance-mapped (NIS2 / ISO 27001 / SOC 2) SIEM export,
//! unconditional `SecretGuard` scrubbing, retention + Legal Hold governance,
//! and SSRF-guarded outbound sinks backed by the SHA-256 audit hash chain.

pub mod compliance;
pub mod format;
pub mod retention;
pub mod sink;

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use ferrum_core::{
    AuditEntry, AuthorizedContext, AuthzError, DomainEvent, EntityPath, EventBus, HashChain,
    Permission,
};
use ferrum_db::{AuditRepo, DbError, EntityScope, NewAuditEntry, SiemLegalHoldRecord, SiemRepo};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

pub use compliance::{
    AuditCategory, ComplianceMapping, ComplianceSummary, map_compliance, summarize_compliance,
};
pub use format::{
    EnrichedAuditRecord, SiemExportFormat, format_cef, format_dynatrace_grail, format_json,
    format_records, format_rfc5424_syslog, scrub_and_enrich,
};
pub use retention::{RetentionDecision, RetentionPolicy, evaluate_retention};
pub use sink::{HttpSink, JsonlFileSink, MockSink, SiemSink, SyslogSink, SyslogTransport};

#[derive(Debug, Error)]
pub enum SiemError {
    #[error("authorization denied: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("sink delivery error: {0}")]
    Sink(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemDashboardSnapshot {
    pub chain_valid: bool,
    pub chain_error: Option<String>,
    pub compliance: ComplianceSummary,
    pub records: Vec<EnrichedAuditRecord>,
    pub legal_holds: Vec<SiemLegalHoldRecord>,
    pub retention_policy: RetentionPolicy,
}

#[derive(Clone)]
pub struct SiemService<R, B> {
    repo: Arc<R>,
    bus: Arc<B>,
    policy: RetentionPolicy,
}

impl<R, B> SiemService<R, B>
where
    R: AuditRepo + SiemRepo + 'static,
    B: EventBus + 'static,
{
    pub fn new(repo: Arc<R>, bus: Arc<B>, policy: RetentionPolicy) -> Self {
        Self { repo, bus, policy }
    }

    pub fn retention_policy(&self) -> RetentionPolicy {
        self.policy
    }

    fn require_read(&self, ctx: &AuthorizedContext) -> Result<(), SiemError> {
        if ctx.can_anywhere(Permission::SiemRead) || ctx.can_anywhere(Permission::AuditRead) {
            Ok(())
        } else {
            Err(SiemError::Authz(AuthzError::Forbidden {
                permission: Permission::SiemRead,
                entity_path: "/root/".into(),
            }))
        }
    }

    fn readable_scopes(ctx: &AuthorizedContext) -> Vec<EntityScope> {
        ctx.assignments
            .iter()
            .filter(|a| {
                a.permissions.contains(&Permission::SiemRead)
                    || a.permissions.contains(&Permission::AuditRead)
                    || a.permissions.contains(&Permission::SiemManage)
            })
            .map(|a| EntityScope {
                path: a.entity_path.as_str().to_string(),
                recursive: a.recursive,
            })
            .collect()
    }

    fn filter_entries_for_ctx(
        ctx: &AuthorizedContext,
        entries: Vec<AuditEntry>,
    ) -> Vec<AuditEntry> {
        entries
            .into_iter()
            .filter(|e| {
                EntityPath::parse(&e.entity_path).is_ok_and(|p| {
                    ctx.can(Permission::SiemRead, &p) || ctx.can(Permission::AuditRead, &p)
                })
            })
            .collect()
    }

    pub async fn dashboard(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<SiemDashboardSnapshot, SiemError> {
        self.require_read(ctx)?;
        let all_entries = self.repo.list_audit_entries().await?;
        let (chain_valid, chain_error) = match HashChain::verify(&all_entries) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };
        let scoped_entries = Self::filter_entries_for_ctx(ctx, all_entries);
        let scopes = Self::readable_scopes(ctx);
        let legal_holds = self.repo.list_legal_holds(&scopes).await?;
        let hold_map: HashMap<i64, String> = legal_holds
            .iter()
            .map(|h| (h.audit_seq, h.reason.clone()))
            .collect();

        let compliance = summarize_compliance(&scoped_entries);
        let records: Vec<EnrichedAuditRecord> = scoped_entries
            .iter()
            .map(|e| scrub_and_enrich(e, hold_map.get(&e.seq).cloned()))
            .collect();

        Ok(SiemDashboardSnapshot {
            chain_valid,
            chain_error,
            compliance,
            records,
            legal_holds,
            retention_policy: self.policy,
        })
    }

    pub async fn export(
        &self,
        ctx: &AuthorizedContext,
        format: SiemExportFormat,
    ) -> Result<String, SiemError> {
        let snap = self.dashboard(ctx).await?;
        Ok(format_records(&snap.records, format))
    }

    pub async fn place_legal_hold(
        &self,
        ctx: &AuthorizedContext,
        audit_seq: i64,
        reason: &str,
    ) -> Result<SiemLegalHoldRecord, SiemError> {
        if !ctx.can_anywhere(Permission::SiemManage) {
            return Err(SiemError::Authz(AuthzError::Forbidden {
                permission: Permission::SiemManage,
                entity_path: "/root/".into(),
            }));
        }
        let reason = reason.trim();
        if reason.is_empty() || reason.len() > 300 {
            return Err(SiemError::Validation(
                "legal hold reason must be 1..=300 characters".into(),
            ));
        }
        let entries = self.repo.list_audit_entries().await?;
        let target = entries.iter().find(|e| e.seq == audit_seq).ok_or_else(|| {
            SiemError::Validation(format!("audit entry seq={audit_seq} not found"))
        })?;
        let path = EntityPath::parse(&target.entity_path)
            .map_err(|e| SiemError::Validation(e.to_string()))?;
        ctx.require(Permission::SiemManage, &path)?;

        let now = Utc::now();
        let hold = SiemLegalHoldRecord {
            audit_seq,
            entity_path: target.entity_path.clone(),
            reason: reason.to_string(),
            placed_by: ctx.user_id,
            created_at: now,
        };
        self.repo.place_legal_hold(&hold).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: hold.entity_path.clone(),
                action: "siem.legal_hold_placed".into(),
                target_type: "audit_entry".into(),
                target_id: audit_seq.to_string(),
                payload_json: json!({ "audit_seq": audit_seq, "reason": hold.reason }).to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::SiemLegalHoldPlaced {
                audit_seq,
                entity_path: hold.entity_path.clone(),
                occurred_at: now,
            })
            .await;

        Ok(hold)
    }

    pub async fn remove_legal_hold(
        &self,
        ctx: &AuthorizedContext,
        audit_seq: i64,
    ) -> Result<bool, SiemError> {
        if !ctx.can_anywhere(Permission::SiemManage) {
            return Err(SiemError::Authz(AuthzError::Forbidden {
                permission: Permission::SiemManage,
                entity_path: "/root/".into(),
            }));
        }
        let Some(existing) = self.repo.get_legal_hold(audit_seq).await? else {
            return Ok(false);
        };
        let path = EntityPath::parse(&existing.entity_path)
            .map_err(|e| SiemError::Validation(e.to_string()))?;
        ctx.require(Permission::SiemManage, &path)?;
        let removed = self.repo.remove_legal_hold(audit_seq).await?;
        if removed {
            self.repo
                .append_audit(NewAuditEntry {
                    actor_id: Some(ctx.user_id),
                    entity_path: existing.entity_path,
                    action: "siem.legal_hold_removed".into(),
                    target_type: "audit_entry".into(),
                    target_id: audit_seq.to_string(),
                    payload_json: json!({ "audit_seq": audit_seq }).to_string(),
                    created_at: Utc::now(),
                })
                .await?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Duration;
    use ferrum_core::{Entity, InMemoryBus, RoleAssignment};
    use ferrum_db::{Database, EntityRepo, UserRecord, UserRepo};
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn unconditional_scrubbing_formats_legal_hold_and_sinks() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(32));
        let now = Utc::now();

        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();
        let admin = UserRecord {
            id: Uuid::new_v4(),
            username: "admin".into(),
            display_name: "Admin".into(),
            email: "admin@example.test".into(),
            password_hash: "$argon2id$stub".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&admin).await.unwrap();

        let ctx = AuthorizedContext::new(
            admin.id,
            "admin",
            "Admin",
            vec![RoleAssignment {
                user_id: admin.id,
                entity_id: root.id,
                entity_path: EntityPath::root(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::SiemRead,
                    Permission::SiemManage,
                    Permission::AuditRead,
                ]),
            }],
        );

        let leaked_token = "ghp_1234567890abcdef1234567890abcdef1234";
        let audit = db
            .append_audit(NewAuditEntry {
                actor_id: Some(admin.id),
                entity_path: "/root/".into(),
                action: "vault.burned".into(),
                target_type: "vault_secret".into(),
                target_id: "sec-1".into(),
                payload_json: format!(r#"{{"note":"token {leaked_token}"}}"#),
                created_at: now - Duration::days(2000),
            })
            .await
            .unwrap();

        let svc = SiemService::new(db.clone(), bus, RetentionPolicy::default());
        let hold = svc
            .place_legal_hold(&ctx, audit.seq, "NIS2 72h CSIRT investigation")
            .await
            .unwrap();

        // Legal hold MUST block purge even on a 2000-day-old record
        let dec = evaluate_retention(
            &audit,
            AuditCategory::SecretVault,
            Some(&hold),
            RetentionPolicy::default(),
            now,
        );
        assert!(matches!(dec, RetentionDecision::RetainLegalHold { .. }));

        // Without legal hold, 2000-day-old record is eligible for purge
        let dec_no_hold = evaluate_retention(
            &audit,
            AuditCategory::SecretVault,
            None,
            RetentionPolicy::default(),
            now,
        );
        assert!(matches!(
            dec_no_hold,
            RetentionDecision::EligibleForPurge { .. }
        ));

        // All 4 export formats MUST scrub the GitHub token unconditionally
        for fmt in [
            SiemExportFormat::Json,
            SiemExportFormat::Cef,
            SiemExportFormat::Syslog,
            SiemExportFormat::Grail,
        ] {
            let out = svc.export(&ctx, fmt).await.unwrap();
            assert!(!out.contains(leaked_token), "token leaked in {fmt:?}");
        }

        let snap = svc.dashboard(&ctx).await.unwrap();
        assert!(snap.chain_valid);
        assert_eq!(snap.compliance.coverage_pct, 100);
        assert!(!snap.compliance.nis2_controls.is_empty());
        assert!(!snap.compliance.iso27001_controls.is_empty());
        assert!(!snap.compliance.soc2_controls.is_empty());

        // MockSink & JsonlFileSink delivery
        let mock = MockSink::new();
        assert_eq!(
            mock.send_batch(&snap.records).await.unwrap(),
            snap.records.len()
        );
        assert_eq!(mock.delivered().len(), snap.records.len());

        let tmp = tempfile::tempdir().unwrap();
        let jsonl = JsonlFileSink::new(tmp.path().join("siem.jsonl"));
        assert_eq!(
            jsonl.send_batch(&snap.records).await.unwrap(),
            snap.records.len()
        );
        let written = std::fs::read_to_string(tmp.path().join("siem.jsonl")).unwrap();
        assert!(!written.contains(leaked_token));

        // SSRF guard on HttpSink rejects private/plaintext URLs
        assert!(
            HttpSink::new(
                "http://127.0.0.1:8080/ingest",
                None,
                SiemExportFormat::Grail,
                false
            )
            .is_err()
        );
        assert!(
            HttpSink::new(
                "https://abc12345.live.dynatrace.com/api/v2/logs/ingest",
                Some("dt0c01.test".into()),
                SiemExportFormat::Grail,
                false
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn legal_hold_rejects_unauthorized_before_existence_oracle() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(16));
        let svc = SiemService::new(db, bus, RetentionPolicy::default());

        let unauth_ctx = AuthorizedContext::new(Uuid::new_v4(), "req", "Requester", vec![]);

        // Missing SiemManage MUST fail with Authz (NOT Ok(false)!) even when seq does not exist.
        let rm_err = svc.remove_legal_hold(&unauth_ctx, 999_999).await;
        assert!(
            matches!(rm_err, Err(SiemError::Authz(_))),
            "remove_legal_hold must return Authz for unauthorized caller, got: {rm_err:?}"
        );

        // Missing SiemManage MUST fail with Authz (NOT Validation not-found!) on place_legal_hold.
        let place_err = svc.place_legal_hold(&unauth_ctx, 999_999, "probe").await;
        assert!(
            matches!(place_err, Err(SiemError::Authz(_))),
            "place_legal_hold must return Authz for unauthorized caller, got: {place_err:?}"
        );
    }
}
