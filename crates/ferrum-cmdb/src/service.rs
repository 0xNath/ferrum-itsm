#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use ferrum_core::{AuthorizedContext, AuthzError, DomainEvent, EventBus, Permission};
use ferrum_db::{AuditRepo, CmdbRepo, DbError, EntityRepo, NewAuditEntry, TicketRepo};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::drift::{DriftEvaluation, LiveSnapshot, evaluate_snapshot};
use crate::impact::{BlastRadiusReport, ImpactGraph};
use crate::ingest::AgentTelemetryPayload;
use crate::model::{
    CiItem, CiRelation, CiStatus, CiType, Criticality, DriftFinding, DriftKind,
    ReconciliationAction, RelationKind,
};
use crate::schema::{SchemaError, builtin_ci_types, validate_attributes};

fn require_anywhere(ctx: &AuthorizedContext, permission: Permission) -> Result<(), CmdbError> {
    if ctx.can_anywhere(permission) {
        Ok(())
    } else {
        Err(CmdbError::Authz(AuthzError::Forbidden {
            permission,
            entity_path: "/root/".into(),
        }))
    }
}

#[derive(Debug, Error)]
pub enum CmdbError {
    #[error("authorization error: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("schema validation error: {0}")]
    Schema(#[from] SchemaError),
    #[error("CI item not found")]
    CiNotFound,
    #[error("CI type '{0}' not found")]
    CiTypeNotFound(String),
    #[error("entity not found")]
    EntityNotFound,
    #[error("ticket not found")]
    TicketNotFound,
    #[error("CI relation not found")]
    RelationNotFound,
    #[error("drift finding not found")]
    FindingNotFound,
    #[error("validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone)]
pub struct CreateCiInput {
    pub entity_id: Uuid,
    pub ci_type_slug: String,
    pub name: String,
    pub external_key: String,
    pub status: CiStatus,
    pub criticality: Criticality,
    pub attributes: Value,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateCiInput {
    pub name: Option<String>,
    pub status: Option<CiStatus>,
    pub criticality: Option<Criticality>,
    pub attributes: Option<Value>,
}

#[derive(Debug, Clone, Default)]
pub struct CiListFilter {
    pub ci_type_slug: Option<String>,
    pub status: Option<CiStatus>,
    pub criticality: Option<Criticality>,
    pub q: Option<String>,
    pub entity_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileDecision {
    Approve,
    Dismiss,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiRelationDetail {
    pub id: Uuid,
    pub relation_kind: RelationKind,
    pub peer_ci_id: Uuid,
    pub peer_name: String,
    pub peer_type_slug: String,
    pub peer_criticality: Criticality,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestOutcome {
    pub entity_path: String,
    pub external_key: String,
    pub drift_kind: DriftKind,
    pub ci_id: Option<Uuid>,
    pub finding_id: Option<Uuid>,
}

#[derive(Clone)]
pub struct CmdbService<R, B> {
    repo: Arc<R>,
    bus: Arc<B>,
}

impl<R, B> CmdbService<R, B>
where
    R: EntityRepo + CmdbRepo + TicketRepo + AuditRepo + Send + Sync,
    B: EventBus + Send + Sync,
{
    pub fn new(repo: Arc<R>, bus: Arc<B>) -> Self {
        Self { repo, bus }
    }

    /// Idempotently seeds all built-in CI types (`server`, `workstation`, `network_device`,
    /// `business_service`, `application`, `certificate`, `license`).
    pub async fn seed_builtin_types(&self) -> Result<(), CmdbError> {
        for ct in builtin_ci_types() {
            let rec = ct.to_record().map_err(CmdbError::Validation)?;
            self.repo.upsert_ci_type(&rec).await?;
        }
        Ok(())
    }

    pub async fn list_ci_types(&self) -> Result<Vec<CiType>, CmdbError> {
        let recs = self.repo.list_ci_types().await?;
        recs.into_iter()
            .map(|r| CiType::from_record(r).map_err(CmdbError::Validation))
            .collect()
    }

    pub async fn create_ci(
        &self,
        ctx: &AuthorizedContext,
        input: CreateCiInput,
    ) -> Result<CiItem, CmdbError> {
        if input.name.trim().is_empty() {
            return Err(CmdbError::Validation("CI name must not be empty".into()));
        }
        if input.external_key.trim().is_empty() {
            return Err(CmdbError::Validation(
                "CI external_key must not be empty".into(),
            ));
        }

        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or(CmdbError::EntityNotFound)?;
        ctx.require(Permission::CmdbWrite, &entity.path)?;

        let ci_type_rec = self
            .repo
            .get_ci_type(&input.ci_type_slug)
            .await?
            .ok_or_else(|| CmdbError::CiTypeNotFound(input.ci_type_slug.clone()))?;
        let ci_type = CiType::from_record(ci_type_rec).map_err(CmdbError::Validation)?;
        validate_attributes(&ci_type, &input.attributes)?;

        let now = Utc::now();
        let ci = CiItem {
            id: Uuid::new_v4(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            ci_type_slug: ci_type.slug,
            name: input.name.trim().to_string(),
            external_key: input.external_key.trim().to_string(),
            status: input.status,
            criticality: input.criticality,
            attributes: input.attributes,
            last_seen_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let rec = ci.to_record().map_err(CmdbError::Validation)?;
        self.repo.create_ci(&rec).await?;

        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ci.entity_path.as_str().to_string(),
                action: "cmdb.ci_created".into(),
                target_type: "ci_item".into(),
                target_id: ci.id.to_string(),
                payload_json: json!({
                    "name": ci.name,
                    "ci_type": ci.ci_type_slug,
                    "external_key": ci.external_key,
                    "criticality": ci.criticality.as_str(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::CmdbCiCreated {
                ci_id: ci.id,
                entity_path: ci.entity_path.as_str().to_string(),
                ci_type_slug: ci.ci_type_slug.clone(),
                name: ci.name.clone(),
                occurred_at: now,
            })
            .await;
        self.bus
            .publish(DomainEvent::AuditRecorded {
                audit_id: audit.id,
                entity_path: audit.entity_path,
                action: audit.action,
                occurred_at: now,
            })
            .await;

        Ok(ci)
    }

    pub async fn get_ci(&self, ctx: &AuthorizedContext, id: Uuid) -> Result<CiItem, CmdbError> {
        require_anywhere(ctx, Permission::CmdbRead)?;
        let rec = self.repo.get_ci(id).await?.ok_or(CmdbError::CiNotFound)?;
        let ci = CiItem::from_record(rec).map_err(CmdbError::Validation)?;
        ctx.require(Permission::CmdbRead, &ci.entity_path)?;
        Ok(ci)
    }

    pub async fn list_cis(
        &self,
        ctx: &AuthorizedContext,
        filter: &CiListFilter,
    ) -> Result<Vec<CiItem>, CmdbError> {
        let q_lower = filter
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let entity_prefix = match filter
            .entity_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match ferrum_core::EntityPath::parse(raw) {
                Ok(p) => Some(p),
                Err(_) => return Ok(Vec::new()),
            },
            None => None,
        };

        let recs = self.repo.list_cis().await?;
        let mut out = Vec::new();
        for rec in recs {
            let ci = CiItem::from_record(rec).map_err(CmdbError::Validation)?;
            if !ctx.can(Permission::CmdbRead, &ci.entity_path) {
                continue;
            }
            if let Some(prefix) = &entity_prefix
                && !ci.entity_path.as_str().starts_with(prefix.as_str())
            {
                continue;
            }
            if let Some(needle) = &q_lower {
                let matches = ci.name.to_lowercase().contains(needle)
                    || ci.external_key.to_lowercase().contains(needle)
                    || ci.ci_type_slug.to_lowercase().contains(needle);
                if !matches {
                    continue;
                }
            }
            if let Some(slug) = &filter.ci_type_slug
                && !slug.is_empty()
                && &ci.ci_type_slug != slug
            {
                continue;
            }
            if let Some(status) = filter.status
                && ci.status != status
            {
                continue;
            }
            if let Some(crit) = filter.criticality
                && ci.criticality != crit
            {
                continue;
            }
            out.push(ci);
        }
        Ok(out)
    }

    pub async fn update_ci(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
        patch: UpdateCiInput,
    ) -> Result<CiItem, CmdbError> {
        require_anywhere(ctx, Permission::CmdbWrite)?;
        let rec = self.repo.get_ci(id).await?.ok_or(CmdbError::CiNotFound)?;
        let mut ci = CiItem::from_record(rec).map_err(CmdbError::Validation)?;
        ctx.require(Permission::CmdbWrite, &ci.entity_path)?;

        if let Some(name) = patch.name {
            if name.trim().is_empty() {
                return Err(CmdbError::Validation("CI name must not be empty".into()));
            }
            ci.name = name.trim().to_string();
        }
        if let Some(status) = patch.status {
            ci.status = status;
        }
        if let Some(crit) = patch.criticality {
            ci.criticality = crit;
        }
        if let Some(attrs) = patch.attributes {
            let ci_type_rec = self
                .repo
                .get_ci_type(&ci.ci_type_slug)
                .await?
                .ok_or_else(|| CmdbError::CiTypeNotFound(ci.ci_type_slug.clone()))?;
            let ci_type = CiType::from_record(ci_type_rec).map_err(CmdbError::Validation)?;
            validate_attributes(&ci_type, &attrs)?;
            ci.attributes = attrs;
        }
        let now = Utc::now();
        ci.updated_at = now;

        let updated_rec = ci.to_record().map_err(CmdbError::Validation)?;
        self.repo.update_ci(&updated_rec).await?;

        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ci.entity_path.as_str().to_string(),
                action: "cmdb.ci_updated".into(),
                target_type: "ci_item".into(),
                target_id: ci.id.to_string(),
                payload_json: json!({
                    "name": ci.name,
                    "status": ci.status.as_str(),
                    "criticality": ci.criticality.as_str(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::CmdbCiUpdated {
                ci_id: ci.id,
                entity_path: ci.entity_path.as_str().to_string(),
                name: ci.name.clone(),
                status: ci.status.as_str().to_string(),
                occurred_at: now,
            })
            .await;
        self.bus
            .publish(DomainEvent::AuditRecorded {
                audit_id: audit.id,
                entity_path: audit.entity_path,
                action: audit.action,
                occurred_at: now,
            })
            .await;

        Ok(ci)
    }

    pub async fn add_relation(
        &self,
        ctx: &AuthorizedContext,
        source_ci_id: Uuid,
        target_ci_id: Uuid,
        relation_kind: RelationKind,
    ) -> Result<CiRelation, CmdbError> {
        require_anywhere(ctx, Permission::CmdbWrite)?;
        if source_ci_id == target_ci_id {
            return Err(CmdbError::Validation(
                "self-referential CI relations are not allowed".into(),
            ));
        }

        let src_rec = self
            .repo
            .get_ci(source_ci_id)
            .await?
            .ok_or(CmdbError::CiNotFound)?;
        let dst_rec = self
            .repo
            .get_ci(target_ci_id)
            .await?
            .ok_or(CmdbError::CiNotFound)?;
        let src = CiItem::from_record(src_rec).map_err(CmdbError::Validation)?;
        let dst = CiItem::from_record(dst_rec).map_err(CmdbError::Validation)?;

        ctx.require(Permission::CmdbWrite, &src.entity_path)?;
        ctx.require(Permission::CmdbWrite, &dst.entity_path)?;

        let now = Utc::now();
        let rel = CiRelation {
            id: Uuid::new_v4(),
            source_ci_id,
            target_ci_id,
            relation_kind,
            created_at: now,
        };
        self.repo.create_ci_relation(&rel.to_record()).await?;

        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: src.entity_path.as_str().to_string(),
                action: "cmdb.relation_added".into(),
                target_type: "ci_relation".into(),
                target_id: rel.id.to_string(),
                payload_json: json!({
                    "source_ci_id": source_ci_id,
                    "target_ci_id": target_ci_id,
                    "relation_kind": relation_kind.as_str(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::CmdbRelationAdded {
                relation_id: rel.id,
                source_ci_id,
                target_ci_id,
                relation_kind: relation_kind.as_str().to_string(),
                entity_path: src.entity_path.as_str().to_string(),
                occurred_at: now,
            })
            .await;
        self.bus
            .publish(DomainEvent::AuditRecorded {
                audit_id: audit.id,
                entity_path: audit.entity_path,
                action: audit.action,
                occurred_at: now,
            })
            .await;

        Ok(rel)
    }

    pub async fn remove_relation(
        &self,
        ctx: &AuthorizedContext,
        relation_id: Uuid,
    ) -> Result<(), CmdbError> {
        require_anywhere(ctx, Permission::CmdbWrite)?;
        let rec = self
            .repo
            .get_ci_relation(relation_id)
            .await?
            .ok_or(CmdbError::RelationNotFound)?;
        let src_rec = self
            .repo
            .get_ci(rec.source_ci_id)
            .await?
            .ok_or(CmdbError::CiNotFound)?;
        let dst_rec = self
            .repo
            .get_ci(rec.target_ci_id)
            .await?
            .ok_or(CmdbError::CiNotFound)?;
        let src = CiItem::from_record(src_rec).map_err(CmdbError::Validation)?;
        let dst = CiItem::from_record(dst_rec).map_err(CmdbError::Validation)?;

        ctx.require(Permission::CmdbWrite, &src.entity_path)?;
        ctx.require(Permission::CmdbWrite, &dst.entity_path)?;

        if self.repo.delete_ci_relation(relation_id).await? {
            let now = Utc::now();
            let audit = self
                .repo
                .append_audit(NewAuditEntry {
                    actor_id: Some(ctx.user_id),
                    entity_path: src.entity_path.as_str().to_string(),
                    action: "cmdb.relation_removed".into(),
                    target_type: "ci_relation".into(),
                    target_id: relation_id.to_string(),
                    payload_json: json!({
                        "source_ci_id": rec.source_ci_id,
                        "target_ci_id": rec.target_ci_id,
                        "relation_kind": rec.relation_kind,
                    })
                    .to_string(),
                    created_at: now,
                })
                .await?;
            self.bus
                .publish(DomainEvent::AuditRecorded {
                    audit_id: audit.id,
                    entity_path: audit.entity_path,
                    action: audit.action,
                    occurred_at: now,
                })
                .await;
        }
        Ok(())
    }

    /// Returns `(upstream, downstream)` relations for a CI visible to `ctx`.
    /// - `upstream`: CIs that `ci_id` depends on / runs on (`source == ci_id`)
    /// - `downstream`: CIs that depend on / run on `ci_id` (`target == ci_id`)
    pub async fn list_relations_for_ci(
        &self,
        ctx: &AuthorizedContext,
        ci_id: Uuid,
    ) -> Result<(Vec<CiRelationDetail>, Vec<CiRelationDetail>), CmdbError> {
        let _ = self.get_ci(ctx, ci_id).await?;
        let visible_cis = self.list_cis(ctx, &CiListFilter::default()).await?;
        let by_id: HashMap<Uuid, CiItem> = visible_cis.into_iter().map(|c| (c.id, c)).collect();

        let rel_recs = self.repo.list_ci_relations().await?;
        let mut upstream = Vec::new();
        let mut downstream = Vec::new();

        for rec in rel_recs {
            let rel = CiRelation::from_record(rec).map_err(CmdbError::Validation)?;
            if rel.source_ci_id == ci_id
                && let Some(peer) = by_id.get(&rel.target_ci_id)
            {
                upstream.push(CiRelationDetail {
                    id: rel.id,
                    relation_kind: rel.relation_kind,
                    peer_ci_id: peer.id,
                    peer_name: peer.name.clone(),
                    peer_type_slug: peer.ci_type_slug.clone(),
                    peer_criticality: peer.criticality,
                });
            }
            if rel.target_ci_id == ci_id
                && let Some(peer) = by_id.get(&rel.source_ci_id)
            {
                downstream.push(CiRelationDetail {
                    id: rel.id,
                    relation_kind: rel.relation_kind,
                    peer_ci_id: peer.id,
                    peer_name: peer.name.clone(),
                    peer_type_slug: peer.ci_type_slug.clone(),
                    peer_criticality: peer.criticality,
                });
            }
        }

        Ok((upstream, downstream))
    }

    pub async fn compute_ci_impact(
        &self,
        ctx: &AuthorizedContext,
        root_ci_ids: &[Uuid],
        max_depth: usize,
    ) -> Result<BlastRadiusReport, CmdbError> {
        for &id in root_ci_ids {
            let _ = self.get_ci(ctx, id).await?;
        }
        let visible_cis = self.list_cis(ctx, &CiListFilter::default()).await?;
        let rel_recs = self.repo.list_ci_relations().await?;
        let mut rels = Vec::with_capacity(rel_recs.len());
        for rec in rel_recs {
            rels.push(CiRelation::from_record(rec).map_err(CmdbError::Validation)?);
        }
        let graph = ImpactGraph::build(&visible_cis, &rels);
        Ok(graph.compute_blast_radius(root_ci_ids, max_depth))
    }

    pub async fn link_ci_to_ticket(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        ci_id: Uuid,
    ) -> Result<BlastRadiusReport, CmdbError> {
        require_anywhere(ctx, Permission::TicketWrite)?;
        require_anywhere(ctx, Permission::CmdbRead)?;
        let ticket = self
            .repo
            .get_ticket(ticket_id)
            .await?
            .ok_or(CmdbError::TicketNotFound)?;
        let ticket_entity = ferrum_core::EntityPath::parse(&ticket.entity_path)
            .map_err(|e| CmdbError::Validation(e.to_string()))?;
        ctx.require(Permission::TicketWrite, &ticket_entity)?;

        let ci = self.get_ci(ctx, ci_id).await?;
        let now = Utc::now();
        self.repo.link_ticket_ci(ticket_id, ci.id, now).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ticket.entity_path.clone(),
                action: "cmdb.ticket_linked".into(),
                target_type: "ticket".into(),
                target_id: ticket_id.to_string(),
                payload_json: json!({
                    "ci_id": ci.id,
                    "ci_name": ci.name,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        let (_, report) = self.list_cis_for_ticket(ctx, ticket_id).await?;
        Ok(report)
    }

    pub async fn unlink_ci_from_ticket(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        ci_id: Uuid,
    ) -> Result<BlastRadiusReport, CmdbError> {
        require_anywhere(ctx, Permission::TicketWrite)?;
        require_anywhere(ctx, Permission::CmdbWrite)?;
        let ticket = self
            .repo
            .get_ticket(ticket_id)
            .await?
            .ok_or(CmdbError::TicketNotFound)?;
        let ticket_entity = ferrum_core::EntityPath::parse(&ticket.entity_path)
            .map_err(|e| CmdbError::Validation(e.to_string()))?;
        ctx.require(Permission::TicketWrite, &ticket_entity)?;

        let ci = self.get_ci(ctx, ci_id).await?;
        ctx.require(Permission::CmdbWrite, &ci.entity_path)?;

        let removed = self.repo.unlink_ticket_ci(ticket_id, ci.id).await?;
        if removed {
            let now = Utc::now();
            self.repo
                .append_audit(NewAuditEntry {
                    actor_id: Some(ctx.user_id),
                    entity_path: ticket.entity_path.clone(),
                    action: "cmdb.ticket_ci_unlinked".into(),
                    target_type: "ticket".into(),
                    target_id: ticket_id.to_string(),
                    payload_json: json!({
                        "ci_id": ci.id,
                        "ci_name": ci.name,
                    })
                    .to_string(),
                    created_at: now,
                })
                .await?;
        }

        let (_, report) = self.list_cis_for_ticket(ctx, ticket_id).await?;
        Ok(report)
    }

    pub async fn list_cis_for_ticket(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
    ) -> Result<(Vec<CiItem>, BlastRadiusReport), CmdbError> {
        let recs = self.repo.list_cis_for_ticket(ticket_id).await?;
        let mut linked = Vec::new();
        for rec in recs {
            let ci = CiItem::from_record(rec).map_err(CmdbError::Validation)?;
            if ctx.can(Permission::CmdbRead, &ci.entity_path) {
                linked.push(ci);
            }
        }
        let roots: Vec<Uuid> = linked.iter().map(|c| c.id).collect();
        let report = if roots.is_empty() {
            BlastRadiusReport {
                root_ci_ids: Vec::new(),
                impacted_ci_ids: Vec::new(),
                impacted_business_services: Vec::new(),
                highest_criticality: Criticality::Low,
                dependency_paths: Vec::new(),
                impact_score: 0,
            }
        } else {
            self.compute_ci_impact(ctx, &roots, 8).await?
        };
        Ok((linked, report))
    }

    pub async fn list_ticket_ids_for_ci(
        &self,
        ctx: &AuthorizedContext,
        ci_id: Uuid,
    ) -> Result<Vec<Uuid>, CmdbError> {
        let _ = self.get_ci(ctx, ci_id).await?;
        Ok(self.repo.list_ticket_ids_for_ci(ci_id).await?)
    }

    /// Ingests an authenticated `glpi-agent-rs` telemetry payload for `entity_path`.
    /// Never blind-deletes or silently overwrites CIs: any Shadow IT or AttributeDrift
    /// is persisted as an `open` HITL `DriftFinding` for explicit operator review.
    pub async fn ingest_agent_telemetry(
        &self,
        entity_path: &str,
        payload: &AgentTelemetryPayload,
        ignored_fields: &[String],
    ) -> Result<IngestOutcome, CmdbError> {
        if payload.hostname.trim().is_empty() {
            return Err(CmdbError::Validation("hostname must not be empty".into()));
        }
        let snapshot = payload.to_live_snapshot();
        self.ingest_live_snapshot(entity_path, &payload.agent_id, &snapshot, ignored_fields)
            .await
    }

    /// Generic live snapshot ingestion (shared by `glpi-agent-rs` and Dynatrace read-only sync).
    pub async fn ingest_live_snapshot(
        &self,
        entity_path: &str,
        source_agent_id: &str,
        snapshot: &LiveSnapshot,
        ignored_fields: &[String],
    ) -> Result<IngestOutcome, CmdbError> {
        let entity = self
            .repo
            .get_entity_by_path(entity_path)
            .await?
            .ok_or(CmdbError::EntityNotFound)?;

        let existing = self
            .repo
            .get_ci_by_external_key(entity.id, &snapshot.external_key)
            .await?
            .map(|r| CiItem::from_record(r).map_err(CmdbError::Validation))
            .transpose()?;

        let eval: DriftEvaluation = evaluate_snapshot(existing.as_ref(), snapshot, ignored_fields);
        let now = Utc::now();
        let mut finding_id = None;
        let ci_id = existing.as_ref().map(|c| c.id);

        if let Some(mut ci) = existing {
            ci.last_seen_at = Some(snapshot.observed_at);
            ci.updated_at = now;
            let rec = ci.to_record().map_err(CmdbError::Validation)?;
            self.repo.update_ci(&rec).await?;
        }

        if let Some(proposal) = eval.proposal {
            let finding = DriftFinding {
                id: Uuid::new_v4(),
                entity_id: entity.id,
                entity_path: entity.path.clone(),
                ci_id: proposal.ci_id,
                external_key: proposal.external_key.clone(),
                ci_name: proposal.ci_name.clone(),
                ci_type_slug: proposal.ci_type_slug.clone(),
                source: proposal.source.clone(),
                drift_kind: proposal.drift_kind,
                proposed_action: proposal.action,
                diff: proposal.diff,
                status: "open".into(),
                detected_at: now,
                resolved_at: None,
                resolved_by: None,
            };
            let rec = finding.to_record().map_err(CmdbError::Validation)?;
            self.repo.create_drift_finding(&rec).await?;
            finding_id = Some(finding.id);

            self.bus
                .publish(DomainEvent::CmdbDriftDetected {
                    finding_id: finding.id,
                    entity_path: entity.path.as_str().to_string(),
                    drift_kind: finding.drift_kind.as_str().to_string(),
                    external_key: finding.external_key.clone(),
                    occurred_at: now,
                })
                .await;
        }

        let drift_count = usize::from(finding_id.is_some());
        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: None,
                entity_path: entity.path.as_str().to_string(),
                action: "cmdb.agent_ingested".into(),
                target_type: "ci_item".into(),
                target_id: ci_id
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| snapshot.external_key.clone()),
                payload_json: json!({
                    "agent_id": source_agent_id,
                    "source": snapshot.source,
                    "external_key": snapshot.external_key,
                    "drift_kind": eval.kind.as_str(),
                    "finding_id": finding_id,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::CmdbAgentIngested {
                agent_id: source_agent_id.to_string(),
                entity_path: entity.path.as_str().to_string(),
                external_key: snapshot.external_key.clone(),
                drift_count,
                occurred_at: now,
            })
            .await;
        self.bus
            .publish(DomainEvent::AuditRecorded {
                audit_id: audit.id,
                entity_path: audit.entity_path,
                action: audit.action,
                occurred_at: now,
            })
            .await;

        Ok(IngestOutcome {
            entity_path: entity.path.as_str().to_string(),
            external_key: snapshot.external_key.clone(),
            drift_kind: eval.kind,
            ci_id,
            finding_id,
        })
    }

    pub async fn list_drift_findings(
        &self,
        ctx: &AuthorizedContext,
        status: Option<&str>,
    ) -> Result<Vec<DriftFinding>, CmdbError> {
        let recs = self.repo.list_drift_findings(status).await?;
        let mut out = Vec::new();
        for rec in recs {
            let f = DriftFinding::from_record(rec).map_err(CmdbError::Validation)?;
            if ctx.can(Permission::CmdbRead, &f.entity_path) {
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Explicit human-in-the-loop (HITL) reconciliation of a drift/Shadow IT finding.
    /// Enforces `Permission::CmdbReconcile` on the finding's entity path, never deletes
    /// any CI, and records a tamper-evident SHA-256 audit entry (`cmdb.drift_reconciled`).
    pub async fn reconcile_drift(
        &self,
        ctx: &AuthorizedContext,
        finding_id: Uuid,
        decision: ReconcileDecision,
    ) -> Result<DriftFinding, CmdbError> {
        require_anywhere(ctx, Permission::CmdbReconcile)?;
        let rec = self
            .repo
            .get_drift_finding(finding_id)
            .await?
            .ok_or(CmdbError::FindingNotFound)?;
        let mut finding = DriftFinding::from_record(rec).map_err(CmdbError::Validation)?;
        ctx.require(Permission::CmdbReconcile, &finding.entity_path)?;

        if finding.status != "open" {
            return Err(CmdbError::Validation(format!(
                "drift finding is already '{}'",
                finding.status
            )));
        }

        let now = Utc::now();
        let applied_action: String = match decision {
            ReconcileDecision::Dismiss => {
                finding.status = "dismissed".into();
                finding.resolved_at = Some(now);
                finding.resolved_by = Some(ctx.user_id);
                "dismissed".into()
            }
            ReconcileDecision::Approve => {
                match finding.proposed_action {
                    ReconciliationAction::CreateCi => {
                        let observed_attrs = finding
                            .diff
                            .get("observed_attributes")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        let ci_type_rec = self
                            .repo
                            .get_ci_type(&finding.ci_type_slug)
                            .await?
                            .ok_or_else(|| {
                                CmdbError::CiTypeNotFound(finding.ci_type_slug.clone())
                            })?;
                        let ci_type =
                            CiType::from_record(ci_type_rec).map_err(CmdbError::Validation)?;
                        validate_attributes(&ci_type, &observed_attrs)?;

                        let new_ci = CiItem {
                            id: Uuid::new_v4(),
                            entity_id: finding.entity_id,
                            entity_path: finding.entity_path.clone(),
                            ci_type_slug: finding.ci_type_slug.clone(),
                            name: finding.ci_name.clone(),
                            external_key: finding.external_key.clone(),
                            status: CiStatus::Active,
                            criticality: Criticality::Medium,
                            attributes: observed_attrs,
                            last_seen_at: Some(now),
                            created_at: now,
                            updated_at: now,
                        };
                        let ci_rec = new_ci.to_record().map_err(CmdbError::Validation)?;
                        self.repo.create_ci(&ci_rec).await?;
                        finding.ci_id = Some(new_ci.id);
                    }
                    ReconciliationAction::UpdateAttributes => {
                        let target_ci_id = finding.ci_id.ok_or(CmdbError::CiNotFound)?;
                        let ci_rec = self
                            .repo
                            .get_ci(target_ci_id)
                            .await?
                            .ok_or(CmdbError::CiNotFound)?;
                        let mut ci = CiItem::from_record(ci_rec).map_err(CmdbError::Validation)?;
                        let mut merged =
                            ci.attributes.as_object().cloned().unwrap_or_else(Map::new);
                        if let Some(diff_map) = finding.diff.as_object() {
                            for (k, entry) in diff_map {
                                if let Some(obs) = entry.get("observed") {
                                    merged.insert(k.clone(), obs.clone());
                                }
                            }
                        }
                        let merged_val = Value::Object(merged);
                        let ci_type_rec = self
                            .repo
                            .get_ci_type(&ci.ci_type_slug)
                            .await?
                            .ok_or_else(|| CmdbError::CiTypeNotFound(ci.ci_type_slug.clone()))?;
                        let ci_type =
                            CiType::from_record(ci_type_rec).map_err(CmdbError::Validation)?;
                        validate_attributes(&ci_type, &merged_val)?;

                        ci.attributes = merged_val;
                        ci.updated_at = now;
                        let upd_rec = ci.to_record().map_err(CmdbError::Validation)?;
                        self.repo.update_ci(&upd_rec).await?;
                    }
                    ReconciliationAction::MarkRetired => {
                        let target_ci_id = finding.ci_id.ok_or(CmdbError::CiNotFound)?;
                        let ci_rec = self
                            .repo
                            .get_ci(target_ci_id)
                            .await?
                            .ok_or(CmdbError::CiNotFound)?;
                        let mut ci = CiItem::from_record(ci_rec).map_err(CmdbError::Validation)?;
                        ci.status = CiStatus::Retired;
                        ci.updated_at = now;
                        let upd_rec = ci.to_record().map_err(CmdbError::Validation)?;
                        self.repo.update_ci(&upd_rec).await?;
                    }
                    ReconciliationAction::Ignore => {}
                }
                finding.status = "approved".into();
                finding.resolved_at = Some(now);
                finding.resolved_by = Some(ctx.user_id);
                finding.proposed_action.as_str().to_string()
            }
        };

        let updated_finding_rec = finding.to_record().map_err(CmdbError::Validation)?;
        self.repo.update_drift_finding(&updated_finding_rec).await?;

        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: finding.entity_path.as_str().to_string(),
                action: "cmdb.drift_reconciled".into(),
                target_type: "cmdb_drift_finding".into(),
                target_id: finding.id.to_string(),
                payload_json: json!({
                    "drift_kind": finding.drift_kind.as_str(),
                    "action": applied_action,
                    "status": finding.status,
                    "ci_id": finding.ci_id,
                    "external_key": finding.external_key,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::CmdbDriftReconciled {
                finding_id: finding.id,
                entity_path: finding.entity_path.as_str().to_string(),
                action: applied_action,
                occurred_at: now,
            })
            .await;
        self.bus
            .publish(DomainEvent::AuditRecorded {
                audit_id: audit.id,
                entity_path: audit.entity_path,
                action: audit.action,
                occurred_at: now,
            })
            .await;

        Ok(finding)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::{Entity, EntityPath, HashChain, InMemoryBus, RoleAssignment};
    use ferrum_db::{Database, UserRepo};

    use super::*;

    fn ctx_for(user_id: Uuid, entity: &Entity, perms: &[Permission]) -> AuthorizedContext {
        AuthorizedContext::new(
            user_id,
            "tester",
            "Tester",
            vec![RoleAssignment {
                user_id,
                entity_id: entity.id,
                entity_path: entity.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: perms.iter().copied().collect::<BTreeSet<_>>(),
            }],
        )
    }

    #[tokio::test]
    async fn cmdb_service_enforces_rbac_hitl_reconciliation_and_audit_chain() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::default());
        let svc = CmdbService::new(db.clone(), bus);
        svc.seed_builtin_types().await.unwrap();

        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: Utc::now(),
        };
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "fr".into(),
            name: "France".into(),
            path: root.path.child_path("fr").unwrap(),
            created_at: Utc::now(),
        };
        let de = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "de".into(),
            name: "Germany".into(),
            path: root.path.child_path("de").unwrap(),
            created_at: Utc::now(),
        };
        db.create_entity(&root).await.unwrap();
        db.create_entity(&fr).await.unwrap();
        db.create_entity(&de).await.unwrap();

        let fr_user_id = Uuid::new_v4();
        let fr_user_rec = ferrum_db::UserRecord {
            id: fr_user_id,
            username: "fr-op".into(),
            display_name: "FR Op".into(),
            email: "fr@example.test".into(),
            password_hash: "$argon2id$stub".into(),
            active: true,
            created_at: Utc::now(),
        };
        db.create_user(&fr_user_rec).await.unwrap();

        let fr_writer = ctx_for(
            fr_user_id,
            &fr,
            &[Permission::CmdbRead, Permission::CmdbWrite],
        );
        let de_reader = ctx_for(Uuid::new_v4(), &de, &[Permission::CmdbRead]);

        // Schema validation rejects wrong type before DB insert
        assert!(matches!(
            svc.create_ci(
                &fr_writer,
                CreateCiInput {
                    entity_id: fr.id,
                    ci_type_slug: "server".into(),
                    name: "bad-srv".into(),
                    external_key: "bad-srv.local".into(),
                    status: CiStatus::Active,
                    criticality: Criticality::High,
                    attributes: json!({"cpu_cores": "not-an-int"}),
                }
            )
            .await,
            Err(CmdbError::Schema(_))
        ));

        // Create server & business service in FR
        let db_ci = svc
            .create_ci(
                &fr_writer,
                CreateCiInput {
                    entity_id: fr.id,
                    ci_type_slug: "server".into(),
                    name: "prd-db-01".into(),
                    external_key: "prd-db-01.fr.local".into(),
                    status: CiStatus::Active,
                    criticality: Criticality::Critical,
                    attributes: json!({"os_name": "Debian", "memory_mb": 32768}),
                },
            )
            .await
            .unwrap();
        let erp_ci = svc
            .create_ci(
                &fr_writer,
                CreateCiInput {
                    entity_id: fr.id,
                    ci_type_slug: "business_service".into(),
                    name: "ERP Billing".into(),
                    external_key: "erp-billing".into(),
                    status: CiStatus::Active,
                    criticality: Criticality::Critical,
                    attributes: json!({"sla_tier": "platinum"}),
                },
            )
            .await
            .unwrap();
        svc.add_relation(&fr_writer, erp_ci.id, db_ci.id, RelationKind::DependsOn)
            .await
            .unwrap();

        // Entity isolation: DE reader cannot see FR CIs
        assert!(
            svc.list_cis(&de_reader, &CiListFilter::default())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            svc.get_ci(&de_reader, db_ci.id).await,
            Err(CmdbError::Authz(_))
        ));

        // Impact graph
        let report = svc
            .compute_ci_impact(&fr_writer, &[db_ci.id], 5)
            .await
            .unwrap();
        assert_eq!(report.impacted_business_services.len(), 1);
        assert_eq!(report.impacted_business_services[0].name, "ERP Billing");

        // Agent telemetry detects Shadow IT without auto-creating CI
        let shadow_payload = AgentTelemetryPayload {
            agent_id: "agent-01".into(),
            hostname: "rogue-gpu-01".into(),
            fqdn: Some("rogue-gpu-01.fr.local".into()),
            serial: None,
            os_name: Some("Ubuntu".into()),
            os_version: Some("24.04".into()),
            cpu_cores: Some(32),
            memory_mb: Some(131072),
            ip_addresses: vec!["10.10.9.99".into()],
            listening_ports: vec![22, 8888],
            storage_summary: None,
            container_runtime: Some("docker".into()),
            cert_alerts: vec![],
            tags: vec!["unmanaged".into()],
            observed_at: Utc::now(),
        };
        let ingest = svc
            .ingest_agent_telemetry("/root/fr/", &shadow_payload, &[])
            .await
            .unwrap();
        assert_eq!(ingest.drift_kind, DriftKind::ShadowIt);
        let finding_id = ingest.finding_id.expect("drift finding persisted");

        // Reconcile requires Permission::CmdbReconcile
        assert!(matches!(
            svc.reconcile_drift(&fr_writer, finding_id, ReconcileDecision::Approve)
                .await,
            Err(CmdbError::Authz(_))
        ));

        // With CmdbReconcile, approving CreateCi creates the CI and logs SHA-256 audit
        let fr_reconciler = ctx_for(
            fr_user_id,
            &fr,
            &[
                Permission::CmdbRead,
                Permission::CmdbWrite,
                Permission::CmdbReconcile,
            ],
        );
        let reconciled = svc
            .reconcile_drift(&fr_reconciler, finding_id, ReconcileDecision::Approve)
            .await
            .unwrap();
        assert_eq!(reconciled.status, "approved");
        assert!(reconciled.ci_id.is_some());

        let chain = db.list_audit_entries().await.unwrap();
        assert!(chain.len() >= 5);
        HashChain::verify(&chain).unwrap();
    }
}
