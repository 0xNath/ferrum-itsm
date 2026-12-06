#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::{Duration, Utc};
use ferrum_core::{AuthorizedContext, AuthzError, DomainEvent, EventBus, Permission};
use ferrum_db::{
    AuditRepo, DbError, EntityRepo, EntityScope, FollowupRecord, NewAuditEntry, QuickView,
    TicketRepo, TicketSearchFilter,
};
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use crate::model::{Followup, Impact, Priority, Ticket, TicketKind, TicketStatus, Urgency};
use crate::sla::{SlaPolicy, SlaStatus};

#[derive(Debug, Error)]
pub enum TicketError {
    #[error("authorization error: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("ticket not found")]
    NotFound,
    #[error("entity not found")]
    EntityNotFound,
    #[error("invalid state transition from {from} to {to}")]
    InvalidTransition {
        from: TicketStatus,
        to: TicketStatus,
    },
    #[error("validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone)]
pub struct CreateTicketInput {
    pub entity_id: Uuid,
    pub kind: TicketKind,
    pub impact: Impact,
    pub urgency: Urgency,
    pub title: String,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateTicketDetailsInput {
    pub title: Option<String>,
    pub description: Option<String>,
    pub kind: Option<TicketKind>,
    pub impact: Option<Impact>,
    pub urgency: Option<Urgency>,
}

/// Search criteria accepted by [`TicketService::search`]. Entity visibility is never
/// part of the request: it is always derived from the caller's `AuthorizedContext`.
#[derive(Debug, Clone, Default)]
pub struct TicketSearchRequest {
    pub q: Option<String>,
    pub status: Option<TicketStatus>,
    pub priority: Option<Priority>,
    pub kind: Option<TicketKind>,
    pub view: QuickView,
    /// Only tickets the caller opened (self-service portal).
    pub requested_by_me: bool,
    pub limit: Option<i64>,
}

/// Maximum ticket title length in Unicode scalar values.
pub const MAX_TICKET_TITLE_CHARS: usize = 300;
/// Maximum ticket description size in bytes (128 KiB).
pub const MAX_TICKET_DESCRIPTION_BYTES: usize = 128 * 1024;
/// Maximum followup body size in bytes (64 KiB).
pub const MAX_FOLLOWUP_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct TicketService<R, B> {
    repo: Arc<R>,
    bus: Arc<B>,
    sla_policy: SlaPolicy,
}

impl<R, B> TicketService<R, B>
where
    R: EntityRepo + TicketRepo + AuditRepo + Send + Sync,
    B: EventBus + Send + Sync,
{
    pub fn new(repo: Arc<R>, bus: Arc<B>, sla_policy: SlaPolicy) -> Self {
        Self {
            repo,
            bus,
            sla_policy,
        }
    }

    pub fn sla_policy(&self) -> SlaPolicy {
        self.sla_policy
    }

    pub async fn create_ticket(
        &self,
        ctx: &AuthorizedContext,
        input: CreateTicketInput,
    ) -> Result<Ticket, TicketError> {
        let trimmed_title = input.title.trim();
        if trimmed_title.is_empty() {
            return Err(TicketError::Validation("title must not be empty".into()));
        }
        if trimmed_title.chars().count() > MAX_TICKET_TITLE_CHARS {
            return Err(TicketError::Validation(format!(
                "title exceeds maximum {MAX_TICKET_TITLE_CHARS} characters"
            )));
        }
        let trimmed_desc = input.description.trim();
        if trimmed_desc.len() > MAX_TICKET_DESCRIPTION_BYTES {
            return Err(TicketError::Validation(format!(
                "description exceeds maximum {MAX_TICKET_DESCRIPTION_BYTES} bytes"
            )));
        }
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or(TicketError::EntityNotFound)?;
        ctx.require(Permission::TicketWrite, &entity.path)?;

        let now = Utc::now();
        let priority = Priority::from_matrix(input.impact, input.urgency);
        let (tto_due_at, ttr_due_at) = self.sla_policy.deadlines(now, priority);

        let mut ticket = Ticket {
            id: Uuid::new_v4(),
            number: 0,
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            kind: input.kind,
            status: TicketStatus::New,
            priority,
            impact: input.impact,
            urgency: input.urgency,
            title: trimmed_title.to_string(),
            description: trimmed_desc.to_string(),
            requester_id: ctx.user_id,
            assignee_id: None,
            tto_due_at,
            ttr_due_at,
            pending_started_at: None,
            pending_total_secs: 0,
            created_at: now,
            updated_at: now,
            resolved_at: None,
        };

        let mut rec = ticket.to_record();
        self.repo.create_ticket(&mut rec).await?;
        ticket.number = rec.number;

        let audit = self
            .repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "ticket.create".into(),
                target_type: "ticket".into(),
                target_id: ticket.id.to_string(),
                payload_json: json!({
                    "number": ticket.number,
                    "kind": ticket.kind.as_str(),
                    "priority": ticket.priority.as_str(),
                    "title": ticket.title,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::TicketCreated {
                ticket_id: ticket.id,
                entity_path: ticket.entity_path.as_str().to_string(),
                title: ticket.title.clone(),
                priority: ticket.priority.as_str().to_string(),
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

        Ok(ticket)
    }

    pub async fn list_tickets(&self, ctx: &AuthorizedContext) -> Result<Vec<Ticket>, TicketError> {
        let records = self.repo.list_tickets().await?;
        let mut out = Vec::new();
        for rec in records {
            let ticket = Ticket::from_record(rec).map_err(TicketError::Validation)?;
            if ctx.can(Permission::TicketRead, &ticket.entity_path) {
                out.push(ticket);
            }
        }
        Ok(out)
    }

    /// ACL-first search. The repository only ever sees the entity scopes granted by
    /// `ticket:read` to `ctx` (deny by default), and every hit is re-checked against
    /// the context. The index contains titles, descriptions and PUBLIC followups
    /// only, so private technician notes are unreachable through search.
    pub async fn search(
        &self,
        ctx: &AuthorizedContext,
        req: TicketSearchRequest,
    ) -> Result<Vec<Ticket>, TicketError> {
        let mut scopes: Vec<EntityScope> = Vec::new();
        for a in &ctx.assignments {
            if !a.permissions.contains(&Permission::TicketRead) {
                continue;
            }
            let scope = EntityScope {
                path: a.entity_path.as_str().to_string(),
                recursive: a.recursive,
            };
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        let filter = TicketSearchFilter {
            q: req.q.filter(|q| !q.trim().is_empty()),
            status: req.status.map(|s| s.as_str().to_string()),
            priority: req.priority.map(|p| p.as_str().to_string()),
            kind: req.kind.map(|k| k.as_str().to_string()),
            quick_view: req.view,
            viewer_id: Some(ctx.user_id),
            requester_id: req.requested_by_me.then_some(ctx.user_id),
            scopes,
            limit: req.limit,
        };
        let records = self.repo.search_tickets(&filter).await?;
        let now = Utc::now();
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let ticket = Ticket::from_record(rec).map_err(TicketError::Validation)?;
            if !ctx.can(Permission::TicketRead, &ticket.entity_path) {
                continue;
            }
            if req.view == QuickView::SlaRisk {
                let eval = self.sla_policy.evaluate(&ticket, now);
                if ticket.status.is_terminal() || eval.ttr_status == SlaStatus::OnTrack {
                    continue;
                }
            }
            out.push(ticket);
        }
        Ok(out)
    }

    pub async fn get_ticket(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
    ) -> Result<Ticket, TicketError> {
        let rec = self
            .repo
            .get_ticket(ticket_id)
            .await?
            .ok_or(TicketError::NotFound)?;
        let ticket = Ticket::from_record(rec).map_err(TicketError::Validation)?;
        ctx.require(Permission::TicketRead, &ticket.entity_path)?;
        Ok(ticket)
    }

    pub async fn update_status(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        new_status: TicketStatus,
    ) -> Result<Ticket, TicketError> {
        let mut ticket = self.get_ticket(ctx, ticket_id).await?;
        ctx.require(Permission::TicketWrite, &ticket.entity_path)?;

        if !ticket.status.can_transition_to(new_status) {
            return Err(TicketError::InvalidTransition {
                from: ticket.status,
                to: new_status,
            });
        }

        let now = Utc::now();
        // Pause SLA clock when entering Pending; resume and extend TTR when leaving Pending.
        if new_status == TicketStatus::Pending && ticket.pending_started_at.is_none() {
            ticket.pending_started_at = Some(now);
        } else if new_status != TicketStatus::Pending
            && let Some(started) = ticket.pending_started_at.take()
        {
            let paused_secs = (now - started).num_seconds().max(0);
            ticket.pending_total_secs += paused_secs;
            ticket.ttr_due_at += Duration::seconds(paused_secs);
        }

        if new_status.is_terminal() && ticket.resolved_at.is_none() {
            ticket.resolved_at = Some(now);
        } else if !new_status.is_terminal() {
            ticket.resolved_at = None;
        }

        let prev_status = ticket.status;
        ticket.status = new_status;
        ticket.updated_at = now;

        self.repo.update_ticket(&ticket.to_record()).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ticket.entity_path.as_str().to_string(),
                action: "ticket.status_change".into(),
                target_type: "ticket".into(),
                target_id: ticket.id.to_string(),
                payload_json: json!({
                    "from": prev_status.as_str(),
                    "to": new_status.as_str(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::TicketUpdated {
                ticket_id: ticket.id,
                entity_path: ticket.entity_path.as_str().to_string(),
                status: ticket.status.as_str().to_string(),
                assignee_id: ticket.assignee_id,
                occurred_at: now,
            })
            .await;

        Ok(ticket)
    }

    pub async fn update_details(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        input: UpdateTicketDetailsInput,
    ) -> Result<Ticket, TicketError> {
        let mut ticket = self.get_ticket(ctx, ticket_id).await?;
        ctx.require(Permission::TicketWrite, &ticket.entity_path)?;

        let old_priority = ticket.priority;
        if let Some(raw_title) = input.title {
            let trimmed = raw_title.trim();
            if trimmed.is_empty() {
                return Err(TicketError::Validation("title must not be empty".into()));
            }
            if trimmed.chars().count() > MAX_TICKET_TITLE_CHARS {
                return Err(TicketError::Validation(format!(
                    "title exceeds maximum {MAX_TICKET_TITLE_CHARS} characters"
                )));
            }
            ticket.title = trimmed.to_string();
        }
        if let Some(raw_desc) = input.description {
            let trimmed = raw_desc.trim();
            if trimmed.len() > MAX_TICKET_DESCRIPTION_BYTES {
                return Err(TicketError::Validation(format!(
                    "description exceeds maximum {MAX_TICKET_DESCRIPTION_BYTES} bytes"
                )));
            }
            ticket.description = trimmed.to_string();
        }
        if let Some(kind) = input.kind {
            ticket.kind = kind;
        }
        if let Some(impact) = input.impact {
            ticket.impact = impact;
        }
        if let Some(urgency) = input.urgency {
            ticket.urgency = urgency;
        }

        ticket.priority = Priority::from_matrix(ticket.impact, ticket.urgency);
        if ticket.priority != old_priority {
            let (tto, ttr) = self
                .sla_policy
                .deadlines(ticket.created_at, ticket.priority);
            ticket.tto_due_at = tto;
            ticket.ttr_due_at = ttr;
        }

        let now = Utc::now();
        ticket.updated_at = now;
        self.repo.update_ticket(&ticket.to_record()).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ticket.entity_path.as_str().to_string(),
                action: "ticket.update".into(),
                target_type: "ticket".into(),
                target_id: ticket.id.to_string(),
                payload_json: json!({
                    "kind": ticket.kind.as_str(),
                    "impact": ticket.impact.as_str(),
                    "urgency": ticket.urgency.as_str(),
                    "priority": ticket.priority.as_str(),
                    "title": ticket.title,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::TicketUpdated {
                ticket_id: ticket.id,
                entity_path: ticket.entity_path.as_str().to_string(),
                status: ticket.status.as_str().to_string(),
                assignee_id: ticket.assignee_id,
                occurred_at: now,
            })
            .await;

        Ok(ticket)
    }

    pub async fn assign_ticket(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        assignee_id: Option<Uuid>,
    ) -> Result<Ticket, TicketError> {
        let mut ticket = self.get_ticket(ctx, ticket_id).await?;
        ctx.require(Permission::TicketAssign, &ticket.entity_path)?;

        let now = Utc::now();
        ticket.assignee_id = assignee_id;
        if assignee_id.is_some() && ticket.status == TicketStatus::New {
            ticket.status = TicketStatus::Assigned;
        }
        ticket.updated_at = now;

        self.repo.update_ticket(&ticket.to_record()).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ticket.entity_path.as_str().to_string(),
                action: "ticket.assign".into(),
                target_type: "ticket".into(),
                target_id: ticket.id.to_string(),
                payload_json: json!({ "assignee_id": assignee_id }).to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::TicketUpdated {
                ticket_id: ticket.id,
                entity_path: ticket.entity_path.as_str().to_string(),
                status: ticket.status.as_str().to_string(),
                assignee_id: ticket.assignee_id,
                occurred_at: now,
            })
            .await;

        Ok(ticket)
    }

    pub async fn add_followup(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
        body: String,
        is_private: bool,
    ) -> Result<Followup, TicketError> {
        let trimmed_body = body.trim();
        if trimmed_body.is_empty() {
            return Err(TicketError::Validation(
                "followup body must not be empty".into(),
            ));
        }
        if trimmed_body.len() > MAX_FOLLOWUP_BODY_BYTES {
            return Err(TicketError::Validation(format!(
                "followup body exceeds maximum {MAX_FOLLOWUP_BODY_BYTES} bytes"
            )));
        }
        let ticket = self.get_ticket(ctx, ticket_id).await?;
        ctx.require(Permission::TicketWrite, &ticket.entity_path)?;
        if is_private {
            ctx.require(Permission::TicketReadPrivate, &ticket.entity_path)?;
        }

        let now = Utc::now();
        let rec = FollowupRecord {
            id: Uuid::new_v4(),
            ticket_id: ticket.id,
            author_id: ctx.user_id,
            author_name: ctx.display_name.clone(),
            body: trimmed_body.to_string(),
            is_private,
            created_at: now,
        };
        self.repo.add_followup(&rec).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: ticket.entity_path.as_str().to_string(),
                action: "ticket.followup_add".into(),
                target_type: "ticket".into(),
                target_id: ticket.id.to_string(),
                payload_json: json!({
                    "followup_id": rec.id,
                    "is_private": is_private,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::TicketFollowupAdded {
                ticket_id: ticket.id,
                followup_id: rec.id,
                entity_path: ticket.entity_path.as_str().to_string(),
                author_name: rec.author_name.clone(),
                is_private,
                occurred_at: now,
            })
            .await;

        Ok(Followup::from(rec))
    }

    pub async fn list_followups(
        &self,
        ctx: &AuthorizedContext,
        ticket_id: Uuid,
    ) -> Result<Vec<Followup>, TicketError> {
        let ticket = self.get_ticket(ctx, ticket_id).await?;
        let can_read_private = ctx.can(Permission::TicketReadPrivate, &ticket.entity_path);
        let records = self.repo.list_followups(ticket.id).await?;
        Ok(records
            .into_iter()
            .filter(|f| !f.is_private || can_read_private)
            .map(Followup::from)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::{Entity, EntityPath, InMemoryBus, RoleAssignment};
    use ferrum_db::{Database, UserRecord, UserRepo};

    use super::*;

    #[tokio::test]
    async fn private_followups_are_strictly_hidden_from_requesters() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::default());
        let svc = TicketService::new(db.clone(), bus.clone(), SlaPolicy::default());

        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: Utc::now(),
        };
        db.create_entity(&root).await.unwrap();

        let tech_id = Uuid::new_v4();
        let req_id = Uuid::new_v4();
        for (id, name) in [(tech_id, "tech"), (req_id, "req")] {
            db.create_user(&UserRecord {
                id,
                username: name.into(),
                display_name: name.into(),
                email: format!("{name}@test.local"),
                password_hash: "$argon2id$x".into(),
                active: true,
                created_at: Utc::now(),
            })
            .await
            .unwrap();
        }

        let tech_ctx = AuthorizedContext::new(
            tech_id,
            "tech",
            "Tech User",
            vec![RoleAssignment {
                user_id: tech_id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: Permission::all(),
            }],
        );
        let req_ctx = AuthorizedContext::new(
            req_id,
            "req",
            "Requester",
            vec![RoleAssignment {
                user_id: req_id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: false,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
            }],
        );

        let ticket = svc
            .create_ticket(
                &req_ctx,
                CreateTicketInput {
                    entity_id: root.id,
                    kind: TicketKind::Incident,
                    impact: Impact::High,
                    urgency: Urgency::High,
                    title: "VPN unreachable".into(),
                    description: "Cannot connect from Paris office".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(ticket.priority, Priority::Critical);

        // Requester cannot post a private followup
        assert!(
            svc.add_followup(&req_ctx, ticket.id, "Internal note".into(), true)
                .await
                .is_err()
        );

        // Tech posts both public and private followups
        svc.add_followup(&tech_ctx, ticket.id, "Looking into it".into(), false)
            .await
            .unwrap();
        svc.add_followup(
            &tech_ctx,
            ticket.id,
            "Internal: firewall cert expired".into(),
            true,
        )
        .await
        .unwrap();

        let tech_view = svc.list_followups(&tech_ctx, ticket.id).await.unwrap();
        assert_eq!(tech_view.len(), 2);

        let req_view = svc.list_followups(&req_ctx, ticket.id).await.unwrap();
        assert_eq!(req_view.len(), 1);
        assert!(!req_view[0].is_private);
        assert_eq!(req_view[0].body, "Looking into it");
    }

    fn ctx_for(
        id: Uuid,
        name: &str,
        entity: &Entity,
        recursive: bool,
        permissions: BTreeSet<Permission>,
    ) -> AuthorizedContext {
        AuthorizedContext::new(
            id,
            name,
            name,
            vec![RoleAssignment {
                user_id: id,
                entity_id: entity.id,
                entity_path: entity.path.clone(),
                recursive,
                role_id: Uuid::new_v4(),
                permissions,
            }],
        )
    }

    #[tokio::test]
    async fn search_isolates_entities_hides_private_notes_and_filters_sla_risk() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::default());
        let svc = TicketService::new(db.clone(), bus, SlaPolicy::default());

        let mut entities = Vec::new();
        let corp = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "corp".into(),
            name: "Corp".into(),
            path: EntityPath::parse("/root/corp/").unwrap(),
            created_at: Utc::now(),
        };
        db.create_entity(&corp).await.unwrap();
        for slug in ["fr", "de"] {
            let e = Entity {
                id: Uuid::new_v4(),
                parent_id: Some(corp.id),
                slug: slug.into(),
                name: slug.into(),
                path: corp.path.child_path(slug).unwrap(),
                created_at: Utc::now(),
            };
            db.create_entity(&e).await.unwrap();
            entities.push(e);
        }
        let (fr, de) = (entities[0].clone(), entities[1].clone());

        let mut users = Vec::new();
        for name in ["tech-fr", "req-fr", "tech-de"] {
            let id = Uuid::new_v4();
            db.create_user(&UserRecord {
                id,
                username: name.into(),
                display_name: name.into(),
                email: format!("{name}@test.local"),
                password_hash: "$argon2id$x".into(),
                active: true,
                created_at: Utc::now(),
            })
            .await
            .unwrap();
            users.push(id);
        }
        let tech_perms = Permission::all();
        let req_perms = BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]);
        let tech_fr = ctx_for(users[0], "tech-fr", &fr, true, tech_perms.clone());
        let req_fr = ctx_for(users[1], "req-fr", &fr, false, req_perms);
        let tech_de = ctx_for(users[2], "tech-de", &de, true, tech_perms);

        let input = |entity: &Entity, title: &str| CreateTicketInput {
            entity_id: entity.id,
            kind: TicketKind::Incident,
            impact: Impact::Medium,
            urgency: Urgency::Medium,
            title: title.into(),
            description: "Shared word: gateway".into(),
        };
        let t_fr = svc
            .create_ticket(&tech_fr, input(&fr, "Paris gateway down"))
            .await
            .unwrap();
        let t_de = svc
            .create_ticket(&tech_de, input(&de, "Berlin gateway down"))
            .await
            .unwrap();
        svc.add_followup(
            &tech_fr,
            t_fr.id,
            "Visible to the requester: rebooting".into(),
            false,
        )
        .await
        .unwrap();
        svc.add_followup(
            &tech_fr,
            t_fr.id,
            "Private: kryptonite credential leak".into(),
            true,
        )
        .await
        .unwrap();

        let q = |text: &str| TicketSearchRequest {
            q: Some(text.into()),
            ..Default::default()
        };

        // Cross-entity isolation, whoever searches.
        let hits = svc.search(&req_fr, q("gateway")).await.unwrap();
        assert_eq!(hits.iter().map(|t| t.id).collect::<Vec<_>>(), vec![t_fr.id]);
        let hits = svc.search(&tech_de, q("gateway")).await.unwrap();
        assert_eq!(hits.iter().map(|t| t.id).collect::<Vec<_>>(), vec![t_de.id]);
        assert!(svc.search(&tech_de, q("paris")).await.unwrap().is_empty());

        // Public followups are searchable, private ones never are, for anybody.
        assert_eq!(svc.search(&req_fr, q("rebooting")).await.unwrap().len(), 1);
        assert!(
            svc.search(&req_fr, q("kryptonite"))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            svc.search(&tech_fr, q("kryptonite"))
                .await
                .unwrap()
                .is_empty()
        );

        // A context without any ticket:read grant sees nothing at all.
        let nobody = ctx_for(
            Uuid::new_v4(),
            "nobody",
            &fr,
            true,
            BTreeSet::from([Permission::AuditRead]),
        );
        assert!(svc.search(&nobody, q("gateway")).await.unwrap().is_empty());
        assert!(
            svc.search(&nobody, TicketSearchRequest::default())
                .await
                .unwrap()
                .is_empty()
        );

        // Quick views: "mine" and "unassigned", then SLA risk after a missed deadline.
        let mine = TicketSearchRequest {
            view: QuickView::Mine,
            ..Default::default()
        };
        assert_eq!(svc.search(&tech_fr, mine).await.unwrap().len(), 1);
        let unassigned = TicketSearchRequest {
            view: QuickView::Unassigned,
            ..Default::default()
        };
        assert_eq!(svc.search(&tech_fr, unassigned).await.unwrap().len(), 1);

        let risk = TicketSearchRequest {
            view: QuickView::SlaRisk,
            ..Default::default()
        };
        assert!(svc.search(&tech_fr, risk.clone()).await.unwrap().is_empty());
        let mut late = t_fr.clone();
        late.ttr_due_at = Utc::now() - Duration::hours(1);
        late.updated_at = Utc::now();
        db.update_ticket(&late.to_record()).await.unwrap();
        let hits = svc.search(&tech_fr, risk.clone()).await.unwrap();
        assert_eq!(hits.iter().map(|t| t.id).collect::<Vec<_>>(), vec![t_fr.id]);
        // ... and resolving it removes it from the view again.
        svc.update_status(&tech_fr, t_fr.id, TicketStatus::Resolved)
            .await
            .unwrap();
        assert!(svc.search(&tech_fr, risk).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn create_ticket_and_followup_enforce_size_bounds() {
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
        let user = UserRecord {
            id: Uuid::new_v4(),
            username: "bounds-tester".into(),
            display_name: "Bounds Tester".into(),
            email: "bounds@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&user).await.unwrap();
        let ctx = ctx_for(
            user.id,
            "bounds-tester",
            &root,
            true,
            BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
        );
        let svc = TicketService::new(db, bus, SlaPolicy::default());

        let title_err = svc
            .create_ticket(
                &ctx,
                CreateTicketInput {
                    entity_id: root.id,
                    kind: TicketKind::Incident,
                    impact: Impact::Low,
                    urgency: Urgency::Low,
                    title: "a".repeat(MAX_TICKET_TITLE_CHARS + 1),
                    description: "ok".into(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(title_err, TicketError::Validation(_)));

        let desc_err = svc
            .create_ticket(
                &ctx,
                CreateTicketInput {
                    entity_id: root.id,
                    kind: TicketKind::Incident,
                    impact: Impact::Low,
                    urgency: Urgency::Low,
                    title: "Valid title".into(),
                    description: "b".repeat(MAX_TICKET_DESCRIPTION_BYTES + 1),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(desc_err, TicketError::Validation(_)));

        let ticket = svc
            .create_ticket(
                &ctx,
                CreateTicketInput {
                    entity_id: root.id,
                    kind: TicketKind::Incident,
                    impact: Impact::Low,
                    urgency: Urgency::Low,
                    title: "Valid title".into(),
                    description: "Valid description".into(),
                },
            )
            .await
            .unwrap();

        let followup_err = svc
            .add_followup(
                &ctx,
                ticket.id,
                "c".repeat(MAX_FOLLOWUP_BODY_BYTES + 1),
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(followup_err, TicketError::Validation(_)));
    }

    #[tokio::test]
    async fn update_details_recomputes_priority_enforces_rbac_and_audits() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(16));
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
        let tech = UserRecord {
            id: Uuid::new_v4(),
            username: "tech".into(),
            display_name: "Tech".into(),
            email: "tech@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let reader = UserRecord {
            id: Uuid::new_v4(),
            username: "reader".into(),
            display_name: "Reader".into(),
            email: "reader@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&tech).await.unwrap();
        db.create_user(&reader).await.unwrap();

        let tech_ctx = ctx_for(
            tech.id,
            "tech",
            &root,
            true,
            BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
        );
        let read_only_ctx = ctx_for(
            reader.id,
            "reader",
            &root,
            true,
            BTreeSet::from([Permission::TicketRead]),
        );
        let svc = TicketService::new(db.clone(), bus, SlaPolicy::default());

        let ticket = svc
            .create_ticket(
                &tech_ctx,
                CreateTicketInput {
                    entity_id: root.id,
                    kind: TicketKind::Request,
                    impact: Impact::Low,
                    urgency: Urgency::Low,
                    title: "Initial title".into(),
                    description: "Initial desc".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(ticket.priority, Priority::Low);

        let err = svc
            .update_details(
                &read_only_ctx,
                ticket.id,
                UpdateTicketDetailsInput {
                    impact: Some(Impact::High),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, TicketError::Authz(_)));

        let updated = svc
            .update_details(
                &tech_ctx,
                ticket.id,
                UpdateTicketDetailsInput {
                    title: Some("  Updated outage title  ".into()),
                    description: Some("Updated description".into()),
                    kind: Some(TicketKind::Incident),
                    impact: Some(Impact::High),
                    urgency: Some(Urgency::High),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.title, "Updated outage title");
        assert_eq!(updated.description, "Updated description");
        assert_eq!(updated.kind, TicketKind::Incident);
        assert_eq!(updated.priority, Priority::Critical);
        assert!(updated.ttr_due_at < ticket.ttr_due_at);

        let audit = db.list_audit_entries().await.unwrap();
        ferrum_core::HashChain::verify(&audit).unwrap();
        assert!(audit.iter().any(|e| e.action == "ticket.update"));
    }
}
