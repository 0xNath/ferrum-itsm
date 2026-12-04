#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::{Duration, Utc};
use ferrum_core::{AuthorizedContext, AuthzError, DomainEvent, EventBus, Permission};
use ferrum_db::{AuditRepo, DbError, EntityRepo, FollowupRecord, NewAuditEntry, TicketRepo};
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use crate::model::{Followup, Impact, Priority, Ticket, TicketKind, TicketStatus, Urgency};
use crate::sla::SlaPolicy;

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
        if input.title.trim().is_empty() {
            return Err(TicketError::Validation("title must not be empty".into()));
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
            title: input.title.trim().to_string(),
            description: input.description.trim().to_string(),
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
        if body.trim().is_empty() {
            return Err(TicketError::Validation(
                "followup body must not be empty".into(),
            ));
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
            body: body.trim().to_string(),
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
}
