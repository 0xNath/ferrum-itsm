#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainEvent {
    TicketCreated {
        ticket_id: Uuid,
        entity_path: String,
        title: String,
        priority: String,
        occurred_at: DateTime<Utc>,
    },
    TicketUpdated {
        ticket_id: Uuid,
        entity_path: String,
        status: String,
        assignee_id: Option<Uuid>,
        occurred_at: DateTime<Utc>,
    },
    TicketFollowupAdded {
        ticket_id: Uuid,
        followup_id: Uuid,
        entity_path: String,
        author_name: String,
        is_private: bool,
        occurred_at: DateTime<Utc>,
    },
    TicketSlaBreached {
        ticket_id: Uuid,
        entity_path: String,
        metric: String,
        occurred_at: DateTime<Utc>,
    },
    PresenceChanged {
        room: String,
        entity_path: String,
        username: String,
        active_users: Vec<String>,
        occurred_at: DateTime<Utc>,
    },
    AuditRecorded {
        audit_id: Uuid,
        entity_path: String,
        action: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbCiCreated {
        ci_id: Uuid,
        entity_path: String,
        ci_type_slug: String,
        name: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbCiUpdated {
        ci_id: Uuid,
        entity_path: String,
        name: String,
        status: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbRelationAdded {
        relation_id: Uuid,
        source_ci_id: Uuid,
        target_ci_id: Uuid,
        relation_kind: String,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbDriftDetected {
        finding_id: Uuid,
        entity_path: String,
        drift_kind: String,
        external_key: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbDriftReconciled {
        finding_id: Uuid,
        entity_path: String,
        action: String,
        occurred_at: DateTime<Utc>,
    },
    CmdbAgentIngested {
        agent_id: String,
        entity_path: String,
        external_key: String,
        drift_count: usize,
        occurred_at: DateTime<Utc>,
    },
    WorkflowStarted {
        instance_id: Uuid,
        workflow_slug: String,
        entity_path: String,
        target_type: String,
        target_id: String,
        occurred_at: DateTime<Utc>,
    },
    WorkflowApproved {
        instance_id: Uuid,
        approval_id: Uuid,
        approver_id: Uuid,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    WorkflowRejected {
        instance_id: Uuid,
        approval_id: Uuid,
        approver_id: Uuid,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    WorkflowEscalated {
        instance_id: Uuid,
        approval_id: Uuid,
        escalate_to_role: String,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    FormSubmitted {
        form_slug: String,
        ticket_id: Option<Uuid>,
        workflow_instance_id: Option<Uuid>,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    ProjectStageAdvanced {
        project_id: Uuid,
        stage: String,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    VaultSecretCreated {
        secret_id: Uuid,
        entity_path: String,
        require_second_approver: bool,
        occurred_at: DateTime<Utc>,
    },
    VaultSecretApproved {
        secret_id: Uuid,
        entity_path: String,
        approver_id: Uuid,
        occurred_at: DateTime<Utc>,
    },
    VaultSecretBurned {
        secret_id: Uuid,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
    SiemLegalHoldPlaced {
        audit_seq: i64,
        entity_path: String,
        occurred_at: DateTime<Utc>,
    },
}

impl DomainEvent {
    pub fn entity_path(&self) -> &str {
        match self {
            Self::TicketCreated { entity_path, .. }
            | Self::TicketUpdated { entity_path, .. }
            | Self::TicketFollowupAdded { entity_path, .. }
            | Self::TicketSlaBreached { entity_path, .. }
            | Self::PresenceChanged { entity_path, .. }
            | Self::AuditRecorded { entity_path, .. }
            | Self::CmdbCiCreated { entity_path, .. }
            | Self::CmdbCiUpdated { entity_path, .. }
            | Self::CmdbRelationAdded { entity_path, .. }
            | Self::CmdbDriftDetected { entity_path, .. }
            | Self::CmdbDriftReconciled { entity_path, .. }
            | Self::CmdbAgentIngested { entity_path, .. }
            | Self::WorkflowStarted { entity_path, .. }
            | Self::WorkflowApproved { entity_path, .. }
            | Self::WorkflowRejected { entity_path, .. }
            | Self::WorkflowEscalated { entity_path, .. }
            | Self::FormSubmitted { entity_path, .. }
            | Self::ProjectStageAdvanced { entity_path, .. }
            | Self::VaultSecretCreated { entity_path, .. }
            | Self::VaultSecretApproved { entity_path, .. }
            | Self::VaultSecretBurned { entity_path, .. }
            | Self::SiemLegalHoldPlaced { entity_path, .. } => entity_path,
        }
    }

    pub fn event_name(&self) -> &'static str {
        match self {
            Self::TicketCreated { .. } => "ticket.created",
            Self::TicketUpdated { .. } => "ticket.updated",
            Self::TicketFollowupAdded { .. } => "ticket.followup_added",
            Self::TicketSlaBreached { .. } => "ticket.sla_breached",
            Self::PresenceChanged { .. } => "presence.changed",
            Self::AuditRecorded { .. } => "audit.recorded",
            Self::CmdbCiCreated { .. } => "cmdb.ci_created",
            Self::CmdbCiUpdated { .. } => "cmdb.ci_updated",
            Self::CmdbRelationAdded { .. } => "cmdb.relation_added",
            Self::CmdbDriftDetected { .. } => "cmdb.drift_detected",
            Self::CmdbDriftReconciled { .. } => "cmdb.drift_reconciled",
            Self::CmdbAgentIngested { .. } => "cmdb.agent_ingested",
            Self::WorkflowStarted { .. } => "workflow.started",
            Self::WorkflowApproved { .. } => "workflow.approved",
            Self::WorkflowRejected { .. } => "workflow.rejected",
            Self::WorkflowEscalated { .. } => "workflow.escalated",
            Self::FormSubmitted { .. } => "form.submitted",
            Self::ProjectStageAdvanced { .. } => "project.stage_advanced",
            Self::VaultSecretCreated { .. } => "vault.created",
            Self::VaultSecretApproved { .. } => "vault.breakglass_approved",
            Self::VaultSecretBurned { .. } => "vault.burned",
            Self::SiemLegalHoldPlaced { .. } => "siem.legal_hold_placed",
        }
    }

    pub fn is_private_followup(&self) -> bool {
        matches!(
            self,
            Self::TicketFollowupAdded {
                is_private: true,
                ..
            }
        )
    }
}

#[async_trait]
pub trait EventBus: Send + Sync {
    async fn publish(&self, event: DomainEvent);
    fn subscribe(&self) -> broadcast::Receiver<DomainEvent>;
}

/// Zero-dependency single-node EventBus backed by `tokio::sync::broadcast`.
/// Designed so Valkey Pub/Sub or NATS JetStream adapters can implement `EventBus`
/// for multi-node HA deployments without touching domain code.
#[derive(Debug, Clone)]
pub struct InMemoryBus {
    sender: broadcast::Sender<DomainEvent>,
}

impl InMemoryBus {
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(16));
        Self { sender }
    }
}

impl Default for InMemoryBus {
    fn default() -> Self {
        Self::new(512)
    }
}

#[async_trait]
impl EventBus for InMemoryBus {
    async fn publish(&self, event: DomainEvent) {
        let _ = self.sender.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        self.sender.subscribe()
    }
}
