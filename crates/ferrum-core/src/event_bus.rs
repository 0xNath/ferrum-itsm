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
}

impl DomainEvent {
    pub fn entity_path(&self) -> &str {
        match self {
            Self::TicketCreated { entity_path, .. }
            | Self::TicketUpdated { entity_path, .. }
            | Self::TicketFollowupAdded { entity_path, .. }
            | Self::TicketSlaBreached { entity_path, .. }
            | Self::PresenceChanged { entity_path, .. }
            | Self::AuditRecorded { entity_path, .. } => entity_path,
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
