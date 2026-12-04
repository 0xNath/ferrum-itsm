#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrum_core::{AuditEntry, Entity, Permission, Role, RoleAssignment};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("entity not found: {0}")]
    NotFound(String),
    #[error("data integrity error: {0}")]
    Integrity(String),
    #[error("unsupported database url: {0}")]
    UnsupportedUrl(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password_hash: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketRecord {
    pub id: Uuid,
    pub number: i64,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub kind: String,
    pub status: String,
    pub priority: String,
    pub impact: String,
    pub urgency: String,
    pub title: String,
    pub description: String,
    pub requester_id: Uuid,
    pub assignee_id: Option<Uuid>,
    pub tto_due_at: DateTime<Utc>,
    pub ttr_due_at: DateTime<Utc>,
    pub pending_started_at: Option<DateTime<Utc>>,
    pub pending_total_secs: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowupRecord {
    pub id: Uuid,
    pub ticket_id: Uuid,
    pub author_id: Uuid,
    pub author_name: String,
    pub body: String,
    pub is_private: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub actor_id: Option<Uuid>,
    pub entity_path: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub payload_json: String,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait EntityRepo: Send + Sync {
    async fn create_entity(&self, entity: &Entity) -> Result<(), DbError>;
    async fn get_entity(&self, id: Uuid) -> Result<Option<Entity>, DbError>;
    async fn get_entity_by_path(&self, path: &str) -> Result<Option<Entity>, DbError>;
    async fn list_entities(&self) -> Result<Vec<Entity>, DbError>;
}

#[async_trait]
pub trait UserRepo: Send + Sync {
    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError>;
    async fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, DbError>;
    async fn list_users(&self) -> Result<Vec<UserRecord>, DbError>;
    async fn create_role(&self, role: &Role) -> Result<(), DbError>;
    async fn get_role_by_name(&self, name: &str) -> Result<Option<Role>, DbError>;
    async fn assign_role(
        &self,
        user_id: Uuid,
        entity_id: Uuid,
        role_id: Uuid,
        recursive: bool,
    ) -> Result<(), DbError>;
    async fn list_role_assignments(&self, user_id: Uuid) -> Result<Vec<RoleAssignment>, DbError>;
}

#[async_trait]
pub trait TicketRepo: Send + Sync {
    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError>;
    async fn get_ticket(&self, id: Uuid) -> Result<Option<TicketRecord>, DbError>;
    async fn list_tickets(&self) -> Result<Vec<TicketRecord>, DbError>;
    async fn update_ticket(&self, ticket: &TicketRecord) -> Result<(), DbError>;
    async fn add_followup(&self, followup: &FollowupRecord) -> Result<(), DbError>;
    async fn list_followups(&self, ticket_id: Uuid) -> Result<Vec<FollowupRecord>, DbError>;
}

#[async_trait]
pub trait AuditRepo: Send + Sync {
    async fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry, DbError>;
    async fn list_audit_entries(&self) -> Result<Vec<AuditEntry>, DbError>;
}

pub fn parse_permissions_json(json: &str) -> Result<BTreeSet<Permission>, DbError> {
    let raw: Vec<String> =
        serde_json::from_str(json).map_err(|e| DbError::Integrity(e.to_string()))?;
    let mut set = BTreeSet::new();
    for item in raw {
        let perm = Permission::parse(&item)
            .ok_or_else(|| DbError::Integrity(format!("unknown permission '{item}'")))?;
        set.insert(perm);
    }
    Ok(set)
}

pub fn serialize_permissions_json(perms: &BTreeSet<Permission>) -> Result<String, DbError> {
    let raw: Vec<&str> = perms.iter().map(Permission::as_str).collect();
    serde_json::to_string(&raw).map_err(|e| DbError::Integrity(e.to_string()))
}
