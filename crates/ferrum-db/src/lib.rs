#![forbid(unsafe_code)]

//! Unified persistence layer supporting both PostgreSQL (production) and
//! SQLite (single-binary, development, and fast in-memory tests).

pub mod postgres;
pub mod repo;
pub mod sqlite;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrum_core::{AuditEntry, Entity, Role, RoleAssignment};
use uuid::Uuid;

pub use postgres::PostgresStore;
pub use repo::{
    AttachmentRecord, AttachmentRepo, AuditRepo, CiItemRecord, CiRelationRecord, CiTypeRecord,
    CmdbRepo, DbError, DriftFindingRecord, EntityRepo, EntityScope, FollowupRecord, NewAuditEntry,
    OidcAssignmentInput, OidcUpsertOutcome, OidcUserUpsert, QuickView, TicketRecord, TicketRepo,
    TicketSearchFilter, UserRecord, UserRepo, search_tokens,
};
pub use sqlite::SqliteStore;

#[derive(Debug, Clone)]
pub enum Database {
    Sqlite(SqliteStore),
    Postgres(PostgresStore),
}

impl Database {
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, DbError> {
        if url == "sqlite::memory:" {
            Ok(Self::Sqlite(SqliteStore::connect_in_memory().await?))
        } else if url.starts_with("sqlite:") {
            Ok(Self::Sqlite(
                SqliteStore::connect(url, max_connections).await?,
            ))
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Ok(Self::Postgres(
                PostgresStore::connect(url, max_connections).await?,
            ))
        } else {
            Err(DbError::UnsupportedUrl(url.to_string()))
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.ping().await,
            Self::Postgres(p) => p.ping().await,
        }
    }
}

#[async_trait]
impl EntityRepo for Database {
    async fn create_entity(&self, entity: &Entity) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_entity(entity).await,
            Self::Postgres(p) => p.create_entity(entity).await,
        }
    }

    async fn get_entity(&self, id: Uuid) -> Result<Option<Entity>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_entity(id).await,
            Self::Postgres(p) => p.get_entity(id).await,
        }
    }

    async fn get_entity_by_path(&self, path: &str) -> Result<Option<Entity>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_entity_by_path(path).await,
            Self::Postgres(p) => p.get_entity_by_path(path).await,
        }
    }

    async fn list_entities(&self) -> Result<Vec<Entity>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_entities().await,
            Self::Postgres(p) => p.list_entities().await,
        }
    }
}

#[async_trait]
impl UserRepo for Database {
    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_user(user).await,
            Self::Postgres(p) => p.create_user(user).await,
        }
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_user_by_id(id).await,
            Self::Postgres(p) => p.get_user_by_id(id).await,
        }
    }

    async fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_user_by_username(username).await,
            Self::Postgres(p) => p.get_user_by_username(username).await,
        }
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_user_by_email(email).await,
            Self::Postgres(p) => p.get_user_by_email(email).await,
        }
    }

    async fn list_users(&self) -> Result<Vec<UserRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_users().await,
            Self::Postgres(p) => p.list_users().await,
        }
    }

    async fn create_role(&self, role: &Role) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_role(role).await,
            Self::Postgres(p) => p.create_role(role).await,
        }
    }

    async fn get_role_by_name(&self, name: &str) -> Result<Option<Role>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_role_by_name(name).await,
            Self::Postgres(p) => p.get_role_by_name(name).await,
        }
    }

    async fn assign_role(
        &self,
        user_id: Uuid,
        entity_id: Uuid,
        role_id: Uuid,
        recursive: bool,
    ) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.assign_role(user_id, entity_id, role_id, recursive).await,
            Self::Postgres(p) => p.assign_role(user_id, entity_id, role_id, recursive).await,
        }
    }

    async fn list_role_assignments(&self, user_id: Uuid) -> Result<Vec<RoleAssignment>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_role_assignments(user_id).await,
            Self::Postgres(p) => p.list_role_assignments(user_id).await,
        }
    }

    async fn upsert_oidc_user(&self, input: &OidcUserUpsert) -> Result<OidcUpsertOutcome, DbError> {
        match self {
            Self::Sqlite(s) => s.upsert_oidc_user(input).await,
            Self::Postgres(p) => p.upsert_oidc_user(input).await,
        }
    }
}

#[async_trait]
impl TicketRepo for Database {
    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_ticket(ticket).await,
            Self::Postgres(p) => p.create_ticket(ticket).await,
        }
    }

    async fn get_ticket(&self, id: Uuid) -> Result<Option<TicketRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ticket(id).await,
            Self::Postgres(p) => p.get_ticket(id).await,
        }
    }

    async fn get_ticket_by_number(&self, number: i64) -> Result<Option<TicketRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ticket_by_number(number).await,
            Self::Postgres(p) => p.get_ticket_by_number(number).await,
        }
    }

    async fn list_tickets(&self) -> Result<Vec<TicketRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_tickets().await,
            Self::Postgres(p) => p.list_tickets().await,
        }
    }

    async fn update_ticket(&self, ticket: &TicketRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_ticket(ticket).await,
            Self::Postgres(p) => p.update_ticket(ticket).await,
        }
    }

    async fn add_followup(&self, followup: &FollowupRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.add_followup(followup).await,
            Self::Postgres(p) => p.add_followup(followup).await,
        }
    }

    async fn list_followups(&self, ticket_id: Uuid) -> Result<Vec<FollowupRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_followups(ticket_id).await,
            Self::Postgres(p) => p.list_followups(ticket_id).await,
        }
    }

    async fn search_tickets(
        &self,
        filter: &TicketSearchFilter,
    ) -> Result<Vec<TicketRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.search_tickets(filter).await,
            Self::Postgres(p) => p.search_tickets(filter).await,
        }
    }
}

#[async_trait]
impl AttachmentRepo for Database {
    async fn create_attachment(&self, att: &AttachmentRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_attachment(att).await,
            Self::Postgres(p) => p.create_attachment(att).await,
        }
    }

    async fn get_attachment(&self, id: Uuid) -> Result<Option<AttachmentRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_attachment(id).await,
            Self::Postgres(p) => p.get_attachment(id).await,
        }
    }

    async fn list_attachments_for_ticket(
        &self,
        ticket_id: Uuid,
    ) -> Result<Vec<AttachmentRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_attachments_for_ticket(ticket_id).await,
            Self::Postgres(p) => p.list_attachments_for_ticket(ticket_id).await,
        }
    }
}

#[async_trait]
impl AuditRepo for Database {
    async fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry, DbError> {
        match self {
            Self::Sqlite(s) => s.append_audit(entry).await,
            Self::Postgres(p) => p.append_audit(entry).await,
        }
    }

    async fn list_audit_entries(&self) -> Result<Vec<AuditEntry>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_audit_entries().await,
            Self::Postgres(p) => p.list_audit_entries().await,
        }
    }
}

#[async_trait]
impl CmdbRepo for Database {
    async fn upsert_ci_type(&self, ci_type: &CiTypeRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.upsert_ci_type(ci_type).await,
            Self::Postgres(p) => p.upsert_ci_type(ci_type).await,
        }
    }

    async fn get_ci_type(&self, slug: &str) -> Result<Option<CiTypeRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ci_type(slug).await,
            Self::Postgres(p) => p.get_ci_type(slug).await,
        }
    }

    async fn list_ci_types(&self) -> Result<Vec<CiTypeRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ci_types().await,
            Self::Postgres(p) => p.list_ci_types().await,
        }
    }

    async fn create_ci(&self, ci: &CiItemRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_ci(ci).await,
            Self::Postgres(p) => p.create_ci(ci).await,
        }
    }

    async fn get_ci(&self, id: Uuid) -> Result<Option<CiItemRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ci(id).await,
            Self::Postgres(p) => p.get_ci(id).await,
        }
    }

    async fn get_ci_by_external_key(
        &self,
        entity_id: Uuid,
        external_key: &str,
    ) -> Result<Option<CiItemRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ci_by_external_key(entity_id, external_key).await,
            Self::Postgres(p) => p.get_ci_by_external_key(entity_id, external_key).await,
        }
    }

    async fn list_cis(&self) -> Result<Vec<CiItemRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_cis().await,
            Self::Postgres(p) => p.list_cis().await,
        }
    }

    async fn update_ci(&self, ci: &CiItemRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_ci(ci).await,
            Self::Postgres(p) => p.update_ci(ci).await,
        }
    }

    async fn create_ci_relation(&self, rel: &CiRelationRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_ci_relation(rel).await,
            Self::Postgres(p) => p.create_ci_relation(rel).await,
        }
    }

    async fn list_ci_relations(&self) -> Result<Vec<CiRelationRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ci_relations().await,
            Self::Postgres(p) => p.list_ci_relations().await,
        }
    }

    async fn link_ticket_ci(
        &self,
        ticket_id: Uuid,
        ci_id: Uuid,
        linked_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.link_ticket_ci(ticket_id, ci_id, linked_at).await,
            Self::Postgres(p) => p.link_ticket_ci(ticket_id, ci_id, linked_at).await,
        }
    }

    async fn list_cis_for_ticket(&self, ticket_id: Uuid) -> Result<Vec<CiItemRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_cis_for_ticket(ticket_id).await,
            Self::Postgres(p) => p.list_cis_for_ticket(ticket_id).await,
        }
    }

    async fn list_ticket_ids_for_ci(&self, ci_id: Uuid) -> Result<Vec<Uuid>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ticket_ids_for_ci(ci_id).await,
            Self::Postgres(p) => p.list_ticket_ids_for_ci(ci_id).await,
        }
    }

    async fn create_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_drift_finding(finding).await,
            Self::Postgres(p) => p.create_drift_finding(finding).await,
        }
    }

    async fn get_drift_finding(&self, id: Uuid) -> Result<Option<DriftFindingRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_drift_finding(id).await,
            Self::Postgres(p) => p.get_drift_finding(id).await,
        }
    }

    async fn list_drift_findings(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<DriftFindingRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_drift_findings(status).await,
            Self::Postgres(p) => p.list_drift_findings(status).await,
        }
    }

    async fn update_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_drift_finding(finding).await,
            Self::Postgres(p) => p.update_drift_finding(finding).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ferrum_core::{EntityPath, HashChain, Permission};
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn sqlite_file_and_memory_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let db = Database::connect(&url, 4).await.unwrap();
        assert_eq!(db.backend_name(), "sqlite");
        db.ping().await.unwrap();

        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: Utc::now(),
        };
        db.create_entity(&root).await.unwrap();
        assert_eq!(db.list_entities().await.unwrap().len(), 1);

        let role = Role {
            id: Uuid::new_v4(),
            name: "admin".into(),
            permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
        };
        db.create_role(&role).await.unwrap();

        let e1 = db
            .append_audit(NewAuditEntry {
                actor_id: None,
                entity_path: "/root/".into(),
                action: "entity.create".into(),
                target_type: "entity".into(),
                target_id: root.id.to_string(),
                payload_json: "{}".into(),
                created_at: Utc::now(),
            })
            .await
            .unwrap();
        let e2 = db
            .append_audit(NewAuditEntry {
                actor_id: None,
                entity_path: "/root/".into(),
                action: "role.create".into(),
                target_type: "role".into(),
                target_id: role.id.to_string(),
                payload_json: "{}".into(),
                created_at: Utc::now(),
            })
            .await
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        let chain = db.list_audit_entries().await.unwrap();
        HashChain::verify(&chain).unwrap();
    }
}
