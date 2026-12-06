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
    AiEntityPolicyRecord, AiRepo, AiUsageRecord, AttachmentRecord, AttachmentRepo, AuditRepo,
    CiItemRecord, CiRelationRecord, CiTypeRecord, CmdbRepo, DbError, DriftFindingRecord,
    EntityRepo, EntityScope, FollowupRecord, FormDefinitionRecord, FreezeWindowRecord,
    KbArticleRecord, KbRepo, KbRevisionRecord, KbSearchFilter, NewAuditEntry, OidcAssignmentInput,
    OidcUpsertOutcome, OidcUserUpsert, ProjectRecord, QuickView, RoleAssignmentRecord,
    SiemLegalHoldRecord, SiemRepo, TicketRecord, TicketRepo, TicketSearchFilter, UserRecord,
    UserRepo, VaultRepo, VaultSecretRecord, WorkflowApprovalRecord, WorkflowDefinitionRecord,
    WorkflowInstanceRecord, WorkflowRepo, search_tokens,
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

    pub async fn sqlite_backup_to(&self, dest: &std::path::Path) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.backup_to(dest).await,
            Self::Postgres(_) => Err(DbError::Integrity(
                "sqlite_backup_to requires SQLite backend (use pg_dump for PostgreSQL)".into(),
            )),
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

    async fn update_entity_name(&self, id: Uuid, name: &str) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.update_entity_name(id, name).await,
            Self::Postgres(p) => p.update_entity_name(id, name).await,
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

    async fn update_user_profile(
        &self,
        id: Uuid,
        display_name: &str,
        email: &str,
        active: bool,
    ) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.update_user_profile(id, display_name, email, active).await,
            Self::Postgres(p) => p.update_user_profile(id, display_name, email, active).await,
        }
    }

    async fn update_user_password(&self, id: Uuid, password_hash: &str) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.update_user_password(id, password_hash).await,
            Self::Postgres(p) => p.update_user_password(id, password_hash).await,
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

    async fn get_role_by_id(&self, id: Uuid) -> Result<Option<Role>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_role_by_id(id).await,
            Self::Postgres(p) => p.get_role_by_id(id).await,
        }
    }

    async fn list_roles(&self) -> Result<Vec<Role>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_roles().await,
            Self::Postgres(p) => p.list_roles().await,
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

    async fn list_all_role_assignments(&self) -> Result<Vec<RoleAssignmentRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_all_role_assignments().await,
            Self::Postgres(p) => p.list_all_role_assignments().await,
        }
    }

    async fn get_role_assignment(&self, id: Uuid) -> Result<Option<RoleAssignmentRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_role_assignment(id).await,
            Self::Postgres(p) => p.get_role_assignment(id).await,
        }
    }

    async fn delete_role_assignment(&self, id: Uuid) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.delete_role_assignment(id).await,
            Self::Postgres(p) => p.delete_role_assignment(id).await,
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

    async fn get_ci_relation(&self, id: Uuid) -> Result<Option<CiRelationRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ci_relation(id).await,
            Self::Postgres(p) => p.get_ci_relation(id).await,
        }
    }

    async fn list_ci_relations(&self) -> Result<Vec<CiRelationRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ci_relations().await,
            Self::Postgres(p) => p.list_ci_relations().await,
        }
    }

    async fn delete_ci_relation(&self, id: Uuid) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.delete_ci_relation(id).await,
            Self::Postgres(p) => p.delete_ci_relation(id).await,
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

    async fn unlink_ticket_ci(&self, ticket_id: Uuid, ci_id: Uuid) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.unlink_ticket_ci(ticket_id, ci_id).await,
            Self::Postgres(p) => p.unlink_ticket_ci(ticket_id, ci_id).await,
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

#[async_trait]
impl WorkflowRepo for Database {
    async fn upsert_workflow_definition(
        &self,
        def: &WorkflowDefinitionRecord,
    ) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.upsert_workflow_definition(def).await,
            Self::Postgres(p) => p.upsert_workflow_definition(def).await,
        }
    }

    async fn get_workflow_definition(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_workflow_definition(id).await,
            Self::Postgres(p) => p.get_workflow_definition(id).await,
        }
    }

    async fn get_workflow_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_workflow_definition_by_slug(slug).await,
            Self::Postgres(p) => p.get_workflow_definition_by_slug(slug).await,
        }
    }

    async fn list_workflow_definitions(&self) -> Result<Vec<WorkflowDefinitionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_workflow_definitions().await,
            Self::Postgres(p) => p.list_workflow_definitions().await,
        }
    }

    async fn create_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_workflow_instance(inst).await,
            Self::Postgres(p) => p.create_workflow_instance(inst).await,
        }
    }

    async fn get_workflow_instance(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowInstanceRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_workflow_instance(id).await,
            Self::Postgres(p) => p.get_workflow_instance(id).await,
        }
    }

    async fn list_workflow_instances(&self) -> Result<Vec<WorkflowInstanceRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_workflow_instances().await,
            Self::Postgres(p) => p.list_workflow_instances().await,
        }
    }

    async fn update_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_workflow_instance(inst).await,
            Self::Postgres(p) => p.update_workflow_instance(inst).await,
        }
    }

    async fn create_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_workflow_approval(appr).await,
            Self::Postgres(p) => p.create_workflow_approval(appr).await,
        }
    }

    async fn get_workflow_approval(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowApprovalRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_workflow_approval(id).await,
            Self::Postgres(p) => p.get_workflow_approval(id).await,
        }
    }

    async fn list_workflow_approvals(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_workflow_approvals(status).await,
            Self::Postgres(p) => p.list_workflow_approvals(status).await,
        }
    }

    async fn list_approvals_for_instance(
        &self,
        instance_id: Uuid,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_approvals_for_instance(instance_id).await,
            Self::Postgres(p) => p.list_approvals_for_instance(instance_id).await,
        }
    }

    async fn update_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_workflow_approval(appr).await,
            Self::Postgres(p) => p.update_workflow_approval(appr).await,
        }
    }

    async fn upsert_form_definition(&self, form: &FormDefinitionRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.upsert_form_definition(form).await,
            Self::Postgres(p) => p.upsert_form_definition(form).await,
        }
    }

    async fn get_form_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<FormDefinitionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_form_definition_by_slug(slug).await,
            Self::Postgres(p) => p.get_form_definition_by_slug(slug).await,
        }
    }

    async fn list_form_definitions(&self) -> Result<Vec<FormDefinitionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_form_definitions().await,
            Self::Postgres(p) => p.list_form_definitions().await,
        }
    }

    async fn create_freeze_window(&self, fw: &FreezeWindowRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_freeze_window(fw).await,
            Self::Postgres(p) => p.create_freeze_window(fw).await,
        }
    }

    async fn get_freeze_window(&self, id: Uuid) -> Result<Option<FreezeWindowRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_freeze_window(id).await,
            Self::Postgres(p) => p.get_freeze_window(id).await,
        }
    }

    async fn list_freeze_windows(&self) -> Result<Vec<FreezeWindowRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_freeze_windows().await,
            Self::Postgres(p) => p.list_freeze_windows().await,
        }
    }

    async fn delete_freeze_window(&self, id: Uuid) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.delete_freeze_window(id).await,
            Self::Postgres(p) => p.delete_freeze_window(id).await,
        }
    }

    async fn create_project(&self, proj: &ProjectRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_project(proj).await,
            Self::Postgres(p) => p.create_project(proj).await,
        }
    }

    async fn get_project(&self, id: Uuid) -> Result<Option<ProjectRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_project(id).await,
            Self::Postgres(p) => p.get_project(id).await,
        }
    }

    async fn list_projects(&self) -> Result<Vec<ProjectRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_projects().await,
            Self::Postgres(p) => p.list_projects().await,
        }
    }

    async fn update_project(&self, proj: &ProjectRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_project(proj).await,
            Self::Postgres(p) => p.update_project(proj).await,
        }
    }
}

#[async_trait]
impl KbRepo for Database {
    async fn create_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_kb_article(article).await,
            Self::Postgres(p) => p.create_kb_article(article).await,
        }
    }

    async fn update_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.update_kb_article(article).await,
            Self::Postgres(p) => p.update_kb_article(article).await,
        }
    }

    async fn get_kb_article(&self, id: Uuid) -> Result<Option<KbArticleRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_kb_article(id).await,
            Self::Postgres(p) => p.get_kb_article(id).await,
        }
    }

    async fn get_kb_article_by_slug(&self, slug: &str) -> Result<Option<KbArticleRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_kb_article_by_slug(slug).await,
            Self::Postgres(p) => p.get_kb_article_by_slug(slug).await,
        }
    }

    async fn list_kb_articles(&self) -> Result<Vec<KbArticleRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_kb_articles().await,
            Self::Postgres(p) => p.list_kb_articles().await,
        }
    }

    async fn search_kb_articles(
        &self,
        filter: &KbSearchFilter,
    ) -> Result<Vec<KbArticleRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.search_kb_articles(filter).await,
            Self::Postgres(p) => p.search_kb_articles(filter).await,
        }
    }

    async fn create_kb_revision(&self, rev: &KbRevisionRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_kb_revision(rev).await,
            Self::Postgres(p) => p.create_kb_revision(rev).await,
        }
    }

    async fn list_kb_revisions(&self, article_id: Uuid) -> Result<Vec<KbRevisionRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_kb_revisions(article_id).await,
            Self::Postgres(p) => p.list_kb_revisions(article_id).await,
        }
    }
}

#[async_trait]
impl AiRepo for Database {
    async fn upsert_ai_policy(&self, policy: &AiEntityPolicyRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.upsert_ai_policy(policy).await,
            Self::Postgres(p) => p.upsert_ai_policy(policy).await,
        }
    }

    async fn get_ai_policy(
        &self,
        entity_path: &str,
    ) -> Result<Option<AiEntityPolicyRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_ai_policy(entity_path).await,
            Self::Postgres(p) => p.get_ai_policy(entity_path).await,
        }
    }

    async fn list_ai_policies(&self) -> Result<Vec<AiEntityPolicyRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ai_policies().await,
            Self::Postgres(p) => p.list_ai_policies().await,
        }
    }

    async fn record_ai_usage(&self, usage: &AiUsageRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.record_ai_usage(usage).await,
            Self::Postgres(p) => p.record_ai_usage(usage).await,
        }
    }

    async fn list_ai_usage(
        &self,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<AiUsageRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_ai_usage(since).await,
            Self::Postgres(p) => p.list_ai_usage(since).await,
        }
    }
}

#[async_trait]
impl VaultRepo for Database {
    async fn create_vault_secret(&self, rec: &VaultSecretRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.create_vault_secret(rec).await,
            Self::Postgres(p) => p.create_vault_secret(rec).await,
        }
    }

    async fn get_vault_secret(&self, id: Uuid) -> Result<Option<VaultSecretRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_vault_secret(id).await,
            Self::Postgres(p) => p.get_vault_secret(id).await,
        }
    }

    async fn list_vault_secrets(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<VaultSecretRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_vault_secrets(scopes).await,
            Self::Postgres(p) => p.list_vault_secrets(scopes).await,
        }
    }

    async fn approve_vault_secret(
        &self,
        id: Uuid,
        approver_id: Uuid,
        approved_at: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.approve_vault_secret(id, approver_id, approved_at).await,
            Self::Postgres(p) => p.approve_vault_secret(id, approver_id, approved_at).await,
        }
    }

    async fn burn_vault_secret(
        &self,
        id: Uuid,
        burned_by: Uuid,
        burned_at: DateTime<Utc>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, DbError> {
        match self {
            Self::Sqlite(s) => s.burn_vault_secret(id, burned_by, burned_at).await,
            Self::Postgres(p) => p.burn_vault_secret(id, burned_by, burned_at).await,
        }
    }
}

#[async_trait]
impl SiemRepo for Database {
    async fn place_legal_hold(&self, hold: &SiemLegalHoldRecord) -> Result<(), DbError> {
        match self {
            Self::Sqlite(s) => s.place_legal_hold(hold).await,
            Self::Postgres(p) => p.place_legal_hold(hold).await,
        }
    }

    async fn remove_legal_hold(&self, audit_seq: i64) -> Result<bool, DbError> {
        match self {
            Self::Sqlite(s) => s.remove_legal_hold(audit_seq).await,
            Self::Postgres(p) => p.remove_legal_hold(audit_seq).await,
        }
    }

    async fn get_legal_hold(&self, audit_seq: i64) -> Result<Option<SiemLegalHoldRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.get_legal_hold(audit_seq).await,
            Self::Postgres(p) => p.get_legal_hold(audit_seq).await,
        }
    }

    async fn list_legal_holds(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<SiemLegalHoldRecord>, DbError> {
        match self {
            Self::Sqlite(s) => s.list_legal_holds(scopes).await,
            Self::Postgres(p) => p.list_legal_holds(scopes).await,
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
