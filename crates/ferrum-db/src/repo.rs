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
pub struct RoleAssignmentRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub role_id: Uuid,
    pub role_name: String,
    pub recursive: bool,
    pub source: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub id: Uuid,
    pub ticket_id: Uuid,
    pub entity_id: Uuid,
    pub uploaded_by: Uuid,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub is_private: bool,
    pub redacted_count: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiTypeRecord {
    pub slug: String,
    pub name: String,
    pub icon: String,
    pub attribute_schema_json: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiItemRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub ci_type_slug: String,
    pub name: String,
    pub external_key: String,
    pub status: String,
    pub criticality: String,
    pub attributes_json: String,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiRelationRecord {
    pub id: Uuid,
    pub source_ci_id: Uuid,
    pub target_ci_id: Uuid,
    pub relation_kind: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFindingRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub ci_id: Option<Uuid>,
    pub external_key: String,
    pub ci_name: String,
    pub ci_type_slug: String,
    pub source: String,
    pub drift_kind: String,
    pub proposed_action: String,
    pub diff_json: String,
    pub status: String,
    pub detected_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<Uuid>,
}

/// Quick views of the technician console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum QuickView {
    #[default]
    All,
    /// Tickets requested by or assigned to the viewer.
    Mine,
    Unassigned,
    /// Open tickets whose TTR SLA is at risk or breached (final filter in the service,
    /// which owns the SLA policy; the repository only narrows to open tickets).
    SlaRisk,
}

impl QuickView {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mine => "mine",
            Self::Unassigned => "unassigned",
            Self::SlaRisk => "sla_risk",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "" | "all" => Some(Self::All),
            "mine" => Some(Self::Mine),
            "unassigned" => Some(Self::Unassigned),
            "sla_risk" => Some(Self::SlaRisk),
            _ => None,
        }
    }
}

/// An entity subtree (or single entity) a viewer may read tickets in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityScope {
    pub path: String,
    pub recursive: bool,
}

/// Search criteria. `scopes` is the ACL: an empty list matches nothing (deny by
/// default); callers derive it from their `AuthorizedContext`.
#[derive(Debug, Clone, Default)]
pub struct TicketSearchFilter {
    pub q: Option<String>,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub kind: Option<String>,
    pub quick_view: QuickView,
    pub viewer_id: Option<Uuid>,
    /// Restrict to tickets opened by this user (self-service portal).
    pub requester_id: Option<Uuid>,
    pub scopes: Vec<EntityScope>,
    pub limit: Option<i64>,
}

/// Lower-cased alphanumeric tokens of a user query. Everything else is dropped,
/// which keeps the generated FTS5 / tsquery expressions injection-free.
pub fn search_tokens(q: &str) -> Vec<String> {
    q.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Terminal statuses excluded by the `SlaRisk` view.
pub const TERMINAL_STATUSES: [&str; 2] = ["Resolved", "Closed"];

/// Provider key and subject of an external identity plus the grants it resolved to.
#[derive(Debug, Clone)]
pub struct OidcAssignmentInput {
    pub entity_path: String,
    pub role_name: String,
    pub recursive: bool,
}

#[derive(Debug, Clone)]
pub struct OidcUserUpsert {
    /// Issuer URL.
    pub provider: String,
    /// The `sub` claim.
    pub subject: String,
    pub username_hint: String,
    pub display_name: String,
    pub email: String,
    pub assignments: Vec<OidcAssignmentInput>,
}

#[derive(Debug, Clone)]
pub struct OidcUpsertOutcome {
    pub user: UserRecord,
    pub created: bool,
    pub assignments_changed: bool,
    pub applied: Vec<OidcAssignmentInput>,
    /// Human-readable reasons for grants that could not be applied (unknown entity/role).
    pub skipped: Vec<String>,
}

/// Marker stored in `password_hash` for SSO-only users (not a valid PHC string, so
/// local password login always fails for them).
pub const SSO_PASSWORD_MARKER: &str = "!sso";

pub fn sanitize_username(hint: &str) -> String {
    let mut out = String::new();
    for c in hint.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "sso-user".into()
    } else {
        out
    }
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
    async fn update_entity_name(&self, id: Uuid, name: &str) -> Result<bool, DbError>;
}

#[async_trait]
pub trait UserRepo: Send + Sync {
    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError>;
    async fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, DbError>;
    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError>;
    async fn list_users(&self) -> Result<Vec<UserRecord>, DbError>;
    async fn update_user_profile(
        &self,
        id: Uuid,
        display_name: &str,
        email: &str,
        active: bool,
    ) -> Result<bool, DbError>;
    async fn update_user_password(&self, id: Uuid, password_hash: &str) -> Result<bool, DbError>;
    async fn create_role(&self, role: &Role) -> Result<(), DbError>;
    async fn get_role_by_name(&self, name: &str) -> Result<Option<Role>, DbError>;
    async fn get_role_by_id(&self, id: Uuid) -> Result<Option<Role>, DbError>;
    async fn list_roles(&self) -> Result<Vec<Role>, DbError>;
    async fn assign_role(
        &self,
        user_id: Uuid,
        entity_id: Uuid,
        role_id: Uuid,
        recursive: bool,
    ) -> Result<(), DbError>;
    async fn list_role_assignments(&self, user_id: Uuid) -> Result<Vec<RoleAssignment>, DbError>;
    async fn list_all_role_assignments(&self) -> Result<Vec<RoleAssignmentRecord>, DbError>;
    async fn get_role_assignment(&self, id: Uuid) -> Result<Option<RoleAssignmentRecord>, DbError>;
    async fn delete_role_assignment(&self, id: Uuid) -> Result<bool, DbError>;
    /// JIT-provisions the user on first SSO login and re-synchronises its SSO-managed
    /// role assignments on every login (locally assigned roles are left untouched).
    async fn upsert_oidc_user(&self, input: &OidcUserUpsert) -> Result<OidcUpsertOutcome, DbError>;
}

#[async_trait]
pub trait TicketRepo: Send + Sync {
    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError>;
    async fn get_ticket(&self, id: Uuid) -> Result<Option<TicketRecord>, DbError>;
    async fn get_ticket_by_number(&self, number: i64) -> Result<Option<TicketRecord>, DbError>;
    async fn list_tickets(&self) -> Result<Vec<TicketRecord>, DbError>;
    async fn update_ticket(&self, ticket: &TicketRecord) -> Result<(), DbError>;
    async fn add_followup(&self, followup: &FollowupRecord) -> Result<(), DbError>;
    async fn list_followups(&self, ticket_id: Uuid) -> Result<Vec<FollowupRecord>, DbError>;
    /// Full-text + filtered search restricted to `filter.scopes`. Only titles,
    /// descriptions and PUBLIC followups are indexed.
    async fn search_tickets(
        &self,
        filter: &TicketSearchFilter,
    ) -> Result<Vec<TicketRecord>, DbError>;
}

#[async_trait]
pub trait AttachmentRepo: Send + Sync {
    async fn create_attachment(&self, att: &AttachmentRecord) -> Result<(), DbError>;
    async fn get_attachment(&self, id: Uuid) -> Result<Option<AttachmentRecord>, DbError>;
    async fn list_attachments_for_ticket(
        &self,
        ticket_id: Uuid,
    ) -> Result<Vec<AttachmentRecord>, DbError>;
}

#[async_trait]
pub trait AuditRepo: Send + Sync {
    async fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry, DbError>;
    async fn list_audit_entries(&self) -> Result<Vec<AuditEntry>, DbError>;
}

#[async_trait]
pub trait CmdbRepo: Send + Sync {
    async fn upsert_ci_type(&self, ci_type: &CiTypeRecord) -> Result<(), DbError>;
    async fn get_ci_type(&self, slug: &str) -> Result<Option<CiTypeRecord>, DbError>;
    async fn list_ci_types(&self) -> Result<Vec<CiTypeRecord>, DbError>;

    async fn create_ci(&self, ci: &CiItemRecord) -> Result<(), DbError>;
    async fn get_ci(&self, id: Uuid) -> Result<Option<CiItemRecord>, DbError>;
    async fn get_ci_by_external_key(
        &self,
        entity_id: Uuid,
        external_key: &str,
    ) -> Result<Option<CiItemRecord>, DbError>;
    async fn list_cis(&self) -> Result<Vec<CiItemRecord>, DbError>;
    async fn update_ci(&self, ci: &CiItemRecord) -> Result<(), DbError>;

    async fn create_ci_relation(&self, rel: &CiRelationRecord) -> Result<(), DbError>;
    async fn get_ci_relation(&self, id: Uuid) -> Result<Option<CiRelationRecord>, DbError>;
    async fn list_ci_relations(&self) -> Result<Vec<CiRelationRecord>, DbError>;
    async fn delete_ci_relation(&self, id: Uuid) -> Result<bool, DbError>;

    async fn link_ticket_ci(
        &self,
        ticket_id: Uuid,
        ci_id: Uuid,
        linked_at: DateTime<Utc>,
    ) -> Result<(), DbError>;
    async fn unlink_ticket_ci(&self, ticket_id: Uuid, ci_id: Uuid) -> Result<bool, DbError>;
    async fn list_cis_for_ticket(&self, ticket_id: Uuid) -> Result<Vec<CiItemRecord>, DbError>;
    async fn list_ticket_ids_for_ci(&self, ci_id: Uuid) -> Result<Vec<Uuid>, DbError>;

    async fn create_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError>;
    async fn get_drift_finding(&self, id: Uuid) -> Result<Option<DriftFindingRecord>, DbError>;
    async fn list_drift_findings(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<DriftFindingRecord>, DbError>;
    async fn update_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError>;
}

// --- Workflows, Forms, Freeze Windows & Projects Records + Repository ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowDefinitionRecord {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub target_kind: String,
    pub version: i32,
    pub nodes_json: String,
    pub edges_json: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowInstanceRecord {
    pub id: Uuid,
    pub definition_id: Uuid,
    pub definition_slug: String,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub target_type: String,
    pub target_id: String,
    pub status: String,
    pub current_node_id: String,
    pub context_json: String,
    pub trace_json: String,
    pub requester_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowApprovalRecord {
    pub id: Uuid,
    pub instance_id: Uuid,
    pub node_id: String,
    pub approver_role: String,
    pub quorum_required: i32,
    pub total_approvers: i32,
    pub allow_self_approval: bool,
    pub status: String,
    pub decisions_json: String,
    pub escalate_to_role: Option<String>,
    pub due_at: Option<DateTime<Utc>>,
    pub decided_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormDefinitionRecord {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub target_kind: String,
    pub workflow_definition_id: Option<Uuid>,
    pub questions_json: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeWindowRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub name: String,
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub enforcement: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub name: String,
    pub description: String,
    pub stage: String,
    pub budget: f64,
    pub owner_id: Uuid,
    pub linked_workflow_instance_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[async_trait]
pub trait WorkflowRepo: Send + Sync {
    async fn upsert_workflow_definition(
        &self,
        def: &WorkflowDefinitionRecord,
    ) -> Result<(), DbError>;
    async fn get_workflow_definition(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError>;
    async fn get_workflow_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError>;
    async fn list_workflow_definitions(&self) -> Result<Vec<WorkflowDefinitionRecord>, DbError>;

    async fn create_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError>;
    async fn get_workflow_instance(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowInstanceRecord>, DbError>;
    async fn list_workflow_instances(&self) -> Result<Vec<WorkflowInstanceRecord>, DbError>;
    async fn update_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError>;

    async fn create_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError>;
    async fn get_workflow_approval(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowApprovalRecord>, DbError>;
    async fn list_workflow_approvals(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError>;
    async fn list_approvals_for_instance(
        &self,
        instance_id: Uuid,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError>;
    async fn update_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError>;

    async fn upsert_form_definition(&self, form: &FormDefinitionRecord) -> Result<(), DbError>;
    async fn get_form_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<FormDefinitionRecord>, DbError>;
    async fn list_form_definitions(&self) -> Result<Vec<FormDefinitionRecord>, DbError>;

    async fn create_freeze_window(&self, fw: &FreezeWindowRecord) -> Result<(), DbError>;
    async fn get_freeze_window(&self, id: Uuid) -> Result<Option<FreezeWindowRecord>, DbError>;
    async fn list_freeze_windows(&self) -> Result<Vec<FreezeWindowRecord>, DbError>;
    async fn delete_freeze_window(&self, id: Uuid) -> Result<bool, DbError>;

    async fn create_project(&self, proj: &ProjectRecord) -> Result<(), DbError>;
    async fn get_project(&self, id: Uuid) -> Result<Option<ProjectRecord>, DbError>;
    async fn list_projects(&self) -> Result<Vec<ProjectRecord>, DbError>;
    async fn update_project(&self, proj: &ProjectRecord) -> Result<(), DbError>;
}

// --- Knowledge Base & Sovereign AI Records + Repositories ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbArticleRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub tags_json: String,
    pub visibility: String,
    pub version: i32,
    pub embedding_json: String,
    pub author_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbRevisionRecord {
    pub id: Uuid,
    pub article_id: Uuid,
    pub version: i32,
    pub title: String,
    pub body_md: String,
    pub tags_json: String,
    pub visibility: String,
    pub author_id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// ACL-first search filter for Knowledge Base articles.
/// `scopes` is mandatory: an empty list matches nothing (deny by default).
/// `internal_scopes` lists entity scopes where the caller holds `kb:read_internal`.
#[derive(Debug, Clone, Default)]
pub struct KbSearchFilter {
    pub q: Option<String>,
    pub public_scopes: Vec<EntityScope>,
    pub internal_scopes: Vec<EntityScope>,
    pub limit: Option<i64>,
}

#[async_trait]
pub trait KbRepo: Send + Sync {
    async fn create_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError>;
    async fn update_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError>;
    async fn get_kb_article(&self, id: Uuid) -> Result<Option<KbArticleRecord>, DbError>;
    async fn get_kb_article_by_slug(&self, slug: &str) -> Result<Option<KbArticleRecord>, DbError>;
    async fn list_kb_articles(&self) -> Result<Vec<KbArticleRecord>, DbError>;
    async fn search_kb_articles(
        &self,
        filter: &KbSearchFilter,
    ) -> Result<Vec<KbArticleRecord>, DbError>;
    async fn create_kb_revision(&self, rev: &KbRevisionRecord) -> Result<(), DbError>;
    async fn list_kb_revisions(&self, article_id: Uuid) -> Result<Vec<KbRevisionRecord>, DbError>;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiEntityPolicyRecord {
    pub entity_path: String,
    pub sovereign_only: bool,
    pub monthly_budget_usd: f64,
    pub monthly_token_limit: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiUsageRecord {
    pub id: Uuid,
    pub entity_path: String,
    pub user_id: Uuid,
    pub action: String,
    pub provider: String,
    pub model: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub estimated_cost_usd: f64,
    pub cache_hit: bool,
    pub sovereign_local: bool,
    pub redacted_secrets: i32,
    pub latency_ms: i64,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait AiRepo: Send + Sync {
    async fn upsert_ai_policy(&self, policy: &AiEntityPolicyRecord) -> Result<(), DbError>;
    async fn get_ai_policy(
        &self,
        entity_path: &str,
    ) -> Result<Option<AiEntityPolicyRecord>, DbError>;
    async fn list_ai_policies(&self) -> Result<Vec<AiEntityPolicyRecord>, DbError>;
    async fn record_ai_usage(&self, usage: &AiUsageRecord) -> Result<(), DbError>;
    async fn list_ai_usage(
        &self,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<AiUsageRecord>, DbError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSecretRecord {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub label: String,
    pub linked_ticket_id: Option<Uuid>,
    pub linked_ci_id: Option<Uuid>,
    pub owner_id: Uuid,
    /// AEAD ciphertext bytes; atomically cleared (`None`) on burn.
    pub ciphertext: Option<Vec<u8>>,
    /// 24-byte XChaCha20-Poly1305 nonce; atomically cleared (`None`) on burn.
    pub nonce: Option<Vec<u8>>,
    pub require_second_approver: bool,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub burned_by: Option<Uuid>,
    pub burned_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub rotation_due_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait VaultRepo: Send + Sync {
    async fn create_vault_secret(&self, rec: &VaultSecretRecord) -> Result<(), DbError>;
    async fn get_vault_secret(&self, id: Uuid) -> Result<Option<VaultSecretRecord>, DbError>;
    async fn list_vault_secrets(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<VaultSecretRecord>, DbError>;
    /// Atomically approves a 2-person break-glass secret when `owner_id != approver_id`
    /// and it has not yet been approved or burned. Returns `true` if approved.
    async fn approve_vault_secret(
        &self,
        id: Uuid,
        approver_id: Uuid,
        approved_at: DateTime<Utc>,
    ) -> Result<bool, DbError>;
    /// Atomically reads `(ciphertext, nonce)` and wipes them from storage while setting
    /// `burned_by` and `burned_at`. Returns `None` if already burned or missing.
    async fn burn_vault_secret(
        &self,
        id: Uuid,
        burned_by: Uuid,
        burned_at: DateTime<Utc>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, DbError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemLegalHoldRecord {
    pub audit_seq: i64,
    pub entity_path: String,
    pub reason: String,
    pub placed_by: Uuid,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait SiemRepo: Send + Sync {
    async fn place_legal_hold(&self, hold: &SiemLegalHoldRecord) -> Result<(), DbError>;
    async fn remove_legal_hold(&self, audit_seq: i64) -> Result<bool, DbError>;
    async fn get_legal_hold(&self, audit_seq: i64) -> Result<Option<SiemLegalHoldRecord>, DbError>;
    async fn list_legal_holds(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<SiemLegalHoldRecord>, DbError>;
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
