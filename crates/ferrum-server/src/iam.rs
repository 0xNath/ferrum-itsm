#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_core::auth::hash_password;
use ferrum_core::{AuthorizedContext, Entity, EntityPath, Permission, Role, RoleAssignment};
use ferrum_db::{AuditRepo, DbError, EntityRepo, NewAuditEntry, UserRecord, UserRepo};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, NavCaps};

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_USERNAME_CHARS: usize = 64;
pub const MAX_DISPLAY_NAME_CHARS: usize = 120;
pub const MAX_EMAIL_CHARS: usize = 254;

#[derive(Debug)]
pub enum IamError {
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Validation(String),
    Db(DbError),
}

impl fmt::Display for IamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden(msg)
            | Self::NotFound(msg)
            | Self::Conflict(msg)
            | Self::Validation(msg) => f.write_str(msg),
            Self::Db(err) => write!(f, "database error: {err}"),
        }
    }
}

impl std::error::Error for IamError {}

impl From<DbError> for IamError {
    fn from(err: DbError) -> Self {
        Self::Db(err)
    }
}

impl IamError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Validation(_) => StatusCode::BAD_REQUEST,
            Self::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn into_json_response(self) -> Response {
        let status = self.status_code();
        let message = match &self {
            Self::Db(_) => "internal server error".to_string(),
            other => other.to_string(),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

fn is_unique_violation(err: &DbError) -> bool {
    match err {
        DbError::Sqlx(sqlx_err) => sqlx_err
            .as_database_error()
            .is_some_and(|db_err| db_err.is_unique_violation()),
        _ => false,
    }
}

fn validate_username(raw: &str) -> Result<String, IamError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 2 || trimmed.len() > MAX_USERNAME_CHARS {
        return Err(IamError::Validation(format!(
            "username must be between 2 and {MAX_USERNAME_CHARS} characters"
        )));
    }
    let valid_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if !valid_chars
        || !trimmed
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(IamError::Validation(
            "username must start with a letter or digit and use only a-z, 0-9, '.', '_', or '-'"
                .into(),
        ));
    }
    Ok(trimmed)
}

fn validate_display_name(raw: &str) -> Result<String, IamError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IamError::Validation(
            "display_name must not be empty".into(),
        ));
    }
    if trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(IamError::Validation(format!(
            "display_name exceeds {MAX_DISPLAY_NAME_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_email(raw: &str) -> Result<String, IamError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > MAX_EMAIL_CHARS || !trimmed.contains('@') {
        return Err(IamError::Validation(
            "email must be a valid address up to 254 characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_password(raw: &str) -> Result<(), IamError> {
    if raw.chars().count() < MIN_PASSWORD_CHARS {
        return Err(IamError::Validation(format!(
            "password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// Anti-privilege-escalation guard: caller may only grant `role` on `entity_path` if caller
/// holds `Permission::EntityAdmin` AND already holds every permission contained in `role` on
/// that same `entity_path`.
fn ensure_can_grant_role(
    ctx: &AuthorizedContext,
    role: &Role,
    entity_path: &EntityPath,
) -> Result<(), IamError> {
    if !ctx.can(Permission::EntityAdmin, entity_path) {
        return Err(IamError::Forbidden(
            "entity:admin permission required on target entity".into(),
        ));
    }
    if let Some(missing) = role.permissions.iter().find(|p| !ctx.can(**p, entity_path)) {
        return Err(IamError::Forbidden(format!(
            "cannot grant role '{}' because caller lacks '{}' on '{}'",
            role.name,
            missing.as_str(),
            entity_path.as_str()
        )));
    }
    Ok(())
}

fn can_manage_user(
    ctx: &AuthorizedContext,
    assignments: &[RoleAssignment],
) -> Result<(), IamError> {
    if ctx.can(Permission::EntityAdmin, &EntityPath::root()) {
        return Ok(());
    }
    if assignments.is_empty() {
        return Err(IamError::Forbidden(
            "root entity:admin required to manage unassigned users".into(),
        ));
    }
    for a in assignments {
        if !ctx.can(Permission::EntityAdmin, &a.entity_path) {
            return Err(IamError::Forbidden(
                "user holds roles outside your entity:admin scope".into(),
            ));
        }
    }
    Ok(())
}

fn is_user_visible(ctx: &AuthorizedContext, assignments: &[RoleAssignment]) -> bool {
    if ctx.can(Permission::EntityAdmin, &EntityPath::root()) {
        return true;
    }
    assignments
        .iter()
        .any(|a| ctx.can(Permission::EntityAdmin, &a.entity_path))
}

#[derive(Debug, Clone, Serialize)]
pub struct UserAssignmentSummary {
    pub entity_id: Uuid,
    pub entity_path: String,
    pub role_id: Uuid,
    pub role_name: String,
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserPublic {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub active: bool,
    pub created_at: String,
    pub assignments: Vec<UserAssignmentSummary>,
}

/// Creates a user and optionally grants an initial entity-scoped role.
#[allow(clippy::too_many_arguments)]
pub async fn create_user_account(
    state: &AppState,
    ctx: &AuthorizedContext,
    raw_username: &str,
    raw_display_name: &str,
    raw_email: &str,
    raw_password: &str,
    initial_entity_id: Option<Uuid>,
    initial_role_id: Option<Uuid>,
    initial_recursive: bool,
) -> Result<(UserRecord, Option<UserAssignmentSummary>), IamError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(IamError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }

    let username = validate_username(raw_username)?;
    let display_name = validate_display_name(raw_display_name)?;
    let email = validate_email(raw_email)?;
    validate_password(raw_password)?;

    let initial_grant: Option<(Entity, Role)> = match (initial_entity_id, initial_role_id) {
        (Some(eid), Some(rid)) => {
            let entity = state
                .db
                .get_entity(eid)
                .await?
                .ok_or_else(|| IamError::NotFound("initial entity not found".into()))?;
            let role = state
                .db
                .get_role_by_id(rid)
                .await?
                .ok_or_else(|| IamError::NotFound("initial role not found".into()))?;
            ensure_can_grant_role(ctx, &role, &entity.path)?;
            Some((entity, role))
        }
        (None, None) => {
            if !ctx.can(Permission::EntityAdmin, &EntityPath::root()) {
                return Err(IamError::Forbidden(
                    "sub-entity admins must assign an initial entity and role when creating users"
                        .into(),
                ));
            }
            None
        }
        _ => {
            return Err(IamError::Validation(
                "initial entity and role must either both be set or both omitted".into(),
            ));
        }
    };

    if state.db.get_user_by_username(&username).await?.is_some() {
        return Err(IamError::Conflict(format!(
            "username '{username}' already exists"
        )));
    }

    let password_hash =
        hash_password(raw_password).map_err(|e| IamError::Validation(e.to_string()))?;
    let now = Utc::now();
    let user = UserRecord {
        id: Uuid::new_v4(),
        username: username.clone(),
        display_name,
        email,
        password_hash,
        active: true,
        created_at: now,
    };

    if let Err(err) = state.db.create_user(&user).await {
        if is_unique_violation(&err) {
            return Err(IamError::Conflict(format!(
                "username '{username}' already exists"
            )));
        }
        return Err(IamError::Db(err));
    }

    let audit_entity_path = initial_grant
        .as_ref()
        .map(|(e, _)| e.path.as_str().to_string())
        .unwrap_or_else(|| "/root/".into());

    state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: audit_entity_path.clone(),
            action: "user.created".into(),
            target_type: "user".into(),
            target_id: user.id.to_string(),
            payload_json: json!({
                "username": user.username,
                "display_name": user.display_name,
                "active": user.active,
            })
            .to_string(),
            created_at: now,
        })
        .await?;

    let mut summary = None;
    if let Some((entity, role)) = initial_grant {
        state
            .db
            .assign_role(user.id, entity.id, role.id, initial_recursive)
            .await?;
        state
            .db
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "role.assigned".into(),
                target_type: "role_assignment".into(),
                target_id: user.id.to_string(),
                payload_json: json!({
                    "user_id": user.id,
                    "username": user.username,
                    "entity_path": entity.path.as_str(),
                    "role_name": role.name,
                    "recursive": initial_recursive,
                })
                .to_string(),
                created_at: Utc::now(),
            })
            .await?;
        summary = Some(UserAssignmentSummary {
            entity_id: entity.id,
            entity_path: entity.path.as_str().to_string(),
            role_id: role.id,
            role_name: role.name,
            recursive: initial_recursive,
        });
    }

    Ok((user, summary))
}

/// Updates user profile metadata (`display_name`, `email`, `active`) and optionally resets
/// password with full `entity:admin` scope and self-deactivation protections.
pub async fn update_user_account(
    state: &AppState,
    ctx: &AuthorizedContext,
    user_id: Uuid,
    display_name: Option<String>,
    email: Option<String>,
    active: Option<bool>,
    new_password: Option<String>,
) -> Result<UserRecord, IamError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(IamError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }
    let Some(existing) = state.db.get_user_by_id(user_id).await? else {
        return Err(IamError::NotFound("user not found".into()));
    };
    let assignments = state.db.list_role_assignments(user_id).await?;
    can_manage_user(ctx, &assignments)?;

    let next_display_name = match display_name {
        Some(v) => validate_display_name(&v)?,
        None => existing.display_name.clone(),
    };
    let next_email = match email {
        Some(v) => validate_email(&v)?,
        None => existing.email.clone(),
    };
    let next_active = active.unwrap_or(existing.active);

    if user_id == ctx.user_id && !next_active {
        return Err(IamError::Validation(
            "cannot deactivate your own active administrator account".into(),
        ));
    }

    let profile_changed = next_display_name != existing.display_name
        || next_email != existing.email
        || next_active != existing.active;
    if profile_changed {
        if !state
            .db
            .update_user_profile(user_id, &next_display_name, &next_email, next_active)
            .await?
        {
            return Err(IamError::NotFound("user not found".into()));
        }
        let audit_path = assignments
            .first()
            .map(|a| a.entity_path.as_str().to_string())
            .unwrap_or_else(|| "/root/".into());
        state
            .db
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: audit_path,
                action: "user.updated".into(),
                target_type: "user".into(),
                target_id: user_id.to_string(),
                payload_json: json!({
                    "username": existing.username,
                    "display_name": next_display_name,
                    "active": next_active,
                })
                .to_string(),
                created_at: Utc::now(),
            })
            .await?;
    }

    if let Some(raw_pw) = new_password
        && !raw_pw.is_empty()
    {
        validate_password(&raw_pw)?;
        let hash = hash_password(&raw_pw).map_err(|e| IamError::Validation(e.to_string()))?;
        if !state.db.update_user_password(user_id, &hash).await? {
            return Err(IamError::NotFound("user not found".into()));
        }
        let audit_path = assignments
            .first()
            .map(|a| a.entity_path.as_str().to_string())
            .unwrap_or_else(|| "/root/".into());
        state
            .db
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: audit_path,
                action: "user.password_reset".into(),
                target_type: "user".into(),
                target_id: user_id.to_string(),
                payload_json: json!({
                    "username": existing.username,
                    "reset_by": ctx.username,
                })
                .to_string(),
                created_at: Utc::now(),
            })
            .await?;
    }

    state
        .db
        .get_user_by_id(user_id)
        .await?
        .ok_or_else(|| IamError::NotFound("user not found".into()))
}

pub async fn grant_role_assignment(
    state: &AppState,
    ctx: &AuthorizedContext,
    user_id: Uuid,
    entity_id: Uuid,
    role_id: Uuid,
    recursive: bool,
) -> Result<(), IamError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(IamError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }
    let entity = state
        .db
        .get_entity(entity_id)
        .await?
        .ok_or_else(|| IamError::NotFound("entity not found".into()))?;
    let role = state
        .db
        .get_role_by_id(role_id)
        .await?
        .ok_or_else(|| IamError::NotFound("role not found".into()))?;
    ensure_can_grant_role(ctx, &role, &entity.path)?;

    let user = state
        .db
        .get_user_by_id(user_id)
        .await?
        .ok_or_else(|| IamError::NotFound("user not found".into()))?;

    let existing = state.db.list_role_assignments(user_id).await?;
    if existing
        .iter()
        .any(|a| a.entity_id == entity_id && a.role_id == role_id)
    {
        return Err(IamError::Conflict(
            "user already holds that role on this entity".into(),
        ));
    }

    if let Err(err) = state
        .db
        .assign_role(user_id, entity_id, role_id, recursive)
        .await
    {
        if is_unique_violation(&err) {
            return Err(IamError::Conflict(
                "user already holds that role on this entity".into(),
            ));
        }
        return Err(IamError::Db(err));
    }

    state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: entity.path.as_str().to_string(),
            action: "role.assigned".into(),
            target_type: "role_assignment".into(),
            target_id: user_id.to_string(),
            payload_json: json!({
                "user_id": user_id,
                "username": user.username,
                "entity_path": entity.path.as_str(),
                "role_name": role.name,
                "recursive": recursive,
            })
            .to_string(),
            created_at: Utc::now(),
        })
        .await?;

    Ok(())
}

pub async fn revoke_role_assignment(
    state: &AppState,
    ctx: &AuthorizedContext,
    assignment_id: Uuid,
) -> Result<(), IamError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(IamError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }
    let rec = state
        .db
        .get_role_assignment(assignment_id)
        .await?
        .ok_or_else(|| IamError::NotFound("role assignment not found".into()))?;
    let entity_path =
        EntityPath::parse(&rec.entity_path).map_err(|e| IamError::Validation(e.to_string()))?;
    if !ctx.can(Permission::EntityAdmin, &entity_path) {
        return Err(IamError::Forbidden(
            "entity:admin permission required on assignment entity".into(),
        ));
    }

    // Self-lockout guard: prevent revoking one's own last EntityAdmin grant on this path.
    if rec.user_id == ctx.user_id {
        let all_for_self = state.db.list_all_role_assignments().await?;
        let mut remaining_grants = Vec::new();
        let all_roles: BTreeMap<Uuid, Role> = state
            .db
            .list_roles()
            .await?
            .into_iter()
            .map(|r| (r.id, r))
            .collect();
        for a in all_for_self {
            if a.user_id == ctx.user_id
                && a.id != assignment_id
                && let (Ok(ep), Some(r)) =
                    (EntityPath::parse(&a.entity_path), all_roles.get(&a.role_id))
            {
                remaining_grants.push(RoleAssignment {
                    user_id: a.user_id,
                    entity_id: a.entity_id,
                    entity_path: ep,
                    recursive: a.recursive,
                    role_id: a.role_id,
                    permissions: r.permissions.clone(),
                });
            }
        }
        let simulated = AuthorizedContext::new(
            ctx.user_id,
            ctx.username.clone(),
            ctx.display_name.clone(),
            remaining_grants,
        );
        if !simulated.can(Permission::EntityAdmin, &entity_path) {
            return Err(IamError::Validation(
                "cannot revoke your own last entity:admin grant on this entity".into(),
            ));
        }
    }

    if !state.db.delete_role_assignment(assignment_id).await? {
        return Err(IamError::NotFound("role assignment not found".into()));
    }

    state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: rec.entity_path.clone(),
            action: "role.revoked".into(),
            target_type: "role_assignment".into(),
            target_id: assignment_id.to_string(),
            payload_json: json!({
                "user_id": rec.user_id,
                "entity_path": rec.entity_path,
                "role_name": rec.role_name,
            })
            .to_string(),
            created_at: Utc::now(),
        })
        .await?;

    Ok(())
}

// --- REST JSON API ---

#[derive(Debug, Deserialize)]
pub struct ApiCreateUserReq {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub entity_id: Option<Uuid>,
    #[serde(default)]
    pub role_id: Option<Uuid>,
    #[serde(default)]
    pub recursive: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ApiPatchUserReq {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApiAssignRoleReq {
    pub user_id: Uuid,
    pub entity_id: Uuid,
    pub role_id: Uuid,
    #[serde(default)]
    pub recursive: bool,
}

pub async fn api_list_users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "entity:admin permission required" })),
        )
            .into_response();
    }

    let users = state.db.list_users().await.unwrap_or_default();
    let roles: BTreeMap<Uuid, String> = state
        .db
        .list_roles()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id, r.name))
        .collect();

    let mut visible = Vec::new();
    for u in users {
        let grants = state
            .db
            .list_role_assignments(u.id)
            .await
            .unwrap_or_default();
        if !is_user_visible(&ctx, &grants) {
            continue;
        }
        let assignments = grants
            .into_iter()
            .filter(|a| ctx.can(Permission::EntityAdmin, &a.entity_path))
            .map(|a| UserAssignmentSummary {
                entity_id: a.entity_id,
                entity_path: a.entity_path.as_str().to_string(),
                role_id: a.role_id,
                role_name: roles
                    .get(&a.role_id)
                    .cloned()
                    .unwrap_or_else(|| "unknown".into()),
                recursive: a.recursive,
            })
            .collect();
        visible.push(UserPublic {
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            email: u.email,
            active: u.active,
            created_at: u.created_at.to_rfc3339(),
            assignments,
        });
    }
    (StatusCode::OK, Json(visible)).into_response()
}

pub async fn api_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiCreateUserReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match create_user_account(
        &state,
        &ctx,
        &req.username,
        &req.display_name,
        &req.email,
        &req.password,
        req.entity_id,
        req.role_id,
        req.recursive.unwrap_or(false),
    )
    .await
    {
        Ok((u, grant)) => (
            StatusCode::CREATED,
            Json(UserPublic {
                id: u.id,
                username: u.username,
                display_name: u.display_name,
                email: u.email,
                active: u.active,
                created_at: u.created_at.to_rfc3339(),
                assignments: grant.into_iter().collect(),
            }),
        )
            .into_response(),
        Err(err) => err.into_json_response(),
    }
}

pub async fn api_patch_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ApiPatchUserReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match update_user_account(
        &state,
        &ctx,
        id,
        req.display_name,
        req.email,
        req.active,
        req.password,
    )
    .await
    {
        Ok(u) => (
            StatusCode::OK,
            Json(UserPublic {
                id: u.id,
                username: u.username,
                display_name: u.display_name,
                email: u.email,
                active: u.active,
                created_at: u.created_at.to_rfc3339(),
                assignments: Vec::new(),
            }),
        )
            .into_response(),
        Err(err) => err.into_json_response(),
    }
}

pub async fn api_list_roles(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "entity:admin permission required" })),
        )
            .into_response();
    }
    let roles = state.db.list_roles().await.unwrap_or_default();
    (StatusCode::OK, Json(roles)).into_response()
}

pub async fn api_list_role_assignments(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "entity:admin permission required" })),
        )
            .into_response();
    }
    let all = state
        .db
        .list_all_role_assignments()
        .await
        .unwrap_or_default();
    let visible: Vec<_> = all
        .into_iter()
        .filter(|a| {
            EntityPath::parse(&a.entity_path).is_ok_and(|ep| ctx.can(Permission::EntityAdmin, &ep))
        })
        .collect();
    (StatusCode::OK, Json(visible)).into_response()
}

pub async fn api_assign_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiAssignRoleReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match grant_role_assignment(
        &state,
        &ctx,
        req.user_id,
        req.entity_id,
        req.role_id,
        req.recursive,
    )
    .await
    {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "assigned": true }))).into_response(),
        Err(err) => err.into_json_response(),
    }
}

pub async fn api_revoke_role_assignment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match revoke_role_assignment(&state, &ctx, id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "revoked": true }))).into_response(),
        Err(err) => err.into_json_response(),
    }
}

// --- SSR UI ---

#[derive(Debug, Default, Deserialize)]
pub struct IamFlashQuery {
    #[serde(default)]
    pub msg: String,
}

fn resolve_iam_notice(code: &str) -> &'static str {
    match code {
        "user_created" => "User account created and audited.",
        "user_updated" => "User profile updated and audited.",
        "password_reset" => "User password reset and audited.",
        "role_assigned" => "Role assignment granted and audited.",
        "role_revoked" => "Role assignment revoked and audited.",
        _ => "",
    }
}

pub struct UserRowVm {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub active: bool,
    pub created_at: String,
    pub roles_summary: String,
    pub is_self: bool,
}

pub struct EntityOptionVm {
    pub id: String,
    pub name: String,
    pub path: String,
}

pub struct RoleOptionVm {
    pub id: String,
    pub name: String,
    pub perm_count: usize,
    pub permissions_preview: String,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
pub struct AdminUsersTemplate {
    pub nav: NavCaps,
    pub users: Vec<UserRowVm>,
    pub active_count: usize,
    pub entities: Vec<EntityOptionVm>,
    pub roles: Vec<RoleOptionVm>,
    pub message: String,
    pub flash_error: Option<String>,
}

pub struct AssignmentRowVm {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub entity_path: String,
    pub role_name: String,
    pub recursive: bool,
    pub source: String,
    pub is_self_admin_guard: bool,
}

pub struct UserOptionVm {
    pub id: String,
    pub username: String,
    pub display_name: String,
}

#[derive(Template)]
#[template(path = "admin_roles.html")]
pub struct AdminRolesTemplate {
    pub nav: NavCaps,
    pub assignments: Vec<AssignmentRowVm>,
    pub users: Vec<UserOptionVm>,
    pub entities: Vec<EntityOptionVm>,
    pub roles: Vec<RoleOptionVm>,
    pub message: String,
    pub flash_error: Option<String>,
}

fn grantable_roles_for_ctx(
    ctx: &AuthorizedContext,
    all_roles: Vec<Role>,
    entities: &[Entity],
) -> Vec<RoleOptionVm> {
    let mut granted_perms: BTreeSet<Permission> = BTreeSet::new();
    for a in &ctx.assignments {
        granted_perms.extend(&a.permissions);
    }
    all_roles
        .into_iter()
        .filter(|r| {
            entities.iter().any(|e| {
                ctx.can(Permission::EntityAdmin, &e.path)
                    && r.permissions.iter().all(|p| ctx.can(*p, &e.path))
            }) || r.permissions.iter().all(|p| granted_perms.contains(p))
        })
        .map(|r| {
            let preview: Vec<&str> = r
                .permissions
                .iter()
                .take(6)
                .map(Permission::as_str)
                .collect();
            let suffix = if r.permissions.len() > 6 { ", …" } else { "" };
            RoleOptionVm {
                id: r.id.to_string(),
                name: r.name,
                perm_count: r.permissions.len(),
                permissions_preview: format!("{}{suffix}", preview.join(", ")),
            }
        })
        .collect()
}

async fn render_users_page(
    state: &AppState,
    ctx: &AuthorizedContext,
    message: &str,
    flash_error: Option<String>,
    status: StatusCode,
) -> Response {
    let all_entities: Vec<Entity> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::EntityAdmin, &e.path))
        .collect();
    let all_roles = state.db.list_roles().await.unwrap_or_default();
    let role_names: BTreeMap<Uuid, String> =
        all_roles.iter().map(|r| (r.id, r.name.clone())).collect();

    let raw_users = state.db.list_users().await.unwrap_or_default();
    let mut users = Vec::new();
    let mut active_count = 0usize;
    for u in raw_users {
        let grants = state
            .db
            .list_role_assignments(u.id)
            .await
            .unwrap_or_default();
        if !is_user_visible(ctx, &grants) {
            continue;
        }
        if u.active {
            active_count += 1;
        }
        let roles_summary = if grants.is_empty() {
            "No roles assigned".to_string()
        } else {
            grants
                .iter()
                .filter(|a| ctx.can(Permission::EntityAdmin, &a.entity_path))
                .map(|a| {
                    let rname = role_names
                        .get(&a.role_id)
                        .map(String::as_str)
                        .unwrap_or("role");
                    format!("{rname} @ {}", a.entity_path.as_str())
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        users.push(UserRowVm {
            id: u.id.to_string(),
            username: u.username,
            display_name: u.display_name,
            email: u.email,
            active: u.active,
            created_at: u.created_at.format("%Y-%m-%d").to_string(),
            roles_summary,
            is_self: u.id == ctx.user_id,
        });
    }

    let role_opts = grantable_roles_for_ctx(ctx, all_roles, &all_entities);
    let entity_opts = all_entities
        .into_iter()
        .map(|e| EntityOptionVm {
            id: e.id.to_string(),
            name: e.name,
            path: e.path.as_str().to_string(),
        })
        .collect();

    let tpl = AdminUsersTemplate {
        nav: NavCaps::from_ctx(ctx),
        users,
        active_count,
        entities: entity_opts,
        roles: role_opts,
        message: message.to_string(),
        flash_error,
    };

    match tpl.render() {
        Ok(html) => {
            let mut resp = (status, Html(html)).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn render_roles_page(
    state: &AppState,
    ctx: &AuthorizedContext,
    message: &str,
    flash_error: Option<String>,
    status: StatusCode,
) -> Response {
    let all_entities: Vec<Entity> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::EntityAdmin, &e.path))
        .collect();
    let all_roles = state.db.list_roles().await.unwrap_or_default();
    let raw_users = state.db.list_users().await.unwrap_or_default();
    let user_lookup: BTreeMap<Uuid, (String, String)> = raw_users
        .iter()
        .map(|u| (u.id, (u.username.clone(), u.display_name.clone())))
        .collect();

    let mut visible_users = Vec::new();
    for u in raw_users {
        let grants = state
            .db
            .list_role_assignments(u.id)
            .await
            .unwrap_or_default();
        if is_user_visible(ctx, &grants) {
            visible_users.push(UserOptionVm {
                id: u.id.to_string(),
                username: u.username,
                display_name: u.display_name,
            });
        }
    }

    let raw_assignments = state
        .db
        .list_all_role_assignments()
        .await
        .unwrap_or_default();
    let role_perms_by_id: BTreeMap<Uuid, BTreeSet<Permission>> = all_roles
        .iter()
        .map(|r| (r.id, r.permissions.clone()))
        .collect();
    let caller_assignments: Vec<_> = raw_assignments
        .iter()
        .filter(|a| a.user_id == ctx.user_id)
        .cloned()
        .collect();

    let assignments: Vec<AssignmentRowVm> = raw_assignments
        .into_iter()
        .filter(|a| {
            EntityPath::parse(&a.entity_path).is_ok_and(|ep| ctx.can(Permission::EntityAdmin, &ep))
        })
        .map(|a| {
            let (username, display_name) = user_lookup
                .get(&a.user_id)
                .cloned()
                .unwrap_or_else(|| ("unknown".into(), "Unknown User".into()));
            let is_self_admin_guard = a.user_id == ctx.user_id
                && EntityPath::parse(&a.entity_path).is_ok_and(|target_ep| {
                    let mut remaining_grants = Vec::new();
                    for item in &caller_assignments {
                        if item.id != a.id
                            && let (Ok(ep), Some(perms)) = (
                                EntityPath::parse(&item.entity_path),
                                role_perms_by_id.get(&item.role_id),
                            )
                        {
                            remaining_grants.push(RoleAssignment {
                                user_id: item.user_id,
                                entity_id: item.entity_id,
                                entity_path: ep,
                                recursive: item.recursive,
                                role_id: item.role_id,
                                permissions: perms.clone(),
                            });
                        }
                    }
                    let simulated = AuthorizedContext::new(
                        ctx.user_id,
                        ctx.username.clone(),
                        ctx.display_name.clone(),
                        remaining_grants,
                    );
                    !simulated.can(Permission::EntityAdmin, &target_ep)
                });
            AssignmentRowVm {
                id: a.id.to_string(),
                username,
                display_name,
                entity_path: a.entity_path,
                role_name: a.role_name,
                recursive: a.recursive,
                source: a.source,
                is_self_admin_guard,
            }
        })
        .collect();

    let role_opts = grantable_roles_for_ctx(ctx, all_roles, &all_entities);
    let entity_opts = all_entities
        .into_iter()
        .map(|e| EntityOptionVm {
            id: e.id.to_string(),
            name: e.name,
            path: e.path.as_str().to_string(),
        })
        .collect();

    let tpl = AdminRolesTemplate {
        nav: NavCaps::from_ctx(ctx),
        assignments,
        users: visible_users,
        entities: entity_opts,
        roles: role_opts,
        message: message.to_string(),
        flash_error,
    };

    match tpl.render() {
        Ok(html) => {
            let mut resp = (status, Html(html)).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn users_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IamFlashQuery>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    render_users_page(
        &state,
        &ctx,
        resolve_iam_notice(&q.msg),
        None,
        StatusCode::OK,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct CreateUserForm {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub entity_id: String,
    #[serde(default)]
    pub role_id: String,
    #[serde(default)]
    pub recursive: Option<String>,
}

pub async fn users_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateUserForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }

    let entity_id = if form.entity_id.trim().is_empty() {
        None
    } else {
        let Ok(uid) = Uuid::parse_str(form.entity_id.trim()) else {
            return render_users_page(
                &state,
                &ctx,
                "",
                Some("invalid initial entity identifier".into()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        };
        Some(uid)
    };
    let role_id = if form.role_id.trim().is_empty() {
        None
    } else {
        let Ok(uid) = Uuid::parse_str(form.role_id.trim()) else {
            return render_users_page(
                &state,
                &ctx,
                "",
                Some("invalid initial role identifier".into()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        };
        Some(uid)
    };
    let recursive = form
        .recursive
        .as_deref()
        .is_some_and(|v| matches!(v, "on" | "true" | "1"));

    match create_user_account(
        &state,
        &ctx,
        &form.username,
        &form.display_name,
        &form.email,
        &form.password,
        entity_id,
        role_id,
        recursive,
    )
    .await
    {
        Ok(_) => Redirect::to("/admin/users?msg=user_created").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_users_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserForm {
    pub display_name: String,
    pub email: String,
    #[serde(default)]
    pub active: Option<String>,
}

pub async fn users_update_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<UpdateUserForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    let active = form
        .active
        .as_deref()
        .is_some_and(|v| matches!(v, "on" | "true" | "1"));
    match update_user_account(
        &state,
        &ctx,
        id,
        Some(form.display_name),
        Some(form.email),
        Some(active),
        None,
    )
    .await
    {
        Ok(_) => Redirect::to("/admin/users?msg=user_updated").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_users_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordForm {
    pub password: String,
}

pub async fn users_reset_password_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<ResetPasswordForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    if form.password.trim().is_empty() {
        return render_users_page(
            &state,
            &ctx,
            "",
            Some(format!(
                "password must be at least {MIN_PASSWORD_CHARS} characters"
            )),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    match update_user_account(&state, &ctx, id, None, None, None, Some(form.password)).await {
        Ok(_) => Redirect::to("/admin/users?msg=password_reset").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_users_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}

pub async fn roles_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IamFlashQuery>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    render_roles_page(
        &state,
        &ctx,
        resolve_iam_notice(&q.msg),
        None,
        StatusCode::OK,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct AssignRoleForm {
    pub user_id: Uuid,
    pub entity_id: Uuid,
    pub role_id: Uuid,
    #[serde(default)]
    pub recursive: Option<String>,
}

pub async fn roles_assign_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AssignRoleForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    let recursive = form
        .recursive
        .as_deref()
        .is_some_and(|v| matches!(v, "on" | "true" | "1"));
    match grant_role_assignment(
        &state,
        &ctx,
        form.user_id,
        form.entity_id,
        form.role_id,
        recursive,
    )
    .await
    {
        Ok(()) => Redirect::to("/admin/roles?msg=role_assigned").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_roles_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}

pub async fn roles_revoke_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    match revoke_role_assignment(&state, &ctx, id).await {
        Ok(()) => Redirect::to("/admin/roles?msg=role_revoked").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_roles_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}
