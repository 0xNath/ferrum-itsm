#![forbid(unsafe_code)]

use std::fmt;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_core::entity::validate_slug;
use ferrum_core::{AuthorizedContext, Entity, Permission};
use ferrum_db::{AuditRepo, DbError, EntityRepo, NewAuditEntry};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, NavCaps};

pub const MAX_ENTITY_NAME_CHARS: usize = 120;
pub const MAX_ENTITY_DEPTH: usize = 16;

#[derive(Debug)]
pub enum EntityApiError {
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Validation(String),
    Db(DbError),
}

impl fmt::Display for EntityApiError {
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

impl std::error::Error for EntityApiError {}

impl From<DbError> for EntityApiError {
    fn from(err: DbError) -> Self {
        Self::Db(err)
    }
}

impl EntityApiError {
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

fn validate_entity_name(raw: &str) -> Result<String, EntityApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EntityApiError::Validation(
            "entity name must not be empty".into(),
        ));
    }
    if trimmed.chars().count() > MAX_ENTITY_NAME_CHARS {
        return Err(EntityApiError::Validation(format!(
            "entity name exceeds maximum of {MAX_ENTITY_NAME_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Creates a child entity under `parent_id` after verifying `Permission::EntityAdmin` on the
/// parent entity path and records an `entity.created` entry in the SHA-256 audit hash chain.
pub async fn create_child_entity(
    state: &AppState,
    ctx: &AuthorizedContext,
    parent_id: Uuid,
    raw_slug: &str,
    raw_name: &str,
) -> Result<Entity, EntityApiError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(EntityApiError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }
    let name = validate_entity_name(raw_name)?;
    let slug = raw_slug.trim();
    validate_slug(slug).map_err(|e| EntityApiError::Validation(e.to_string()))?;

    let Some(parent) = state.db.get_entity(parent_id).await? else {
        return Err(EntityApiError::NotFound("parent entity not found".into()));
    };
    if !ctx.can(Permission::EntityAdmin, &parent.path) {
        return Err(EntityApiError::Forbidden(
            "entity:admin permission required on parent entity".into(),
        ));
    }

    let child_path = parent
        .path
        .child_path(slug)
        .map_err(|e| EntityApiError::Validation(e.to_string()))?;
    if child_path.depth() > MAX_ENTITY_DEPTH {
        return Err(EntityApiError::Validation(format!(
            "entity hierarchy depth exceeds maximum of {MAX_ENTITY_DEPTH}"
        )));
    }
    if state
        .db
        .get_entity_by_path(child_path.as_str())
        .await?
        .is_some()
    {
        return Err(EntityApiError::Conflict(format!(
            "entity with path '{}' already exists",
            child_path.as_str()
        )));
    }

    let now = Utc::now();
    let entity = Entity {
        id: Uuid::new_v4(),
        parent_id: Some(parent.id),
        slug: slug.to_string(),
        name,
        path: child_path,
        created_at: now,
    };

    if let Err(err) = state.db.create_entity(&entity).await {
        if is_unique_violation(&err) {
            return Err(EntityApiError::Conflict(format!(
                "entity with path '{}' already exists",
                entity.path.as_str()
            )));
        }
        return Err(EntityApiError::Db(err));
    }

    state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: entity.path.as_str().to_string(),
            action: "entity.created".into(),
            target_type: "entity".into(),
            target_id: entity.id.to_string(),
            payload_json: json!({
                "parent_id": parent.id,
                "parent_path": parent.path.as_str(),
                "slug": entity.slug,
                "name": entity.name,
                "path": entity.path.as_str(),
            })
            .to_string(),
            created_at: now,
        })
        .await?;

    Ok(entity)
}

/// Renames an existing entity's display name after verifying `Permission::EntityAdmin` on that
/// entity's path and records an `entity.renamed` entry in the SHA-256 audit hash chain.
pub async fn rename_entity(
    state: &AppState,
    ctx: &AuthorizedContext,
    entity_id: Uuid,
    raw_name: &str,
) -> Result<Entity, EntityApiError> {
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return Err(EntityApiError::Forbidden(
            "entity:admin permission required".into(),
        ));
    }
    let new_name = validate_entity_name(raw_name)?;

    let Some(mut entity) = state.db.get_entity(entity_id).await? else {
        return Err(EntityApiError::NotFound("entity not found".into()));
    };
    if !ctx.can(Permission::EntityAdmin, &entity.path) {
        return Err(EntityApiError::Forbidden(
            "entity:admin permission required on entity".into(),
        ));
    }

    let old_name = entity.name.clone();
    if !state.db.update_entity_name(entity.id, &new_name).await? {
        return Err(EntityApiError::NotFound("entity not found".into()));
    }
    entity.name = new_name;

    state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: entity.path.as_str().to_string(),
            action: "entity.renamed".into(),
            target_type: "entity".into(),
            target_id: entity.id.to_string(),
            payload_json: json!({
                "old_name": old_name,
                "new_name": entity.name,
                "path": entity.path.as_str(),
            })
            .to_string(),
            created_at: Utc::now(),
        })
        .await?;

    Ok(entity)
}

// --- REST JSON API ---

#[derive(Debug, Deserialize)]
pub struct ApiCreateEntityRequest {
    pub parent_id: Uuid,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct ApiRenameEntityRequest {
    pub name: String,
}

pub async fn api_create_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiCreateEntityRequest>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match create_child_entity(&state, &ctx, req.parent_id, &req.slug, &req.name).await {
        Ok(entity) => (StatusCode::CREATED, Json(entity)).into_response(),
        Err(err) => err.into_json_response(),
    }
}

pub async fn api_rename_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ApiRenameEntityRequest>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match rename_entity(&state, &ctx, id, &req.name).await {
        Ok(entity) => (StatusCode::OK, Json(entity)).into_response(),
        Err(err) => err.into_json_response(),
    }
}

// --- SSR UI ---

pub struct EntityRowVm {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub path: String,
    pub parent_path: String,
    pub depth: usize,
    pub created_at: String,
}

#[derive(Template)]
#[template(path = "entities.html")]
pub struct EntitiesTemplate {
    pub nav: NavCaps,
    pub entities: Vec<EntityRowVm>,
    pub flash_error: Option<String>,
}

fn parent_path_display(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => "—".to_string(),
        Some((prefix, _)) => format!("{prefix}/"),
    }
}

async fn render_entities_page(
    state: &AppState,
    ctx: &AuthorizedContext,
    flash_error: Option<String>,
    status: StatusCode,
) -> Response {
    let visible: Vec<EntityRowVm> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::EntityAdmin, &e.path))
        .map(|e| {
            let depth = e.path.depth();
            let parent_path = parent_path_display(e.path.as_str());
            EntityRowVm {
                id: e.id.to_string(),
                name: e.name,
                slug: e.slug,
                path: e.path.as_str().to_string(),
                parent_path,
                depth,
                created_at: e.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            }
        })
        .collect();

    let tpl = EntitiesTemplate {
        nav: NavCaps::from_ctx(ctx),
        entities: visible,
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

pub async fn entities_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    render_entities_page(&state, &ctx, None, StatusCode::OK).await
}

#[derive(Debug, Deserialize)]
pub struct CreateEntityForm {
    pub parent_id: String,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct RenameEntityForm {
    pub name: String,
}

pub async fn entities_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateEntityForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    let Ok(parent_id) = Uuid::parse_str(form.parent_id.trim()) else {
        return render_entities_page(
            &state,
            &ctx,
            Some("invalid parent entity identifier".into()),
            StatusCode::BAD_REQUEST,
        )
        .await;
    };
    match create_child_entity(&state, &ctx, parent_id, &form.slug, &form.name).await {
        Ok(_) => Redirect::to("/admin/entities").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_entities_page(&state, &ctx, Some(err.to_string()), status).await
        }
    }
}

pub async fn entities_rename_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<RenameEntityForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    match rename_entity(&state, &ctx, id, &form.name).await {
        Ok(_) => Redirect::to("/admin/entities").into_response(),
        Err(err) => {
            let status = err.status_code();
            render_entities_page(&state, &ctx, Some(err.to_string()), status).await
        }
    }
}
