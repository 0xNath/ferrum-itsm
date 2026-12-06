#![forbid(unsafe_code)]

use std::collections::HashMap;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::{DateTime, Duration, Utc};
use ferrum_core::{Entity, EntityPath, ModuleId, Permission};
use ferrum_db::{EntityRepo, UserRepo};
use ferrum_siem::{SiemError, SiemExportFormat, format_records};
use ferrum_vault::{CreateSecretInput, VaultError, VaultSecretStatus};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, NavCaps};

fn module_disabled_response(name: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("module '{name}' is disabled") })),
    )
        .into_response()
}

fn vault_err_response(err: VaultError) -> Response {
    let status = match &err {
        VaultError::Authz(_) | VaultError::SelfApprovalForbidden => StatusCode::FORBIDDEN,
        VaultError::NotFound => StatusCode::NOT_FOUND,
        VaultError::AlreadyBurned | VaultError::Expired => StatusCode::GONE,
        VaultError::AwaitingSecondApprover | VaultError::AlreadyApproved => StatusCode::CONFLICT,
        VaultError::Validation(_) | VaultError::NotBreakGlass => StatusCode::BAD_REQUEST,
        VaultError::Crypto(_) | VaultError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

fn siem_err_response(err: SiemError) -> Response {
    let status = match &err {
        SiemError::Authz(_) => StatusCode::FORBIDDEN,
        SiemError::Validation(_) => StatusCode::BAD_REQUEST,
        SiemError::Sink(_) => StatusCode::BAD_GATEWAY,
        SiemError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

// --- REST API: Ephemeral Vault ---

#[derive(Debug, Deserialize)]
pub struct ApiCreateSecretRequest {
    pub entity_path: String,
    pub label: String,
    pub plaintext: String,
    #[serde(default)]
    pub linked_ticket_id: Option<Uuid>,
    #[serde(default)]
    pub linked_ci_id: Option<Uuid>,
    #[serde(default)]
    pub require_second_approver: bool,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub rotation_due_at: Option<DateTime<Utc>>,
}

pub async fn api_list_vault_secrets(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.vault.list_secrets(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => vault_err_response(err),
    }
}

pub async fn api_create_vault_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiCreateSecretRequest>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let input = CreateSecretInput {
        entity_path: req.entity_path,
        label: req.label,
        plaintext: req.plaintext,
        linked_ticket_id: req.linked_ticket_id,
        linked_ci_id: req.linked_ci_id,
        require_second_approver: req.require_second_approver,
        ttl_secs: req.ttl_secs,
        rotation_due_at: req.rotation_due_at,
    };
    match state.vault.create_secret(&ctx, input).await {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(err) => vault_err_response(err),
    }
}

pub async fn api_approve_vault_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.vault.approve_breakglass(&ctx, id).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => vault_err_response(err),
    }
}

/// POST-only burn-after-reading reveal endpoint. Never cached, never in URLs.
pub async fn api_reveal_vault_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.vault.reveal_and_burn(&ctx, id).await {
        Ok(revealed) => {
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "summary": revealed.summary,
                    "plaintext": revealed.plaintext(),
                    "burned": true
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(err) => vault_err_response(err),
    }
}

// --- REST API: SIEM & Compliance ---

#[derive(Debug, Deserialize)]
pub struct SiemExportQuery {
    #[serde(default = "default_export_fmt")]
    pub format: String,
}

fn default_export_fmt() -> String {
    "json".into()
}

pub async fn api_siem_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SiemExportQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Siem) {
        return module_disabled_response("siem");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let Some(fmt) = SiemExportFormat::parse(&query.format) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported format; expected json|cef|syslog|grail" })),
        )
            .into_response();
    };
    match state.siem.export(&ctx, fmt).await {
        Ok(body) => {
            let ext = match fmt {
                SiemExportFormat::Json => "json",
                SiemExportFormat::Cef => "cef",
                SiemExportFormat::Syslog => "log",
                SiemExportFormat::Grail => "grail.json",
            };
            let mut resp = (StatusCode::OK, body).into_response();
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(fmt.content_type()));
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(disp) = HeaderValue::from_str(&format!(
                "attachment; filename=\"ferrum-siem-export.{ext}\""
            )) {
                resp.headers_mut().insert(CONTENT_DISPOSITION, disp);
            }
            resp
        }
        Err(err) => siem_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct ApiLegalHoldRequest {
    pub audit_seq: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub release: bool,
}

pub async fn api_siem_legal_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiLegalHoldRequest>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Siem) {
        return module_disabled_response("siem");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    if req.release {
        match state.siem.remove_legal_hold(&ctx, req.audit_seq).await {
            Ok(removed) => (
                StatusCode::OK,
                Json(json!({ "audit_seq": req.audit_seq, "released": removed })),
            )
                .into_response(),
            Err(err) => siem_err_response(err),
        }
    } else {
        match state
            .siem
            .place_legal_hold(&ctx, req.audit_seq, &req.reason)
            .await
        {
            Ok(hold) => (StatusCode::CREATED, Json(hold)).into_response(),
            Err(err) => siem_err_response(err),
        }
    }
}

// --- SSR UI: /vault (Ephemeral Secret Workbench) ---

struct VaultRowVm {
    id: Uuid,
    label: String,
    entity_path: String,
    owner_name: String,
    approver_name: String,
    require_second_approver: bool,
    status_label: String,
    status_class: &'static str,
    rotation_label: String,
    rotation_class: &'static str,
    expires_at: String,
    can_approve: bool,
    can_reveal: bool,
}

#[derive(Template)]
#[template(path = "vault.html")]
struct VaultTemplate {
    nav: NavCaps,
    active_count: usize,
    pending_count: usize,
    burned_count: usize,
    overdue_count: usize,
    can_write: bool,
    entities: Vec<Entity>,
    secrets: Vec<VaultRowVm>,
    revealed_label: Option<String>,
    revealed_plaintext: Option<String>,
    flash_error: Option<String>,
}

fn has_any_vault_perm(ctx: &ferrum_core::AuthorizedContext) -> bool {
    ctx.can_anywhere(Permission::VaultRead)
        || ctx.can_anywhere(Permission::VaultWrite)
        || ctx.can_anywhere(Permission::VaultApprove)
}

fn vault_error_status(err: &VaultError) -> StatusCode {
    match err {
        VaultError::Authz(_) | VaultError::SelfApprovalForbidden => StatusCode::FORBIDDEN,
        VaultError::NotFound => StatusCode::NOT_FOUND,
        VaultError::AlreadyBurned | VaultError::Expired => StatusCode::GONE,
        VaultError::AwaitingSecondApprover | VaultError::AlreadyApproved => StatusCode::CONFLICT,
        VaultError::Validation(_) | VaultError::NotBreakGlass => StatusCode::BAD_REQUEST,
        VaultError::Crypto(_) | VaultError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn render_vault_page(
    state: &AppState,
    ctx: &ferrum_core::AuthorizedContext,
    revealed: Option<(String, String)>,
    flash_error: Option<String>,
    status: StatusCode,
) -> Response {
    let secrets = state.vault.list_secrets(ctx).await.unwrap_or_default();
    let entities: Vec<Entity> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::VaultWrite, &e.path))
        .collect();
    let users: HashMap<Uuid, String> = state
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|u| (u.id, u.display_name))
        .collect();

    let mut active_count = 0usize;
    let mut pending_count = 0usize;
    let mut burned_count = 0usize;
    let mut overdue_count = 0usize;

    let rows: Vec<VaultRowVm> = secrets
        .into_iter()
        .map(|s| {
            match s.status {
                VaultSecretStatus::Active => active_count += 1,
                VaultSecretStatus::PendingApproval => pending_count += 1,
                VaultSecretStatus::Burned => burned_count += 1,
                VaultSecretStatus::RotationOverdue => {
                    active_count += 1;
                    overdue_count += 1;
                }
                VaultSecretStatus::Expired => {}
            }
            let (status_label, status_class) = match s.status {
                VaultSecretStatus::Active => ("Ready (Burn-on-Read)".into(), "sla-ontrack"),
                VaultSecretStatus::PendingApproval => {
                    ("Awaiting 2nd Approver".into(), "sla-atrisk")
                }
                VaultSecretStatus::Burned => ("Burned (0 bytes)".into(), "badge"),
                VaultSecretStatus::Expired => ("Expired".into(), "sla-breached"),
                VaultSecretStatus::RotationOverdue => ("Rotation Overdue".into(), "sla-breached"),
            };
            let (rotation_label, rotation_class) = if let Some(due) = s.rotation_due_at {
                if s.rotation_overdue {
                    (
                        format!("Overdue ({})", due.format("%Y-%m-%d")),
                        "sla-breached",
                    )
                } else {
                    (format!("Due {}", due.format("%Y-%m-%d")), "sla-ontrack")
                }
            } else {
                ("Ephemeral only".into(), "badge")
            };
            let secret_path = EntityPath::parse(&s.entity_path).ok();
            let can_approve = secret_path
                .as_ref()
                .is_some_and(|p| ctx.can(Permission::VaultApprove, p))
                && s.status == VaultSecretStatus::PendingApproval
                && s.owner_id != ctx.user_id;
            let can_reveal = secret_path
                .as_ref()
                .is_some_and(|p| ctx.can(Permission::VaultRead, p))
                && matches!(
                    s.status,
                    VaultSecretStatus::Active | VaultSecretStatus::RotationOverdue
                );
            VaultRowVm {
                id: s.id,
                label: s.label,
                entity_path: s.entity_path,
                owner_name: users
                    .get(&s.owner_id)
                    .cloned()
                    .unwrap_or_else(|| s.owner_id.to_string()),
                approver_name: s
                    .approved_by
                    .and_then(|u| users.get(&u).cloned())
                    .unwrap_or_else(|| "—".into()),
                require_second_approver: s.require_second_approver,
                status_label,
                status_class,
                rotation_label,
                rotation_class,
                expires_at: s.expires_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                can_approve,
                can_reveal,
            }
        })
        .collect();

    let (revealed_label, revealed_plaintext) = match revealed {
        Some((l, p)) => (Some(l), Some(p)),
        None => (None, None),
    };

    let tpl = VaultTemplate {
        nav: NavCaps::from_ctx(ctx),
        active_count,
        pending_count,
        burned_count,
        overdue_count,
        can_write: ctx.can_anywhere(Permission::VaultWrite),
        entities,
        secrets: rows,
        revealed_label,
        revealed_plaintext,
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

pub async fn vault_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !has_any_vault_perm(&ctx) {
        return (StatusCode::FORBIDDEN, "vault permission required").into_response();
    }
    render_vault_page(&state, &ctx, None, None, StatusCode::OK).await
}

#[derive(Debug, Deserialize)]
pub struct VaultCreateForm {
    pub entity_path: String,
    pub label: String,
    pub plaintext: String,
    #[serde(default)]
    pub require_second_approver: Option<String>,
    #[serde(default)]
    pub ttl_hours: Option<String>,
    #[serde(default)]
    pub rotation_days: Option<String>,
}

fn parse_optional_positive_i64(
    raw: Option<&str>,
    field_label: &str,
) -> Result<Option<i64>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let val = trimmed
        .parse::<i64>()
        .map_err(|_| format!("{field_label} must be a positive whole number"))?;
    if val <= 0 {
        return Err(format!("{field_label} must be greater than zero"));
    }
    Ok(Some(val))
}

pub async fn vault_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<VaultCreateForm>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !has_any_vault_perm(&ctx) {
        return (StatusCode::FORBIDDEN, "vault permission required").into_response();
    }
    let ttl_hours = match parse_optional_positive_i64(form.ttl_hours.as_deref(), "TTL (hours)") {
        Ok(val) => val.unwrap_or(24).clamp(1, 720),
        Err(msg) => {
            return render_vault_page(&state, &ctx, None, Some(msg), StatusCode::BAD_REQUEST).await;
        }
    };
    let rotation_days =
        match parse_optional_positive_i64(form.rotation_days.as_deref(), "Rotation Due (days)") {
            Ok(val) => val.map(|d| d.clamp(1, 365)),
            Err(msg) => {
                return render_vault_page(&state, &ctx, None, Some(msg), StatusCode::BAD_REQUEST)
                    .await;
            }
        };
    let ttl_secs = ttl_hours * 3600;
    let rotation_due_at = rotation_days.map(|d| Utc::now() + Duration::days(d));
    let input = CreateSecretInput {
        entity_path: form.entity_path,
        label: form.label,
        plaintext: form.plaintext,
        linked_ticket_id: None,
        linked_ci_id: None,
        require_second_approver: matches!(
            form.require_second_approver.as_deref(),
            Some("true" | "on" | "1")
        ),
        ttl_secs: Some(ttl_secs),
        rotation_due_at,
    };
    match state.vault.create_secret(&ctx, input).await {
        Ok(_) => Redirect::to("/vault").into_response(),
        Err(err) => {
            let status = vault_error_status(&err);
            render_vault_page(&state, &ctx, None, Some(err.to_string()), status).await
        }
    }
}

pub async fn vault_approve_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !has_any_vault_perm(&ctx) {
        return (StatusCode::FORBIDDEN, "vault permission required").into_response();
    }
    match state.vault.approve_breakglass(&ctx, id).await {
        Ok(_) => Redirect::to("/vault").into_response(),
        Err(err) => {
            let status = vault_error_status(&err);
            render_vault_page(&state, &ctx, None, Some(err.to_string()), status).await
        }
    }
}

pub async fn vault_reveal_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Vault) {
        return module_disabled_response("vault");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !has_any_vault_perm(&ctx) {
        return (StatusCode::FORBIDDEN, "vault permission required").into_response();
    }
    match state.vault.reveal_and_burn(&ctx, id).await {
        Ok(revealed) => {
            render_vault_page(
                &state,
                &ctx,
                Some((
                    revealed.summary.label.clone(),
                    revealed.plaintext().to_string(),
                )),
                None,
                StatusCode::OK,
            )
            .await
        }
        Err(err) => {
            let status = vault_error_status(&err);
            render_vault_page(&state, &ctx, None, Some(err.to_string()), status).await
        }
    }
}

// --- SSR UI: /admin/siem (Unified SIEM & Compliance Dashboard) ---

struct SiemRecordVm {
    seq: i64,
    created_at: String,
    entity_path: String,
    action: String,
    nis2_badge: String,
    iso_badge: String,
    soc2_badge: String,
    hash_short: String,
    legal_hold: bool,
    legal_hold_reason: String,
    redacted_count: usize,
}

#[derive(Template)]
#[template(path = "siem.html")]
struct SiemTemplate {
    nav: NavCaps,
    chain_valid: bool,
    chain_error: Option<String>,
    total_events: usize,
    coverage_pct: u8,
    nis2_count: usize,
    iso27001_count: usize,
    soc2_count: usize,
    legal_hold_count: usize,
    nis2_controls: Vec<String>,
    iso27001_controls: Vec<String>,
    soc2_controls: Vec<String>,
    retention_default_days: i64,
    retention_security_days: i64,
    bus_backend: String,
    can_manage: bool,
    records: Vec<SiemRecordVm>,
    preview_format: String,
    preview_body: String,
}

#[derive(Debug, Deserialize)]
pub struct SiemPageQuery {
    #[serde(default = "default_preview_fmt")]
    pub preview: String,
}

fn default_preview_fmt() -> String {
    "grail".into()
}

pub async fn siem_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SiemPageQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Siem) {
        return module_disabled_response("siem");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let snap = match state.siem.dashboard(&ctx).await {
        Ok(s) => s,
        Err(err) => return siem_err_response(err),
    };
    let fmt = SiemExportFormat::parse(&query.preview).unwrap_or(SiemExportFormat::Grail);
    let preview_slice: Vec<_> = snap.records.iter().rev().take(3).cloned().collect();
    let preview_body = format_records(&preview_slice, fmt);

    let records: Vec<SiemRecordVm> = snap
        .records
        .iter()
        .rev()
        .take(25)
        .map(|r| SiemRecordVm {
            seq: r.seq,
            created_at: r.created_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            entity_path: r.entity_path.clone(),
            action: r.action.clone(),
            nis2_badge: r
                .compliance
                .nis2
                .first()
                .cloned()
                .unwrap_or_else(|| "NIS2".into()),
            iso_badge: r
                .compliance
                .iso27001
                .first()
                .cloned()
                .unwrap_or_else(|| "ISO27001".into()),
            soc2_badge: r
                .compliance
                .soc2
                .first()
                .cloned()
                .unwrap_or_else(|| "SOC2".into()),
            hash_short: r.entry_hash.chars().take(12).collect(),
            legal_hold: r.legal_hold,
            legal_hold_reason: r.legal_hold_reason.clone().unwrap_or_default(),
            redacted_count: r.redacted_secrets_count,
        })
        .collect();

    let tpl = SiemTemplate {
        nav: NavCaps::from_ctx(&ctx),
        chain_valid: snap.chain_valid,
        chain_error: snap.chain_error,
        total_events: snap.compliance.total_events,
        coverage_pct: snap.compliance.coverage_pct,
        nis2_count: snap.compliance.nis2_controls.len(),
        iso27001_count: snap.compliance.iso27001_controls.len(),
        soc2_count: snap.compliance.soc2_controls.len(),
        legal_hold_count: snap.legal_holds.len(),
        nis2_controls: snap.compliance.nis2_controls,
        iso27001_controls: snap.compliance.iso27001_controls,
        soc2_controls: snap.compliance.soc2_controls,
        retention_default_days: snap.retention_policy.default_days,
        retention_security_days: snap.retention_policy.security_days,
        bus_backend: state.bus.backend_name().to_string(),
        can_manage: ctx.can_anywhere(Permission::SiemManage),
        records,
        preview_format: fmt.as_str().to_string(),
        preview_body,
    };

    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct SiemLegalHoldForm {
    pub audit_seq: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub action: String,
}

pub async fn siem_legal_hold_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SiemLegalHoldForm>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::Siem) {
        return module_disabled_response("siem");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if form.action == "release" {
        if let Err(err) = state.siem.remove_legal_hold(&ctx, form.audit_seq).await {
            return siem_err_response(err);
        }
    } else {
        let reason = if form.reason.trim().is_empty() {
            "Compliance investigation hold"
        } else {
            form.reason.trim()
        };
        if let Err(err) = state
            .siem
            .place_legal_hold(&ctx, form.audit_seq, reason)
            .await
        {
            return siem_err_response(err);
        }
    }
    Redirect::to("/admin/siem").into_response()
}
