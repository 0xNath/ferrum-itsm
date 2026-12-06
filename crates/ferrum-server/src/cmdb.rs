#![forbid(unsafe_code)]

use askama::Template;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_cmdb::{
    AGENT_SIGNATURE_HEADER, AGENT_TIMESTAMP_HEADER, AgentTelemetryPayload, CiListFilter,
    CiRelationDetail, CiStatus, CmdbError, CreateCiInput, Criticality, ImpactedService,
    ReconcileDecision, RelationKind, UpdateCiInput, verify_agent_signature,
};
use ferrum_core::{Entity, ModuleId, Permission};
use ferrum_db::{EntityRepo, TicketRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::state::{AppState, NavCaps, is_technician};

fn ensure_cmdb_enabled(state: &AppState) -> Result<(), Response> {
    if !state.modules.is_enabled(ModuleId::Cmdb) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "CMDB module is disabled ([modules] cmdb = false)" })),
        )
            .into_response());
    }
    Ok(())
}

fn ensure_cmdb_enabled_html(state: &AppState) -> Result<(), Response> {
    if !state.modules.is_enabled(ModuleId::Cmdb) {
        return Err((
            StatusCode::NOT_FOUND,
            "CMDB module is disabled. Enable [modules] cmdb = true in config.toml.",
        )
            .into_response());
    }
    Ok(())
}

fn cmdb_err_response(err: CmdbError) -> Response {
    match err {
        CmdbError::Authz(e) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
        CmdbError::CiNotFound
        | CmdbError::EntityNotFound
        | CmdbError::TicketNotFound
        | CmdbError::RelationNotFound
        | CmdbError::FindingNotFound => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        CmdbError::CiTypeNotFound(_) | CmdbError::Schema(_) | CmdbError::Validation(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
        CmdbError::Db(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn render_template<T: Template>(tmpl: &T) -> Response {
    match tmpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template render error: {err}"),
        )
            .into_response(),
    }
}

// --- REST JSON API ---

#[derive(Debug, Default, Deserialize)]
pub struct ListCisQuery {
    #[serde(default)]
    pub ci_type: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub criticality: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub entity: Option<String>,
}

fn parse_optional_status(
    raw: Option<&str>,
    ignore_empty: bool,
) -> Result<Option<CiStatus>, Response> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() && ignore_empty {
        return Ok(None);
    }
    CiStatus::parse(trimmed).map(Some).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid status" })),
        )
            .into_response()
    })
}

fn parse_optional_criticality(
    raw: Option<&str>,
    ignore_empty: bool,
) -> Result<Option<Criticality>, Response> {
    let Some(c) = raw else {
        return Ok(None);
    };
    let trimmed = c.trim();
    if trimmed.is_empty() && ignore_empty {
        return Ok(None);
    }
    Criticality::parse(trimmed).map(Some).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid criticality" })),
        )
            .into_response()
    })
}

pub async fn api_list_cis(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListCisQuery>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let status = match parse_optional_status(q.status.as_deref(), true) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let criticality = match parse_optional_criticality(q.criticality.as_deref(), true) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let filter = CiListFilter {
        ci_type_slug: q.ci_type.filter(|s| !s.is_empty()),
        status,
        criticality,
        q: q.q.filter(|s| !s.trim().is_empty()),
        entity_path: q.entity.filter(|s| !s.trim().is_empty()),
    };
    match state.cmdb.list_cis(&ctx, &filter).await {
        Ok(cis) => (StatusCode::OK, Json(cis)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateCiReq {
    pub entity_id: Uuid,
    pub ci_type_slug: String,
    pub name: String,
    pub external_key: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub criticality: Option<String>,
    #[serde(default = "default_empty_obj")]
    pub attributes: Value,
}

fn default_empty_obj() -> Value {
    json!({})
}

pub async fn api_create_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCiReq>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let status = match parse_optional_status(req.status.as_deref(), true) {
        Ok(s) => s.unwrap_or(CiStatus::Active),
        Err(resp) => return resp,
    };
    let criticality = match parse_optional_criticality(req.criticality.as_deref(), true) {
        Ok(c) => c.unwrap_or(Criticality::Medium),
        Err(resp) => return resp,
    };

    let input = CreateCiInput {
        entity_id: req.entity_id,
        ci_type_slug: req.ci_type_slug,
        name: req.name,
        external_key: req.external_key,
        status,
        criticality,
        attributes: req.attributes,
    };
    match state.cmdb.create_ci(&ctx, input).await {
        Ok(ci) => (StatusCode::CREATED, Json(ci)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn api_get_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.cmdb.get_ci(&ctx, id).await {
        Ok(ci) => (StatusCode::OK, Json(ci)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct PatchCiReq {
    pub name: Option<String>,
    pub status: Option<String>,
    pub criticality: Option<String>,
    pub attributes: Option<Value>,
}

pub async fn api_patch_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<PatchCiReq>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let status = match parse_optional_status(req.status.as_deref(), false) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let criticality = match parse_optional_criticality(req.criticality.as_deref(), false) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let patch = UpdateCiInput {
        name: req.name,
        status,
        criticality,
        attributes: req.attributes,
    };
    match state.cmdb.update_ci(&ctx, id, patch).await {
        Ok(ci) => (StatusCode::OK, Json(ci)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateRelationReq {
    pub source_ci_id: Uuid,
    pub target_ci_id: Uuid,
    pub relation_kind: String,
}

pub async fn api_create_relation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRelationReq>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let Some(kind) = RelationKind::parse(&req.relation_kind) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid relation_kind" })),
        )
            .into_response();
    };
    match state
        .cmdb
        .add_relation(&ctx, req.source_ci_id, req.target_ci_id, kind)
        .await
    {
        Ok(rel) => (StatusCode::CREATED, Json(rel)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn api_delete_relation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.cmdb.remove_relation(&ctx, id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "deleted": true }))).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn api_ci_impact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.cmdb.compute_ci_impact(&ctx, &[id], 10).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

/// `POST /api/v1/cmdb/ingest` — HMAC-SHA256 + timestamp verified `glpi-agent-rs` telemetry ingestion.
pub async fn api_cmdb_ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(cfg) = state
        .config
        .cmdb
        .agent_ingest
        .as_ref()
        .filter(|c| c.enabled)
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "CMDB agent ingestion is not enabled" })),
        )
            .into_response();
    };

    let ts = headers
        .get(AGENT_TIMESTAMP_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get(AGENT_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Err(err) = verify_agent_signature(
        cfg.secret.as_bytes(),
        ts,
        sig,
        &body,
        Utc::now().timestamp(),
        cfg.max_skew_secs,
    ) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let payload: AgentTelemetryPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid telemetry JSON: {err}") })),
            )
                .into_response();
        }
    };

    match state
        .cmdb
        .ingest_agent_telemetry(
            &cfg.default_entity_path,
            &payload,
            &state.config.cmdb.ignored_fields,
        )
        .await
    {
        Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ListDriftQuery {
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn api_list_drift(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListDriftQuery>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let status = q.status.as_deref().filter(|s| !s.is_empty());
    match state.cmdb.list_drift_findings(&ctx, status).await {
        Ok(findings) => (StatusCode::OK, Json(findings)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct ReconcileReq {
    pub decision: ReconcileDecision,
}

pub async fn api_reconcile_drift(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ReconcileReq>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.cmdb.reconcile_drift(&ctx, id, req.decision).await {
        Ok(finding) => (StatusCode::OK, Json(finding)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct LinkTicketCiReq {
    pub ci_id: Uuid,
}

pub async fn api_link_ticket_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<LinkTicketCiReq>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state
        .cmdb
        .link_ci_to_ticket(&ctx, ticket_id, req.ci_id)
        .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn api_unlink_ticket_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((ticket_id, ci_id)): Path<(Uuid, Uuid)>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state
        .cmdb
        .unlink_ci_from_ticket(&ctx, ticket_id, ci_id)
        .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

// --- Native Tabler SSR UI ---

struct CiRowView {
    id: Uuid,
    name: String,
    ci_type_slug: String,
    external_key: String,
    entity_path: String,
    status: String,
    status_class: String,
    criticality: String,
    crit_class: String,
    last_seen: String,
}

struct DriftRowView {
    id: Uuid,
    ci_name: String,
    ci_type_slug: String,
    external_key: String,
    entity_path: String,
    source: String,
    drift_kind: String,
    proposed_action: String,
    diff_summary: String,
    detected_at: String,
}

#[derive(Template)]
#[template(path = "cmdb.html")]
struct CmdbExplorerTemplate {
    nav: NavCaps,
    total_cis: usize,
    business_services: usize,
    open_drift_count: usize,
    health_pct: u8,
    filter_type: String,
    filter_criticality: String,
    filter_status: String,
    filter_q: String,
    filter_entity: String,
    ci_types: Vec<String>,
    readable_entities: Vec<Entity>,
    writable_entities: Vec<Entity>,
    can_write: bool,
    cis: Vec<CiRowView>,
    drift_findings: Vec<DriftRowView>,
    can_reconcile: bool,
}

struct AttrPair {
    key: String,
    value: String,
}

struct LinkedTicketView {
    id: Uuid,
    number: i64,
    title: String,
    kind: String,
    status: String,
    priority: String,
}

struct PeerCiOption {
    id: Uuid,
    name: String,
    ci_type_slug: String,
    entity_path: String,
}

#[derive(Template)]
#[template(path = "cmdb_detail.html")]
struct CmdbDetailTemplate {
    nav: NavCaps,
    ci_id: Uuid,
    name: String,
    ci_type_slug: String,
    external_key: String,
    entity_path: String,
    status: String,
    status_class: String,
    criticality: String,
    crit_class: String,
    last_seen: String,
    can_write: bool,
    attributes_json_pretty: String,
    peer_cis: Vec<PeerCiOption>,
    attributes: Vec<AttrPair>,
    upstream: Vec<CiRelationDetail>,
    downstream: Vec<CiRelationDetail>,
    impact_score: u8,
    highest_criticality: String,
    highest_crit_class: String,
    impacted_services: Vec<ImpactedService>,
    dependency_paths: Vec<String>,
    dependency_graph_json: String,
    linked_tickets: Vec<LinkedTicketView>,
}

fn crit_badge_class(c: Criticality) -> String {
    match c {
        Criticality::Critical => "badge-critical".into(),
        Criticality::High => "badge-high".into(),
        Criticality::Medium => "badge-medium".into(),
        Criticality::Low => "badge-low".into(),
    }
}

fn status_badge_class(s: CiStatus) -> String {
    match s {
        CiStatus::Active => "badge-ontrack".into(),
        CiStatus::Maintenance => "badge-high".into(),
        CiStatus::Retired => "badge-low".into(),
        CiStatus::ShadowIt => "badge-critical".into(),
    }
}

fn format_attr_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(arr) => arr
            .iter()
            .map(format_attr_value)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null => "-".into(),
        Value::Object(_) => v.to_string(),
    }
}

fn summarize_diff(diff: &Value) -> String {
    if let Some(obs) = diff.get("observed_attributes").and_then(Value::as_object) {
        let keys: Vec<String> = obs
            .iter()
            .take(4)
            .map(|(k, v)| format!("{k}={}", format_attr_value(v)))
            .collect();
        return format!("Observed: {}", keys.join(", "));
    }
    if let Some(map) = diff.as_object() {
        let mut parts = Vec::new();
        for (k, v) in map.iter().take(4) {
            if let (Some(old), Some(new)) = (v.get("cmdb"), v.get("observed")) {
                parts.push(format!(
                    "{k}: {} -> {}",
                    format_attr_value(old),
                    format_attr_value(new)
                ));
            } else {
                parts.push(format!("{k}={}", format_attr_value(v)));
            }
        }
        return parts.join(" | ");
    }
    diff.to_string()
}

pub async fn cmdb_explorer_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListCisQuery>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbRead) {
        return (StatusCode::FORBIDDEN, "cmdb:read permission required").into_response();
    }

    let all_cis = state
        .cmdb
        .list_cis(&ctx, &CiListFilter::default())
        .await
        .unwrap_or_default();
    let total_cis = all_cis.len();
    let business_services = all_cis
        .iter()
        .filter(|c| c.ci_type_slug == "business_service")
        .count();

    let open_drifts = state
        .cmdb
        .list_drift_findings(&ctx, Some("open"))
        .await
        .unwrap_or_default();
    let open_drift_count = open_drifts.len();

    let health_pct = if total_cis == 0 {
        100
    } else {
        let drifted = open_drift_count.min(total_cis);
        (((total_cis - drifted) * 100) / total_cis) as u8
    };

    let filter_type_slug = q.ci_type.clone().filter(|s| !s.is_empty());
    let filter_status_val = q.status.as_deref().and_then(CiStatus::parse);
    let filter_crit_val = q.criticality.as_deref().and_then(Criticality::parse);
    let filter_q_norm =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
    let filter_entity_prefix = q
        .entity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| ferrum_core::EntityPath::parse(raw).ok());

    let filtered = all_cis.into_iter().filter(|c| {
        filter_type_slug
            .as_deref()
            .is_none_or(|slug| c.ci_type_slug == slug)
            && filter_status_val.is_none_or(|st| c.status == st)
            && filter_crit_val.is_none_or(|cr| c.criticality == cr)
            && filter_entity_prefix
                .as_ref()
                .is_none_or(|ep| c.entity_path.as_str().starts_with(ep.as_str()))
            && filter_q_norm.as_deref().is_none_or(|needle| {
                c.name.to_lowercase().contains(needle)
                    || c.external_key.to_lowercase().contains(needle)
                    || c.ci_type_slug.to_lowercase().contains(needle)
            })
    });
    let ci_types = state
        .cmdb
        .list_ci_types()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.slug)
        .collect();

    let all_entities = state.db.list_entities().await.unwrap_or_default();
    let readable_entities: Vec<Entity> = all_entities
        .iter()
        .filter(|e| ctx.can(Permission::CmdbRead, &e.path))
        .cloned()
        .collect();
    let writable_entities: Vec<Entity> = all_entities
        .into_iter()
        .filter(|e| ctx.can(Permission::CmdbWrite, &e.path))
        .collect();
    let can_write = !writable_entities.is_empty();

    let cis = filtered
        .map(|c| CiRowView {
            id: c.id,
            name: c.name,
            ci_type_slug: c.ci_type_slug,
            external_key: c.external_key,
            entity_path: c.entity_path.as_str().to_string(),
            status: c.status.to_string(),
            status_class: status_badge_class(c.status),
            criticality: c.criticality.to_string(),
            crit_class: crit_badge_class(c.criticality),
            last_seen: c
                .last_seen_at
                .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "Never".into()),
        })
        .collect();

    let drift_findings = open_drifts
        .into_iter()
        .map(|f| DriftRowView {
            id: f.id,
            ci_name: f.ci_name,
            ci_type_slug: f.ci_type_slug,
            external_key: f.external_key,
            entity_path: f.entity_path.as_str().to_string(),
            source: f.source,
            drift_kind: f.drift_kind.to_string(),
            proposed_action: f.proposed_action.to_string(),
            diff_summary: summarize_diff(&f.diff),
            detected_at: f.detected_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        })
        .collect();

    render_template(&CmdbExplorerTemplate {
        nav: NavCaps::from_ctx(&ctx),
        total_cis,
        business_services,
        open_drift_count,
        health_pct,
        filter_type: q.ci_type.unwrap_or_default(),
        filter_criticality: q.criticality.unwrap_or_default(),
        filter_status: q.status.unwrap_or_default(),
        filter_q: q.q.unwrap_or_default(),
        filter_entity: q.entity.unwrap_or_default(),
        ci_types,
        readable_entities,
        writable_entities,
        can_write,
        cis,
        drift_findings,
        can_reconcile: ctx.can_anywhere(Permission::CmdbReconcile),
    })
}

#[derive(Debug, Deserialize)]
pub struct ReconcileForm {
    pub decision: String,
}

pub async fn cmdb_drift_reconcile_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<ReconcileForm>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbReconcile) {
        return (StatusCode::FORBIDDEN, "cmdb:reconcile permission required").into_response();
    }
    let decision = match form.decision.as_str() {
        "approve" => ReconcileDecision::Approve,
        "dismiss" => ReconcileDecision::Dismiss,
        _ => return (StatusCode::BAD_REQUEST, "invalid decision").into_response(),
    };
    match state.cmdb.reconcile_drift(&ctx, id, decision).await {
        Ok(_) => Redirect::to("/cmdb").into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn cmdb_detail_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };

    let ci = match state.cmdb.get_ci(&ctx, id).await {
        Ok(c) => c,
        Err(err) => return cmdb_err_response(err),
    };
    let (upstream, downstream) = state
        .cmdb
        .list_relations_for_ci(&ctx, id)
        .await
        .unwrap_or_default();
    let impact = state
        .cmdb
        .compute_ci_impact(&ctx, &[id], 10)
        .await
        .unwrap_or(ferrum_cmdb::BlastRadiusReport {
            root_ci_ids: vec![id],
            impacted_ci_ids: Vec::new(),
            impacted_business_services: Vec::new(),
            highest_criticality: ci.criticality,
            dependency_paths: Vec::new(),
            impact_score: ci.criticality.base_score(),
        });

    let ticket_ids = state
        .cmdb
        .list_ticket_ids_for_ci(&ctx, id)
        .await
        .unwrap_or_default();
    let mut linked_tickets = Vec::new();
    for tid in ticket_ids {
        if let Ok(Some(t)) = state.db.get_ticket(tid).await
            && let Ok(ep) = ferrum_core::EntityPath::parse(&t.entity_path)
            && ctx.can(Permission::TicketRead, &ep)
            && (is_technician(&ctx) || t.requester_id == ctx.user_id)
        {
            linked_tickets.push(LinkedTicketView {
                id: t.id,
                number: t.number,
                title: t.title,
                kind: t.kind,
                status: t.status,
                priority: t.priority,
            });
        }
    }

    let mut attributes = Vec::new();
    if let Some(map) = ci.attributes.as_object() {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        for k in keys {
            attributes.push(AttrPair {
                key: k.clone(),
                value: format_attr_value(&map[k]),
            });
        }
    }

    let dependency_paths = impact
        .dependency_paths
        .iter()
        .map(|p| p.join(" -> "))
        .collect();
    let can_write = ctx.can(Permission::CmdbWrite, &ci.entity_path);
    let attributes_json_pretty =
        serde_json::to_string_pretty(&ci.attributes).unwrap_or_else(|_| "{}".into());
    let peer_cis = if can_write {
        state
            .cmdb
            .list_cis(&ctx, &CiListFilter::default())
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|peer| peer.id != ci.id && ctx.can(Permission::CmdbWrite, &peer.entity_path))
            .map(|peer| PeerCiOption {
                id: peer.id,
                name: peer.name,
                ci_type_slug: peer.ci_type_slug,
                entity_path: peer.entity_path.as_str().to_string(),
            })
            .collect()
    } else {
        Vec::new()
    };

    let graph_json = json!({
        "center": {
            "id": ci.id,
            "name": ci.name,
            "ci_type_slug": ci.ci_type_slug,
            "criticality": ci.criticality.to_string(),
        },
        "upstream": upstream.iter().map(|r| json!({
            "id": r.peer_ci_id,
            "name": r.peer_name,
            "type_slug": r.peer_type_slug,
            "criticality": r.peer_criticality.to_string(),
            "relation": r.relation_kind.as_str(),
        })).collect::<Vec<_>>(),
        "downstream": downstream.iter().map(|r| json!({
            "id": r.peer_ci_id,
            "name": r.peer_name,
            "type_slug": r.peer_type_slug,
            "criticality": r.peer_criticality.to_string(),
            "relation": r.relation_kind.as_str(),
        })).collect::<Vec<_>>(),
    })
    .to_string();

    render_template(&CmdbDetailTemplate {
        nav: NavCaps::from_ctx(&ctx),
        ci_id: ci.id,
        name: ci.name,
        ci_type_slug: ci.ci_type_slug,
        external_key: ci.external_key,
        entity_path: ci.entity_path.as_str().to_string(),
        status: ci.status.to_string(),
        status_class: status_badge_class(ci.status),
        criticality: ci.criticality.to_string(),
        crit_class: crit_badge_class(ci.criticality),
        last_seen: ci
            .last_seen_at
            .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "Never".into()),
        can_write,
        attributes_json_pretty,
        peer_cis,
        attributes,
        upstream,
        downstream,
        impact_score: impact.impact_score,
        highest_criticality: impact.highest_criticality.to_string(),
        highest_crit_class: crit_badge_class(impact.highest_criticality),
        impacted_services: impact.impacted_business_services,
        dependency_paths,
        dependency_graph_json: graph_json,
        linked_tickets,
    })
}

fn parse_attributes_object(raw: &str) -> Result<Value, Response> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid attributes JSON: {e}"),
        )
            .into_response()
    })?;
    if !parsed.is_object() {
        return Err((
            StatusCode::BAD_REQUEST,
            "attributes JSON must be an object (e.g. {\"region\":\"eu-west\"})",
        )
            .into_response());
    }
    Ok(parsed)
}

#[derive(Debug, Deserialize)]
pub struct CreateCiForm {
    pub entity_id: Uuid,
    pub ci_type_slug: String,
    pub name: String,
    pub external_key: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub criticality: String,
    #[serde(default)]
    pub attributes_json: String,
}

pub async fn cmdb_create_ci_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateCiForm>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbWrite) {
        return (StatusCode::FORBIDDEN, "cmdb:write permission required").into_response();
    }
    let status = match parse_optional_status(Some(&form.status), true) {
        Ok(s) => s.unwrap_or(CiStatus::Active),
        Err(resp) => return resp,
    };
    let criticality = match parse_optional_criticality(Some(&form.criticality), true) {
        Ok(c) => c.unwrap_or(Criticality::Medium),
        Err(resp) => return resp,
    };
    let attributes = match parse_attributes_object(&form.attributes_json) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state
        .cmdb
        .create_ci(
            &ctx,
            CreateCiInput {
                entity_id: form.entity_id,
                ci_type_slug: form.ci_type_slug,
                name: form.name,
                external_key: form.external_key,
                status,
                criticality,
                attributes,
            },
        )
        .await
    {
        Ok(ci) => Redirect::to(&format!("/cmdb/{}", ci.id)).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateCiForm {
    pub name: String,
    pub status: String,
    pub criticality: String,
    #[serde(default)]
    pub attributes_json: String,
}

pub async fn cmdb_update_ci_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<UpdateCiForm>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbWrite) {
        return (StatusCode::FORBIDDEN, "cmdb:write permission required").into_response();
    }
    let status = match parse_optional_status(Some(&form.status), false) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let criticality = match parse_optional_criticality(Some(&form.criticality), false) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let attributes = match parse_attributes_object(&form.attributes_json) {
        Ok(v) => Some(v),
        Err(resp) => return resp,
    };
    match state
        .cmdb
        .update_ci(
            &ctx,
            id,
            UpdateCiInput {
                name: Some(form.name),
                status,
                criticality,
                attributes,
            },
        )
        .await
    {
        Ok(_) => Redirect::to(&format!("/cmdb/{id}")).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateRelationForm {
    pub direction: String,
    pub relation_kind: String,
    pub peer_ci_id: Uuid,
}

pub async fn cmdb_create_relation_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<CreateRelationForm>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbWrite) {
        return (StatusCode::FORBIDDEN, "cmdb:write permission required").into_response();
    }
    let Some(kind) = RelationKind::parse(&form.relation_kind) else {
        return (StatusCode::BAD_REQUEST, "invalid relation_kind").into_response();
    };
    let (source_ci_id, target_ci_id) = if form.direction == "downstream" {
        (form.peer_ci_id, id)
    } else {
        (id, form.peer_ci_id)
    };
    if source_ci_id == target_ci_id {
        return (StatusCode::BAD_REQUEST, "a CI cannot relate to itself").into_response();
    }
    match state
        .cmdb
        .add_relation(&ctx, source_ci_id, target_ci_id, kind)
        .await
    {
        Ok(_) => Redirect::to(&format!("/cmdb/{id}")).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn cmdb_delete_relation_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((ci_id, rel_id)): Path<(Uuid, Uuid)>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::CmdbWrite) {
        return (StatusCode::FORBIDDEN, "cmdb:write permission required").into_response();
    }
    match state.cmdb.remove_relation(&ctx, rel_id).await {
        Ok(()) => Redirect::to(&format!("/cmdb/{ci_id}")).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct LinkTicketCiForm {
    pub ci_id: Uuid,
}

pub async fn ticket_link_ci_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Form(form): Form<LinkTicketCiForm>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !is_technician(&ctx) {
        return (StatusCode::FORBIDDEN, "technician permission required").into_response();
    }
    match state
        .cmdb
        .link_ci_to_ticket(&ctx, ticket_id, form.ci_id)
        .await
    {
        Ok(_) => Redirect::to(&format!("/tickets/{ticket_id}")).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}

pub async fn ticket_unlink_ci_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((ticket_id, ci_id)): Path<(Uuid, Uuid)>,
) -> Response {
    if let Err(resp) = ensure_cmdb_enabled_html(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !is_technician(&ctx) {
        return (StatusCode::FORBIDDEN, "technician permission required").into_response();
    }
    match state
        .cmdb
        .unlink_ci_from_ticket(&ctx, ticket_id, ci_id)
        .await
    {
        Ok(_) => Redirect::to(&format!("/tickets/{ticket_id}")).into_response(),
        Err(err) => cmdb_err_response(err),
    }
}
