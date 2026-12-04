#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, State};
use axum::http::header::{CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_core::auth::verify_password;
use ferrum_core::{AuditEntry, Entity, HashChain, Permission};
use ferrum_db::{AuditRepo, EntityRepo, UserRepo};
use ferrum_tickets::{
    CreateTicketInput, Followup, Impact, Ticket, TicketError, TicketKind, TicketStatus, Urgency,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, SESSION_COOKIE_NAME};

const APP_CSS: &str = include_str!("../static/css/app.css");
const APP_JS: &str = include_str!("../static/js/app.js");

pub async fn static_css() -> Response {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        )],
        APP_CSS,
    )
        .into_response()
}

pub async fn static_js() -> Response {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        APP_JS,
    )
        .into_response()
}

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    if state.is_draining() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "draining" })),
        );
    }
    match state.db.ping().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "status": "ready", "db": state.db.backend_name() })),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "db_unavailable" })),
        ),
    }
}

pub async fn metrics(State(state): State<AppState>) -> Response {
    let reqs = state.http_requests_total.load(Ordering::Relaxed);
    let ws = state.ws_connections_active.load(Ordering::Relaxed);
    let draining = if state.is_draining() { 1 } else { 0 };
    let body = format!(
        "# HELP ferrum_http_requests_total Total HTTP requests served.\n\
         # TYPE ferrum_http_requests_total counter\n\
         ferrum_http_requests_total {reqs}\n\
         # HELP ferrum_ws_connections_active Active WebSocket connections.\n\
         # TYPE ferrum_ws_connections_active gauge\n\
         ferrum_ws_connections_active {ws}\n\
         # HELP ferrum_draining Whether the server is draining (1) or ready (0).\n\
         # TYPE ferrum_draining gauge\n\
         ferrum_draining {draining}\n\
         # HELP ferrum_build_info Build metadata.\n\
         # TYPE ferrum_build_info gauge\n\
         ferrum_build_info{{version=\"{}\",db=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"),
        state.db.backend_name()
    );
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

// --- Askama SSR Templates ---

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: String,
}

struct TicketRowView {
    id: Uuid,
    number: i64,
    title: String,
    entity_path: String,
    kind: String,
    priority: String,
    status: String,
    ttr_sla: String,
}

#[derive(Template)]
#[template(path = "tickets.html")]
struct TicketsTemplate {
    username: String,
    entities: Vec<Entity>,
    tickets: Vec<TicketRowView>,
}

#[derive(Template)]
#[template(path = "ticket_detail.html")]
struct TicketDetailTemplate {
    ticket: Ticket,
    tto_sla: String,
    ttr_sla: String,
    followups: Vec<Followup>,
    can_read_private: bool,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTemplate {
    chain_valid: bool,
    chain_error: String,
    entities: Vec<Entity>,
    entries: Vec<AuditEntry>,
}

fn render_template<T: Template>(tpl: &T) -> Response {
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template render error: {err}"),
        )
            .into_response(),
    }
}

pub async fn index_redirect() -> Redirect {
    Redirect::to("/tickets")
}

pub async fn login_page() -> Response {
    render_template(&LoginTemplate {
        error: String::new(),
    })
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

pub async fn login_submit(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    match authenticate_credentials(&state, &form.username, &form.password).await {
        Ok(cookie) => {
            let mut resp = Redirect::to("/tickets").into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(SET_COOKIE, val);
            }
            resp
        }
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            render_template(&LoginTemplate {
                error: "Invalid username or password".into(),
            }),
        )
            .into_response(),
    }
}

pub async fn logout_submit() -> Response {
    let mut resp = Redirect::to("/login").into_response();
    let clear = format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if let Ok(val) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

pub async fn tickets_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let all_entities = state.db.list_entities().await.unwrap_or_default();
    let visible_entities: Vec<Entity> = all_entities
        .into_iter()
        .filter(|e| ctx.can(Permission::TicketWrite, &e.path))
        .collect();

    let now = Utc::now();
    let policy = state.tickets.sla_policy();
    let tickets = state
        .tickets
        .list_tickets(&ctx)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|t| {
            let eval = policy.evaluate(&t, now);
            TicketRowView {
                id: t.id,
                number: t.number,
                title: t.title,
                entity_path: t.entity_path.as_str().to_string(),
                kind: t.kind.as_str().to_string(),
                priority: t.priority.as_str().to_string(),
                status: t.status.as_str().to_string(),
                ttr_sla: eval.ttr_status.as_str().to_string(),
            }
        })
        .collect();

    render_template(&TicketsTemplate {
        username: ctx.display_name,
        entities: visible_entities,
        tickets,
    })
}

#[derive(Debug, Deserialize)]
pub struct CreateTicketForm {
    pub entity_id: Uuid,
    pub kind: String,
    pub impact: String,
    pub urgency: String,
    pub title: String,
    pub description: String,
}

pub async fn tickets_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateTicketForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let input = CreateTicketInput {
        entity_id: form.entity_id,
        kind: TicketKind::parse(&form.kind).unwrap_or(TicketKind::Incident),
        impact: Impact::parse(&form.impact).unwrap_or(Impact::Medium),
        urgency: Urgency::parse(&form.urgency).unwrap_or(Urgency::Medium),
        title: form.title,
        description: form.description,
    };
    match state.tickets.create_ticket(&ctx, input).await {
        Ok(t) => Redirect::to(&format!("/tickets/{}", t.id)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

pub async fn ticket_detail_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let ticket = match state.tickets.get_ticket(&ctx, id).await {
        Ok(t) => t,
        Err(err) => return ticket_err_response(err),
    };
    let followups = match state.tickets.list_followups(&ctx, id).await {
        Ok(f) => f,
        Err(err) => return ticket_err_response(err),
    };
    let eval = state.tickets.sla_policy().evaluate(&ticket, Utc::now());
    let can_read_private = ctx.can(Permission::TicketReadPrivate, &ticket.entity_path);
    render_template(&TicketDetailTemplate {
        ticket,
        tto_sla: eval.tto_status.as_str().to_string(),
        ttr_sla: eval.ttr_status.as_str().to_string(),
        followups,
        can_read_private,
    })
}

#[derive(Debug, Deserialize)]
pub struct StatusForm {
    pub status: String,
}

pub async fn ticket_status_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<StatusForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let Some(status) = TicketStatus::parse(&form.status) else {
        return (StatusCode::BAD_REQUEST, "invalid status").into_response();
    };
    match state.tickets.update_status(&ctx, id, status).await {
        Ok(_) => Redirect::to(&format!("/tickets/{id}")).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct FollowupForm {
    pub body: String,
    pub is_private: Option<String>,
}

pub async fn ticket_followup_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<FollowupForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let is_private = matches!(form.is_private.as_deref(), Some("true" | "on" | "1"));
    match state
        .tickets
        .add_followup(&ctx, id, form.body, is_private)
        .await
    {
        Ok(_) => Redirect::to(&format!("/tickets/{id}")).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

pub async fn audit_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::AuditRead) {
        return (StatusCode::FORBIDDEN, "audit:read permission required").into_response();
    }
    let entities = state.db.list_entities().await.unwrap_or_default();
    let entries = state.db.list_audit_entries().await.unwrap_or_default();
    let (chain_valid, chain_error) = match HashChain::verify(&entries) {
        Ok(()) => (true, String::new()),
        Err(e) => (false, e.to_string()),
    };
    render_template(&AuditTemplate {
        chain_valid,
        chain_error,
        entities,
        entries,
    })
}

// --- REST JSON API ---

#[derive(Debug, Deserialize)]
pub struct ApiLoginReq {
    pub username: String,
    pub password: String,
}

pub async fn api_login(State(state): State<AppState>, Json(req): Json<ApiLoginReq>) -> Response {
    match authenticate_credentials(&state, &req.username, &req.password).await {
        Ok(cookie) => {
            let mut resp = (
                StatusCode::OK,
                Json(json!({ "authenticated": true, "username": req.username })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(SET_COOKIE, val);
            }
            resp
        }
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_credentials" })),
        )
            .into_response(),
    }
}

pub async fn api_list_tickets(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state.tickets.list_tickets(&ctx).await {
        Ok(tickets) => (StatusCode::OK, Json(tickets)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct ApiCreateTicketReq {
    pub entity_id: Uuid,
    pub kind: TicketKind,
    pub impact: Impact,
    pub urgency: Urgency,
    pub title: String,
    pub description: String,
}

pub async fn api_create_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiCreateTicketReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let input = CreateTicketInput {
        entity_id: req.entity_id,
        kind: req.kind,
        impact: req.impact,
        urgency: req.urgency,
        title: req.title,
        description: req.description,
    };
    match state.tickets.create_ticket(&ctx, input).await {
        Ok(ticket) => (StatusCode::CREATED, Json(ticket)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

pub async fn api_get_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state.tickets.get_ticket(&ctx, id).await {
        Ok(ticket) => (StatusCode::OK, Json(ticket)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct ApiPatchTicketReq {
    pub status: Option<TicketStatus>,
    pub assignee_id: Option<Uuid>,
}

pub async fn api_patch_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ApiPatchTicketReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut updated = match state.tickets.get_ticket(&ctx, id).await {
        Ok(t) => t,
        Err(err) => return ticket_err_response(err),
    };
    if let Some(assignee_id) = req.assignee_id {
        match state
            .tickets
            .assign_ticket(&ctx, id, Some(assignee_id))
            .await
        {
            Ok(t) => updated = t,
            Err(err) => return ticket_err_response(err),
        }
    }
    if let Some(status) = req.status {
        match state.tickets.update_status(&ctx, id, status).await {
            Ok(t) => updated = t,
            Err(err) => return ticket_err_response(err),
        }
    }
    (StatusCode::OK, Json(updated)).into_response()
}

pub async fn api_list_followups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state.tickets.list_followups(&ctx, id).await {
        Ok(followups) => (StatusCode::OK, Json(followups)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct ApiCreateFollowupReq {
    pub body: String,
    #[serde(default)]
    pub is_private: bool,
}

pub async fn api_create_followup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ApiCreateFollowupReq>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state
        .tickets
        .add_followup(&ctx, id, req.body, req.is_private)
        .await
    {
        Ok(f) => (StatusCode::CREATED, Json(f)).into_response(),
        Err(err) => ticket_err_response(err),
    }
}

pub async fn api_list_entities(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let all = state.db.list_entities().await.unwrap_or_default();
    let visible: Vec<Entity> = all
        .into_iter()
        .filter(|e| ctx.can(Permission::TicketRead, &e.path))
        .collect();
    (StatusCode::OK, Json(visible)).into_response()
}

#[derive(Debug, Serialize)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub entries: usize,
    pub error: Option<String>,
}

pub async fn api_verify_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !ctx.can_anywhere(Permission::AuditRead) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "audit:read required" })),
        )
            .into_response();
    }
    let entries = match state.db.list_audit_entries().await {
        Ok(e) => e,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    match HashChain::verify(&entries) {
        Ok(()) => (
            StatusCode::OK,
            Json(AuditVerifyResponse {
                valid: true,
                entries: entries.len(),
                error: None,
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::CONFLICT,
            Json(AuditVerifyResponse {
                valid: false,
                entries: entries.len(),
                error: Some(err.to_string()),
            }),
        )
            .into_response(),
    }
}

async fn authenticate_credentials(
    state: &AppState,
    username: &str,
    password: &str,
) -> Result<String, ()> {
    let user = state
        .db
        .get_user_by_username(username)
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    if !user.active {
        return Err(());
    }
    let valid = verify_password(password, &user.password_hash).map_err(|_| ())?;
    if !valid {
        return Err(());
    }
    let token = state.sign_session(user.id).map_err(|_| ())?;
    Ok(state.build_session_cookie(&token))
}

fn ticket_err_response(err: TicketError) -> Response {
    let status = match &err {
        TicketError::Authz(_) => StatusCode::FORBIDDEN,
        TicketError::NotFound | TicketError::EntityNotFound => StatusCode::NOT_FOUND,
        TicketError::InvalidTransition { .. } | TicketError::Validation(_) => {
            StatusCode::BAD_REQUEST
        }
        TicketError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}
