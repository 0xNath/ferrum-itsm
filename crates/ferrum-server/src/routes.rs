#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_cmdb::{CiItem, CiListFilter, ImpactedService};
use ferrum_core::auth::verify_password;
use ferrum_core::{AuditEntry, AuthorizedContext, Entity, HashChain, ModuleId, Permission};
use ferrum_db::{AttachmentRecord, AttachmentRepo, AuditRepo, EntityRepo, UserRepo};
use ferrum_tickets::{
    CreateTicketInput, Followup, Impact, Priority, QuickView, SlaStatus, Ticket, TicketError,
    TicketKind, TicketSearchRequest, TicketStatus, Urgency,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, SESSION_COOKIE_NAME, is_technician, landing_path};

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
    let ooo_ignored = state.mail_auto_replies_ignored.load(Ordering::Relaxed);
    let sg_redactions = state.secret_guard_redactions_total.load(Ordering::Relaxed);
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
         # HELP ferrum_mail_auto_replies_ignored_total Inbound OOO/auto-reply emails ignored.\n\
         # TYPE ferrum_mail_auto_replies_ignored_total counter\n\
         ferrum_mail_auto_replies_ignored_total {ooo_ignored}\n\
         # HELP ferrum_secret_guard_redactions_total Sensitive items redacted by SecretGuard.\n\
         # TYPE ferrum_secret_guard_redactions_total counter\n\
         ferrum_secret_guard_redactions_total {sg_redactions}\n\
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
pub(crate) struct LoginTemplate {
    pub(crate) error: String,
    pub(crate) oidc_enabled: bool,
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
    sla_class: &'static str,
}

struct ViewTab {
    key: &'static str,
    label: &'static str,
    active: bool,
    href: String,
}

#[derive(Template)]
#[template(path = "tickets.html")]
struct TicketsTemplate {
    username: String,
    entities: Vec<Entity>,
    tickets: Vec<TicketRowView>,
    tabs: Vec<ViewTab>,
    view: String,
    q: String,
    f_status: String,
    f_priority: String,
    f_kind: String,
}

#[derive(Template)]
#[template(path = "tickets_rows_fragment.html")]
struct TicketsRowsTemplate {
    tickets: Vec<TicketRowView>,
}

struct PortalCardView {
    id: Uuid,
    number: i64,
    title: String,
    status: String,
    created: String,
    sla_label: &'static str,
    sla_class: &'static str,
}

#[derive(Template)]
#[template(path = "portal.html")]
struct PortalTemplate {
    username: String,
    show_console: bool,
    entities: Vec<Entity>,
    cards: Vec<PortalCardView>,
    error: String,
}

#[derive(Template)]
#[template(path = "portal_cards_fragment.html")]
struct PortalCardsTemplate {
    cards: Vec<PortalCardView>,
}

#[derive(Template)]
#[template(path = "portal_ticket.html")]
struct PortalTicketTemplate {
    username: String,
    show_console: bool,
    ticket: Ticket,
    card: PortalCardView,
    followups: Vec<Followup>,
    attachments: Vec<AttachmentRecord>,
}

#[derive(Template)]
#[template(path = "ticket_detail.html")]
struct TicketDetailTemplate {
    ticket: Ticket,
    tto_sla: String,
    ttr_sla: String,
    followups: Vec<Followup>,
    attachments: Vec<AttachmentRecord>,
    can_read_private: bool,
    cmdb_enabled: bool,
    ai_enabled: bool,
    linked_cis: Vec<CiItem>,
    available_cis: Vec<CiItem>,
    impact_score: u8,
    impacted_services: Vec<ImpactedService>,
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

pub async fn index_redirect(State(state): State<AppState>, headers: HeaderMap) -> Redirect {
    match state.authenticate_headers(&headers).await {
        Some(ctx) => Redirect::to(landing_path(&ctx)),
        None => Redirect::to("/login"),
    }
}

pub async fn login_page(State(state): State<AppState>) -> Response {
    render_template(&LoginTemplate {
        error: String::new(),
        oidc_enabled: state.oidc_enabled(),
    })
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

pub async fn login_submit(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    match authenticate_credentials(&state, &form.username, &form.password).await {
        Ok((cookie, user_id)) => {
            let landing = match state.db.list_role_assignments(user_id).await {
                Ok(assignments) => {
                    landing_path(&AuthorizedContext::new(user_id, "", "", assignments))
                }
                Err(_) => "/portal",
            };
            let mut resp = Redirect::to(landing).into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(SET_COOKIE, val);
            }
            resp
        }
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            render_template(&LoginTemplate {
                error: "Invalid username or password".into(),
                oidc_enabled: state.oidc_enabled(),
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

/// Query string of the console, the rows fragment and `GET /api/v1/tickets`.
/// Empty values (untouched HTML form fields) count as "not set".
#[derive(Debug, Default, Deserialize)]
pub struct SearchParams {
    pub q: Option<String>,
    pub view: Option<String>,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub kind: Option<String>,
    pub limit: Option<i64>,
}

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl SearchParams {
    fn to_request(&self) -> Result<TicketSearchRequest, String> {
        let status = non_empty(&self.status)
            .map(|s| TicketStatus::parse(s).ok_or_else(|| format!("invalid status '{s}'")))
            .transpose()?;
        let priority = non_empty(&self.priority)
            .map(|s| Priority::parse(s).ok_or_else(|| format!("invalid priority '{s}'")))
            .transpose()?;
        let kind = non_empty(&self.kind)
            .map(|s| TicketKind::parse(s).ok_or_else(|| format!("invalid kind '{s}'")))
            .transpose()?;
        let view = match non_empty(&self.view) {
            None => QuickView::All,
            Some(v) => QuickView::parse(v).ok_or_else(|| format!("invalid view '{v}'"))?,
        };
        Ok(TicketSearchRequest {
            q: non_empty(&self.q).map(str::to_string),
            status,
            priority,
            kind,
            view,
            requested_by_me: false,
            limit: Some(self.limit.unwrap_or(500).clamp(1, 1000)),
        })
    }
}

fn sla_class(status: SlaStatus) -> &'static str {
    match status {
        SlaStatus::OnTrack => "sla-ontrack",
        SlaStatus::AtRisk => "sla-atrisk",
        SlaStatus::Breached => "sla-breached",
    }
}

fn row_views(state: &AppState, tickets: Vec<Ticket>) -> Vec<TicketRowView> {
    let now = Utc::now();
    let policy = state.tickets.sla_policy();
    tickets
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
                sla_class: sla_class(eval.ttr_status),
            }
        })
        .collect()
}

fn portal_card(state: &AppState, t: &Ticket) -> PortalCardView {
    let eval = state.tickets.sla_policy().evaluate(t, Utc::now());
    let (sla_label, sla_class) = if t.status.is_terminal() {
        ("Resolved", "sla-ontrack")
    } else {
        match eval.ttr_status {
            SlaStatus::OnTrack => ("On track", "sla-ontrack"),
            SlaStatus::AtRisk => ("At risk", "sla-atrisk"),
            SlaStatus::Breached => ("Overdue", "sla-breached"),
        }
    };
    PortalCardView {
        id: t.id,
        number: t.number,
        title: t.title.clone(),
        status: t.status.as_str().to_string(),
        created: t.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        sla_label,
        sla_class,
    }
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

pub async fn tickets_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !is_technician(&ctx) {
        return Redirect::to("/portal").into_response();
    }
    let req = match params.to_request() {
        Ok(r) => r,
        Err(msg) => return bad_request(&msg),
    };
    let view = req.view;
    let all_entities = state.db.list_entities().await.unwrap_or_default();
    let visible_entities: Vec<Entity> = all_entities
        .into_iter()
        .filter(|e| ctx.can(Permission::TicketWrite, &e.path))
        .collect();

    let tickets = match state.tickets.search(&ctx, req).await {
        Ok(t) => row_views(&state, t),
        Err(err) => return ticket_err_response(err),
    };

    let tab = |v: QuickView, label: &'static str| {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("view", v.as_str());
        ViewTab {
            key: v.as_str(),
            label,
            active: v == view,
            href: format!("/tickets?{}", query.finish()),
        }
    };
    render_template(&TicketsTemplate {
        username: ctx.display_name,
        entities: visible_entities,
        tickets,
        tabs: vec![
            tab(QuickView::All, "All"),
            tab(QuickView::Mine, "My Tickets"),
            tab(QuickView::Unassigned, "Unassigned"),
            tab(QuickView::SlaRisk, "SLA At Risk"),
        ],
        view: view.as_str().to_string(),
        q: non_empty(&params.q).unwrap_or_default().to_string(),
        f_status: non_empty(&params.status).unwrap_or_default().to_string(),
        f_priority: non_empty(&params.priority).unwrap_or_default().to_string(),
        f_kind: non_empty(&params.kind).unwrap_or_default().to_string(),
    })
}

/// `GET /tickets/rows`: the table body only, fetched by `static/js/app.js`.
pub async fn tickets_rows(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let req = match params.to_request() {
        Ok(r) => r,
        Err(msg) => return bad_request(&msg),
    };
    match state.tickets.search(&ctx, req).await {
        Ok(t) => render_template(&TicketsRowsTemplate {
            tickets: row_views(&state, t),
        }),
        Err(err) => ticket_err_response(err),
    }
}

// --- Self-service portal ---

async fn my_cards(
    state: &AppState,
    ctx: &AuthorizedContext,
) -> Result<Vec<PortalCardView>, Response> {
    let req = TicketSearchRequest {
        requested_by_me: true,
        limit: Some(100),
        ..Default::default()
    };
    match state.tickets.search(ctx, req).await {
        Ok(tickets) => Ok(tickets.iter().map(|t| portal_card(state, t)).collect()),
        Err(err) => Err(ticket_err_response(err)),
    }
}

async fn writable_entities(state: &AppState, ctx: &AuthorizedContext) -> Vec<Entity> {
    state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::TicketWrite, &e.path))
        .collect()
}

async fn render_portal(
    state: &AppState,
    ctx: AuthorizedContext,
    error: String,
    status: StatusCode,
) -> Response {
    let cards = match my_cards(state, &ctx).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let entities = writable_entities(state, &ctx).await;
    let mut resp = render_template(&PortalTemplate {
        show_console: is_technician(&ctx),
        username: ctx.display_name,
        entities,
        cards,
        error,
    });
    *resp.status_mut() = status;
    resp
}

pub async fn portal_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    render_portal(&state, ctx, String::new(), StatusCode::OK).await
}

/// `GET /portal/cards`: "My Tickets" fragment refreshed live by `static/js/app.js`.
pub async fn portal_cards(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match my_cards(&state, &ctx).await {
        Ok(cards) => render_template(&PortalCardsTemplate { cards }),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
pub struct PortalCreateForm {
    pub entity_id: Uuid,
    pub kind: String,
    pub urgency: String,
    pub title: String,
    pub description: String,
}

pub async fn portal_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PortalCreateForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    // Requesters only choose a kind and how urgent it is; impact is triaged later.
    let kind = match TicketKind::parse(&form.kind) {
        Some(k @ (TicketKind::Incident | TicketKind::Request)) => k,
        _ => TicketKind::Incident,
    };
    let entity_path = state
        .db
        .get_entity(form.entity_id)
        .await
        .ok()
        .flatten()
        .map(|e| e.path.as_str().to_string())
        .unwrap_or_else(|| "/root/".to_string());
    let title = match state.scan_text(&entity_path, &form.title) {
        Ok((t, _)) => t,
        Err(msg) => return render_portal(&state, ctx, msg, StatusCode::UNPROCESSABLE_ENTITY).await,
    };
    let description = match state.scan_text(&entity_path, &form.description) {
        Ok((d, _)) => d,
        Err(msg) => return render_portal(&state, ctx, msg, StatusCode::UNPROCESSABLE_ENTITY).await,
    };
    let input = CreateTicketInput {
        entity_id: form.entity_id,
        kind,
        impact: Impact::Medium,
        urgency: Urgency::parse(&form.urgency).unwrap_or(Urgency::Medium),
        title,
        description,
    };
    match state.tickets.create_ticket(&ctx, input).await {
        Ok(t) => {
            state.notify_ticket_created(&t).await;
            Redirect::to(&format!("/portal/tickets/{}", t.id)).into_response()
        }
        Err(TicketError::Validation(msg)) => {
            render_portal(&state, ctx, msg, StatusCode::BAD_REQUEST).await
        }
        Err(TicketError::Authz(_) | TicketError::EntityNotFound) => {
            render_portal(
                &state,
                ctx,
                "You cannot submit requests for this location".into(),
                StatusCode::FORBIDDEN,
            )
            .await
        }
        Err(err) => ticket_err_response(err),
    }
}

/// A requester only ever sees tickets they opened; technicians may follow any
/// ticket they can read. Private followups are never rendered in the portal.
async fn portal_ticket_for(
    state: &AppState,
    ctx: &AuthorizedContext,
    id: Uuid,
) -> Result<Ticket, Response> {
    let ticket = state
        .tickets
        .get_ticket(ctx, id)
        .await
        .map_err(ticket_err_response)?;
    if ticket.requester_id != ctx.user_id && !is_technician(ctx) {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    Ok(ticket)
}

pub async fn portal_ticket_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let ticket = match portal_ticket_for(&state, &ctx, id).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let followups = match state.tickets.list_followups(&ctx, id).await {
        Ok(f) => f.into_iter().filter(|f| !f.is_private).collect(),
        Err(err) => return ticket_err_response(err),
    };
    let attachments: Vec<AttachmentRecord> = state
        .db
        .list_attachments_for_ticket(id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !a.is_private)
        .collect();
    render_template(&PortalTicketTemplate {
        show_console: is_technician(&ctx),
        username: ctx.display_name.clone(),
        card: portal_card(&state, &ticket),
        ticket,
        followups,
        attachments,
    })
}

#[derive(Debug, Deserialize)]
pub struct PortalReplyForm {
    pub body: String,
}

pub async fn portal_reply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<PortalReplyForm>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let ticket = match portal_ticket_for(&state, &ctx, id).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let body = match state.scan_text(ticket.entity_path.as_str(), &form.body) {
        Ok((b, _)) => b,
        Err(msg) => return (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response(),
    };
    match state.tickets.add_followup(&ctx, id, body, false).await {
        Ok(f) => {
            state.notify_public_followup(&ticket, &f).await;
            Redirect::to(&format!("/portal/tickets/{id}")).into_response()
        }
        Err(err) => ticket_err_response(err),
    }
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
    let entity_path = state
        .db
        .get_entity(form.entity_id)
        .await
        .ok()
        .flatten()
        .map(|e| e.path.as_str().to_string())
        .unwrap_or_else(|| "/root/".to_string());
    let title = match state.scan_text(&entity_path, &form.title) {
        Ok((t, _)) => t,
        Err(msg) => return (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response(),
    };
    let description = match state.scan_text(&entity_path, &form.description) {
        Ok((d, _)) => d,
        Err(msg) => return (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response(),
    };
    let input = CreateTicketInput {
        entity_id: form.entity_id,
        kind: TicketKind::parse(&form.kind).unwrap_or(TicketKind::Incident),
        impact: Impact::parse(&form.impact).unwrap_or(Impact::Medium),
        urgency: Urgency::parse(&form.urgency).unwrap_or(Urgency::Medium),
        title,
        description,
    };
    match state.tickets.create_ticket(&ctx, input).await {
        Ok(t) => {
            state.notify_ticket_created(&t).await;
            Redirect::to(&format!("/tickets/{}", t.id)).into_response()
        }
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
    if !is_technician(&ctx) {
        return Redirect::to(&format!("/portal/tickets/{id}")).into_response();
    }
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
    let attachments: Vec<AttachmentRecord> = state
        .db
        .list_attachments_for_ticket(id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !a.is_private || can_read_private)
        .collect();
    let cmdb_enabled =
        state.modules.is_enabled(ModuleId::Cmdb) && ctx.can_anywhere(Permission::CmdbRead);
    let (linked_cis, impact_score, impacted_services, available_cis) = if cmdb_enabled {
        let (linked, report) = state
            .cmdb
            .list_cis_for_ticket(&ctx, id)
            .await
            .unwrap_or_else(|_| {
                (
                    Vec::new(),
                    ferrum_cmdb::BlastRadiusReport {
                        root_ci_ids: Vec::new(),
                        impacted_ci_ids: Vec::new(),
                        impacted_business_services: Vec::new(),
                        highest_criticality: ferrum_cmdb::Criticality::Low,
                        dependency_paths: Vec::new(),
                        impact_score: 0,
                    },
                )
            });
        let available = state
            .cmdb
            .list_cis(&ctx, &CiListFilter::default())
            .await
            .unwrap_or_default();
        (
            linked,
            report.impact_score,
            report.impacted_business_services,
            available,
        )
    } else {
        (Vec::new(), 0, Vec::new(), Vec::new())
    };
    let ai_enabled = state.modules.is_enabled(ModuleId::SovereignAi);
    render_template(&TicketDetailTemplate {
        ticket,
        tto_sla: eval.tto_status.as_str().to_string(),
        ttr_sla: eval.ttr_status.as_str().to_string(),
        followups,
        attachments,
        can_read_private,
        cmdb_enabled,
        ai_enabled,
        linked_cis,
        available_cis,
        impact_score,
        impacted_services,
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
    let ticket = match state.tickets.get_ticket(&ctx, id).await {
        Ok(t) => t,
        Err(err) => return ticket_err_response(err),
    };
    let is_private = matches!(form.is_private.as_deref(), Some("true" | "on" | "1"));
    let body = match state.scan_text(ticket.entity_path.as_str(), &form.body) {
        Ok((b, _)) => b,
        Err(msg) => return (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response(),
    };
    match state.tickets.add_followup(&ctx, id, body, is_private).await {
        Ok(f) => {
            if !is_private {
                state.notify_public_followup(&ticket, &f).await;
            }
            Redirect::to(&format!("/tickets/{id}")).into_response()
        }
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
        Ok((cookie, _)) => {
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

pub async fn api_list_tickets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let req = match params.to_request() {
        Ok(r) => r,
        Err(msg) => return bad_request(&msg),
    };
    match state.tickets.search(&ctx, req).await {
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
    let entity_path = state
        .db
        .get_entity(req.entity_id)
        .await
        .ok()
        .flatten()
        .map(|e| e.path.as_str().to_string())
        .unwrap_or_else(|| "/root/".to_string());
    let title = match state.scan_text(&entity_path, &req.title) {
        Ok((t, _)) => t,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let description = match state.scan_text(&entity_path, &req.description) {
        Ok((d, _)) => d,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let input = CreateTicketInput {
        entity_id: req.entity_id,
        kind: req.kind,
        impact: req.impact,
        urgency: req.urgency,
        title,
        description,
    };
    match state.tickets.create_ticket(&ctx, input).await {
        Ok(ticket) => {
            state.notify_ticket_created(&ticket).await;
            (StatusCode::CREATED, Json(ticket)).into_response()
        }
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
    let ticket = match state.tickets.get_ticket(&ctx, id).await {
        Ok(t) => t,
        Err(err) => return ticket_err_response(err),
    };
    let body = match state.scan_text(ticket.entity_path.as_str(), &req.body) {
        Ok((b, _)) => b,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    match state
        .tickets
        .add_followup(&ctx, id, body, req.is_private)
        .await
    {
        Ok(f) => {
            if !req.is_private {
                state.notify_public_followup(&ticket, &f).await;
            }
            (StatusCode::CREATED, Json(f)).into_response()
        }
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
) -> Result<(String, Uuid), ()> {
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
    Ok((state.build_session_cookie(&token), user.id))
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
