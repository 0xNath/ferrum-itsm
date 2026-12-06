#![forbid(unsafe_code)]

use std::convert::Infallible;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use ferrum_ai::{AiAction, AiError, CopilotRequest};
use ferrum_core::{AuthzError, Entity, ModuleId, Permission};
use ferrum_db::EntityRepo;
use ferrum_kb::{CreateKbArticleInput, KbError, KbVisibility, UpdateKbArticleInput};
use futures_util::stream;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, NavCaps, is_technician};

fn module_disabled_response(name: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("module '{name}' is disabled") })),
    )
        .into_response()
}

fn kb_error_status(err: &KbError) -> StatusCode {
    match err {
        KbError::Authz(_) => StatusCode::FORBIDDEN,
        KbError::NotFound(_) => StatusCode::NOT_FOUND,
        KbError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        KbError::SecretBlocked(_) => StatusCode::UNPROCESSABLE_ENTITY,
        KbError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn kb_err_response(err: KbError) -> Response {
    (
        kb_error_status(&err),
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn resolve_kb_notice(code: &str) -> &'static str {
    match code {
        "published" | "Article published and indexed" => "Article published and indexed",
        "updated" | "Article updated" => "Article updated",
        _ => "",
    }
}

fn ai_err_response(err: AiError) -> Response {
    let status = match &err {
        AiError::Authz(_) => StatusCode::FORBIDDEN,
        AiError::NotFound(_) => StatusCode::NOT_FOUND,
        AiError::SovereignFailClosed => StatusCode::SERVICE_UNAVAILABLE,
        AiError::BudgetExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
        AiError::SecretBlocked(_) => StatusCode::UNPROCESSABLE_ENTITY,
        AiError::ProviderUnavailable(_) => StatusCode::BAD_GATEWAY,
        AiError::InvalidConfig(_) | AiError::WorkflowInvalid(_) | AiError::Validation(_) => {
            StatusCode::BAD_REQUEST
        }
        AiError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

// --- REST API: Knowledge Base ---

#[derive(Debug, Deserialize)]
pub struct KbQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub async fn api_list_kb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<KbQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return module_disabled_response("knowledge_base");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.kb.list_articles(&ctx, query.q, query.limit).await {
        Ok(articles) => (StatusCode::OK, Json(articles)).into_response(),
        Err(err) => kb_err_response(err),
    }
}

pub async fn api_create_kb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateKbArticleInput>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return module_disabled_response("knowledge_base");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.kb.create_article(&ctx, input).await {
        Ok(article) => (StatusCode::CREATED, Json(article)).into_response(),
        Err(err) => kb_err_response(err),
    }
}

pub async fn api_get_kb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return module_disabled_response("knowledge_base");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.kb.get_article(&ctx, id).await {
        Ok(article) => {
            let revisions = state.kb.list_revisions(&ctx, id).await.unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({
                    "article": article,
                    "revisions": revisions,
                })),
            )
                .into_response()
        }
        Err(err) => kb_err_response(err),
    }
}

pub async fn api_patch_kb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateKbArticleInput>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return module_disabled_response("knowledge_base");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.kb.update_article(&ctx, id, input).await {
        Ok(article) => (StatusCode::OK, Json(article)).into_response(),
        Err(err) => kb_err_response(err),
    }
}

pub async fn api_deflect_kb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<KbQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return module_disabled_response("knowledge_base");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let q = query.q.unwrap_or_default();
    let limit = query.limit.unwrap_or(5).clamp(1, 10) as usize;
    match state.kb.suggest_deflections(&ctx, &q, limit).await {
        Ok(suggestions) => (StatusCode::OK, Json(suggestions)).into_response(),
        Err(err) => kb_err_response(err),
    }
}

// --- REST & SSE API: Sovereign AI Copilot, Workflow Generator & FinOps ---

#[derive(Debug, Deserialize)]
pub struct CopilotApiBody {
    #[serde(default)]
    pub entity_id: Option<Uuid>,
    #[serde(default)]
    pub ticket_id: Option<Uuid>,
    pub action: AiAction,
    #[serde(default)]
    pub prompt: String,
}

async fn resolve_copilot_request(
    state: &AppState,
    ctx: &ferrum_core::AuthorizedContext,
    body: CopilotApiBody,
) -> Result<(CopilotRequest, String), AiError> {
    if !ctx.can_anywhere(Permission::AiUse) {
        return Err(AiError::Authz(AuthzError::Forbidden {
            permission: Permission::AiUse,
            entity_path: "/root/".into(),
        }));
    }
    if let Some(tid) = body.ticket_id {
        let ticket = state
            .tickets
            .get_ticket(ctx, tid)
            .await
            .map_err(|e| match e {
                ferrum_tickets::TicketError::Authz(a) => AiError::Authz(a),
                other => AiError::NotFound(other.to_string()),
            })?;
        if !is_technician(ctx) && ticket.requester_id != ctx.user_id {
            return Err(AiError::Authz(AuthzError::Forbidden {
                permission: Permission::TicketRead,
                entity_path: ticket.entity_path.as_str().to_string(),
            }));
        }
        let followups = state
            .tickets
            .list_followups(ctx, tid)
            .await
            .unwrap_or_default();
        let mut assembled = format!(
            "Ticket #{} ({} / {} / {}): {}\n{}\n",
            ticket.number,
            ticket.kind,
            ticket.priority,
            ticket.status,
            ticket.title,
            ticket.description
        );
        for f in followups.iter().take(10) {
            if f.is_private {
                assembled.push_str(&format!("- [PRIVATE] {}: {}\n", f.author_name, f.body));
            } else {
                assembled.push_str(&format!("- {}: {}\n", f.author_name, f.body));
            }
        }
        if !body.prompt.trim().is_empty() {
            assembled.push_str(&format!("\nAdditional instruction: {}", body.prompt.trim()));
        }
        let path = ticket.entity_path.as_str().to_string();
        return Ok((
            CopilotRequest {
                entity_id: ticket.entity_id,
                action: body.action,
                prompt: assembled,
                ticket_id: Some(tid),
            },
            path,
        ));
    }

    let entity_id = match body.entity_id {
        Some(id) => id,
        None => ctx
            .assignments
            .first()
            .map(|a| a.entity_id)
            .ok_or_else(|| AiError::NotFound("no entity scope available".into()))?,
    };
    let entity = state
        .db
        .get_entity(entity_id)
        .await?
        .ok_or_else(|| AiError::NotFound(format!("entity {entity_id}")))?;
    Ok((
        CopilotRequest {
            entity_id,
            action: body.action,
            prompt: body.prompt,
            ticket_id: None,
        },
        entity.path.as_str().to_string(),
    ))
}

pub async fn api_ai_copilot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CopilotApiBody>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let (req, entity_path) = match resolve_copilot_request(&state, &ctx, body).await {
        Ok(r) => r,
        Err(err) => return ai_err_response(err),
    };
    let sg_policy = state.secret_guard_for_entity(&entity_path).policy();
    match state.ai.run_copilot(&ctx, req, sg_policy).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ai_err_response(err),
    }
}

/// Native Axum Server-Sent Events (SSE) streaming endpoint for Sovereign AI Copilot.
pub async fn api_ai_copilot_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CopilotApiBody>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let (req, entity_path) = match resolve_copilot_request(&state, &ctx, body).await {
        Ok(r) => r,
        Err(err) => return ai_err_response(err),
    };
    let sg_policy = state.secret_guard_for_entity(&entity_path).policy();
    let resp = match state.ai.run_copilot(&ctx, req, sg_policy).await {
        Ok(r) => r,
        Err(err) => return ai_err_response(err),
    };

    // Stream word chunks as SSE `chunk` events followed by a final `done` metadata event.
    let mut events: Vec<Result<Event, Infallible>> = Vec::new();
    let words: Vec<&str> = resp.output.split_inclusive(' ').collect();
    for chunk in words.chunks(4) {
        let piece: String = chunk.concat();
        let data = json!({ "delta": piece }).to_string();
        events.push(Ok(Event::default().event("chunk").data(data)));
    }
    let meta = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
    events.push(Ok(Event::default().event("done").data(meta)));

    Sse::new(stream::iter(events))
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct GenerateWorkflowBody {
    #[serde(default)]
    pub entity_id: Option<Uuid>,
    pub prompt: String,
}

pub async fn api_ai_generate_workflow(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GenerateWorkflowBody>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let entity_id = match body.entity_id {
        Some(id) => id,
        None => match ctx.assignments.first() {
            Some(a) => a.entity_id,
            None => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "no entity scope" })),
                )
                    .into_response();
            }
        },
    };
    match state
        .ai
        .generate_workflow_dag(&ctx, entity_id, &body.prompt)
        .await
    {
        Ok(gen_res) => (StatusCode::OK, Json(gen_res)).into_response(),
        Err(err) => ai_err_response(err),
    }
}

pub async fn api_ai_finops(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.ai.get_finops_report(&ctx).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => ai_err_response(err),
    }
}

pub async fn api_ai_finops_csv(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.ai.export_finops_csv(&ctx).await {
        Ok(csv) => (
            StatusCode::OK,
            [
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/csv; charset=utf-8"),
                ),
                (
                    CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"ferrum-ai-finops.csv\""),
                ),
            ],
            csv,
        )
            .into_response(),
        Err(err) => ai_err_response(err),
    }
}

#[derive(Debug, Deserialize)]
pub struct UpsertAiPolicyReq {
    pub entity_path: String,
    pub sovereign_only: bool,
    pub monthly_budget_usd: f64,
    pub monthly_token_limit: i64,
}

pub async fn api_upsert_ai_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpsertAiPolicyReq>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return module_disabled_response("sovereign_ai");
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state
        .ai
        .upsert_entity_policy(
            &ctx,
            &req.entity_path,
            req.sovereign_only,
            req.monthly_budget_usd,
            req.monthly_token_limit,
        )
        .await
    {
        Ok(policy) => (StatusCode::OK, Json(policy)).into_response(),
        Err(err) => ai_err_response(err),
    }
}

// --- SSR UI: Knowledge Base Explorer (/kb) & FinOps Dashboard (/admin/finops) ---

struct KbArticleView {
    id: Uuid,
    slug: String,
    title: String,
    body_md: String,
    tags_csv: String,
    is_internal: bool,
    version: i32,
    entity_path: String,
    updated_at: String,
}

#[derive(Template)]
#[template(path = "kb.html")]
struct KbTemplate {
    nav: NavCaps,
    show_console: bool,
    username: String,
    articles: Vec<KbArticleView>,
    entities: Vec<Entity>,
    q: String,
    can_write: bool,
    can_read_internal: bool,
    total_public: usize,
    total_internal: usize,
    message: String,
    error: String,
}

#[derive(Debug, Deserialize)]
pub struct KbPageQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub msg: Option<String>,
}

async fn render_kb_page(
    state: &AppState,
    ctx: &ferrum_core::AuthorizedContext,
    q_val: String,
    message: String,
    error: String,
    status: StatusCode,
) -> Response {
    let articles = state
        .kb
        .list_articles(
            ctx,
            if q_val.trim().is_empty() {
                None
            } else {
                Some(q_val.clone())
            },
            Some(100),
        )
        .await
        .unwrap_or_default();

    let total_public = articles
        .iter()
        .filter(|a| a.visibility == KbVisibility::Public)
        .count();
    let total_internal = articles
        .iter()
        .filter(|a| a.visibility == KbVisibility::Internal)
        .count();

    let views: Vec<KbArticleView> = articles
        .into_iter()
        .map(|a| KbArticleView {
            id: a.id,
            slug: a.slug,
            title: a.title,
            body_md: a.body_md,
            tags_csv: a.tags.join(", "),
            is_internal: a.visibility == KbVisibility::Internal,
            version: a.version,
            entity_path: a.entity_path.as_str().to_string(),
            updated_at: a.updated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        })
        .collect();

    let all_entities = state.db.list_entities().await.unwrap_or_default();
    let writable_entities: Vec<Entity> = all_entities
        .into_iter()
        .filter(|e| ctx.can(Permission::KbWrite, &e.path))
        .collect();

    let tpl = KbTemplate {
        nav: NavCaps::from_ctx(ctx),
        show_console: crate::state::is_technician(ctx),
        username: ctx.display_name.clone(),
        articles: views,
        entities: writable_entities,
        q: q_val,
        can_write: ctx.can_anywhere(Permission::KbWrite),
        can_read_internal: ctx.can_anywhere(Permission::KbReadInternal),
        total_public,
        total_internal,
        message,
        error,
    };
    match tpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn kb_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<KbPageQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return (StatusCode::NOT_FOUND, "Knowledge Base module is disabled").into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::KbRead) {
        return (StatusCode::FORBIDDEN, "kb:read permission required").into_response();
    }

    let q_val = query.q.clone().unwrap_or_default();
    let message = resolve_kb_notice(query.msg.as_deref().unwrap_or("")).to_string();
    render_kb_page(&state, &ctx, q_val, message, String::new(), StatusCode::OK).await
}

#[derive(Debug, Deserialize)]
pub struct KbCreateForm {
    pub entity_id: Uuid,
    #[serde(default)]
    pub slug: String,
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub tags: String,
    pub visibility: String,
}

pub async fn kb_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<KbCreateForm>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::KbWrite) {
        return (StatusCode::FORBIDDEN, "kb:write permission required").into_response();
    }
    let visibility = KbVisibility::parse(&form.visibility).unwrap_or(KbVisibility::Public);
    let tags: Vec<String> = form
        .tags
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    match state
        .kb
        .create_article(
            &ctx,
            CreateKbArticleInput {
                entity_id: form.entity_id,
                slug: form.slug,
                title: form.title,
                body_md: form.body_md,
                tags,
                visibility,
            },
        )
        .await
    {
        Ok(_) => Redirect::to("/kb?msg=published").into_response(),
        Err(err) => {
            let status = kb_error_status(&err);
            if ctx.can_anywhere(Permission::KbRead) {
                render_kb_page(
                    &state,
                    &ctx,
                    String::new(),
                    String::new(),
                    err.to_string(),
                    status,
                )
                .await
            } else {
                (status, err.to_string()).into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct KbEditForm {
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub tags: String,
    pub visibility: String,
}

pub async fn kb_edit_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<KbEditForm>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::KnowledgeBase) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::KbWrite) {
        return (StatusCode::FORBIDDEN, "kb:write permission required").into_response();
    }
    let visibility = KbVisibility::parse(&form.visibility);
    let tags: Vec<String> = form
        .tags
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    match state
        .kb
        .update_article(
            &ctx,
            id,
            UpdateKbArticleInput {
                title: Some(form.title),
                body_md: Some(form.body_md),
                tags: Some(tags),
                visibility,
            },
        )
        .await
    {
        Ok(_) => Redirect::to("/kb?msg=updated").into_response(),
        Err(err) => {
            let status = kb_error_status(&err);
            if ctx.can_anywhere(Permission::KbRead) {
                render_kb_page(
                    &state,
                    &ctx,
                    String::new(),
                    String::new(),
                    err.to_string(),
                    status,
                )
                .await
            } else {
                (status, err.to_string()).into_response()
            }
        }
    }
}

struct EntityFinopsRow {
    entity_path: String,
    sovereign_only: bool,
    month_cost_str: String,
    budget_cap_str: String,
    month_tokens: i64,
    token_limit: i64,
    request_count: u64,
    budget_pct: u8,
    bar_class: &'static str,
    status_label: &'static str,
    status_class: &'static str,
}

struct UsageRow {
    created_at: String,
    entity_path: String,
    action: String,
    provider: String,
    model: String,
    tokens: i64,
    cost_str: String,
    sovereign_local: bool,
    cache_hit: bool,
    redacted_secrets: i32,
    latency_ms: i64,
}

#[derive(Template)]
#[template(path = "finops.html")]
struct FinopsTemplate {
    nav: NavCaps,
    total_cost_str: String,
    total_budget_str: String,
    sovereign_ratio_str: String,
    cache_hit_str: String,
    redacted_secrets_total: i64,
    total_requests: u64,
    total_tokens: i64,
    entities: Vec<EntityFinopsRow>,
    recent_usage: Vec<UsageRow>,
    can_manage_policies: bool,
    manageable_entities: Vec<Entity>,
    message: String,
    flash_error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FinopsQuery {
    #[serde(default)]
    pub msg: String,
}

fn resolve_finops_notice(code: &str) -> &'static str {
    match code {
        "policy_updated" => "AI governance policy updated and recorded in the audit hash chain.",
        _ => "",
    }
}

fn pct_bucket_class(pct: u8) -> &'static str {
    match pct {
        0 => "pct-0",
        1..=10 => "pct-10",
        11..=20 => "pct-20",
        21..=30 => "pct-30",
        31..=40 => "pct-40",
        41..=50 => "pct-50",
        51..=60 => "pct-60",
        61..=70 => "pct-70",
        71..=80 => "pct-80",
        81..=90 => "pct-90",
        _ => "pct-100",
    }
}

async fn render_finops_page(
    state: &AppState,
    ctx: &ferrum_core::AuthorizedContext,
    message: &str,
    flash_error: Option<String>,
    status: StatusCode,
) -> Response {
    let report = match state.ai.get_finops_report(ctx).await {
        Ok(r) => r,
        Err(AiError::Authz(_)) => {
            return (StatusCode::FORBIDDEN, "Missing ai:finops_read permission").into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let entities: Vec<EntityFinopsRow> = report
        .entities
        .into_iter()
        .map(|e| {
            let (status_label, status_class) = match e.status {
                ferrum_ai::BudgetStatus::Ok => ("Healthy", "sla-ontrack"),
                ferrum_ai::BudgetStatus::Warning80Pct => ("80% Warning", "sla-atrisk"),
                ferrum_ai::BudgetStatus::Exceeded100Pct => ("Cap Reached", "sla-breached"),
            };
            EntityFinopsRow {
                entity_path: e.entity_path,
                sovereign_only: e.sovereign_only,
                month_cost_str: format!("${:.2}", e.month_cost_usd),
                budget_cap_str: format!("${:.2}", e.monthly_budget_usd),
                month_tokens: e.month_tokens,
                token_limit: e.monthly_token_limit,
                request_count: e.request_count,
                budget_pct: e.budget_pct,
                bar_class: pct_bucket_class(e.budget_pct),
                status_label,
                status_class,
            }
        })
        .collect();

    let recent_usage: Vec<UsageRow> = report
        .recent_usage
        .into_iter()
        .map(|u| UsageRow {
            created_at: u.created_at.format("%Y-%m-%d %H:%M").to_string(),
            entity_path: u.entity_path,
            action: u.action,
            provider: u.provider,
            model: u.model,
            tokens: u.prompt_tokens + u.completion_tokens,
            cost_str: format!("${:.4}", u.estimated_cost_usd),
            sovereign_local: u.sovereign_local,
            cache_hit: u.cache_hit,
            redacted_secrets: u.redacted_secrets,
            latency_ms: u.latency_ms,
        })
        .collect();

    let manageable_entities: Vec<Entity> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| ctx.can(Permission::EntityAdmin, &e.path))
        .collect();
    let can_manage_policies = !manageable_entities.is_empty();

    let tpl = FinopsTemplate {
        nav: NavCaps::from_ctx(ctx),
        total_cost_str: format!("${:.2}", report.total_cost_usd),
        total_budget_str: format!("${:.2}", report.total_budget_usd),
        sovereign_ratio_str: format!("{:.1}%", report.sovereign_local_ratio_pct),
        cache_hit_str: format!("{:.1}%", report.cache_hit_rate_pct),
        redacted_secrets_total: report.redacted_secrets_total,
        total_requests: report.total_requests,
        total_tokens: report.total_tokens,
        entities,
        recent_usage,
        can_manage_policies,
        manageable_entities,
        message: message.to_string(),
        flash_error,
    };

    match tpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn finops_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FinopsQuery>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return (StatusCode::NOT_FOUND, "Sovereign AI module is disabled").into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    render_finops_page(
        &state,
        &ctx,
        resolve_finops_notice(&q.msg),
        None,
        StatusCode::OK,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct FinopsPolicyForm {
    pub entity_path: String,
    pub sovereign_only: String,
    pub monthly_budget_usd: f64,
    pub monthly_token_limit: i64,
}

pub async fn finops_upsert_policy_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<FinopsPolicyForm>,
) -> Response {
    if !state.modules.is_enabled(ModuleId::SovereignAi) {
        return (StatusCode::NOT_FOUND, "Sovereign AI module is disabled").into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    if !ctx.can_anywhere(Permission::EntityAdmin) {
        return (StatusCode::FORBIDDEN, "entity:admin permission required").into_response();
    }
    let sovereign_only = matches!(form.sovereign_only.trim(), "true" | "1" | "on" | "yes");
    match state
        .ai
        .upsert_entity_policy(
            &ctx,
            &form.entity_path,
            sovereign_only,
            form.monthly_budget_usd,
            form.monthly_token_limit,
        )
        .await
    {
        Ok(_) => Redirect::to("/admin/finops?msg=policy_updated").into_response(),
        Err(err) => {
            let status = match &err {
                AiError::Authz(_) => StatusCode::FORBIDDEN,
                AiError::NotFound(_) => StatusCode::NOT_FOUND,
                AiError::Validation(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            render_finops_page(&state, &ctx, "", Some(err.to_string()), status).await
        }
    }
}
