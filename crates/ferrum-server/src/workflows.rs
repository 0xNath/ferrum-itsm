#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use ferrum_core::{Entity, ModuleId, Permission};
use ferrum_db::EntityRepo;
use ferrum_tickets::{CreateTicketInput, Impact, TicketError, TicketKind, Urgency};
use ferrum_workflows::{
    ApprovalDecisionKind, CreateFormInput, CreateFreezeWindowInput, CreateProjectInput,
    CreateWorkflowInput, FormDefinition, FormQuestion, FreezeEnforcement, ProjectStage,
    QuestionKind, TargetKind, WorkflowEdge, WorkflowError, WorkflowNode,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::state::{AppState, NavCaps};

const WORKFLOW_DESIGNER_JS: &str = include_str!("../static/js/workflow-designer.js");

static WORKFLOW_DESIGNER_JS_ETAG: LazyLock<String> =
    LazyLock::new(|| crate::routes::compute_etag(WORKFLOW_DESIGNER_JS.as_bytes()));

pub async fn static_workflow_designer_js(headers: HeaderMap) -> Response {
    crate::routes::serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        WORKFLOW_DESIGNER_JS,
        &WORKFLOW_DESIGNER_JS_ETAG,
    )
}

fn require_workflows_enabled(state: &AppState) -> Result<(), Response> {
    if state.modules.is_enabled(ModuleId::Workflows) {
        Ok(())
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "workflows module is disabled" })),
        )
            .into_response())
    }
}

fn require_workflows_ui_enabled(state: &AppState) -> Result<(), Response> {
    if state.modules.is_enabled(ModuleId::Workflows) {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "Workflows module is disabled").into_response())
    }
}

fn wf_error_status(err: &WorkflowError) -> StatusCode {
    match err {
        WorkflowError::Authz(_) => StatusCode::FORBIDDEN,
        WorkflowError::NotFound(_) => StatusCode::NOT_FOUND,
        WorkflowError::Dag(_)
        | WorkflowError::Expr(_)
        | WorkflowError::Form(_)
        | WorkflowError::Invalid(_) => StatusCode::BAD_REQUEST,
        WorkflowError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn wf_error_response(err: WorkflowError) -> Response {
    (
        wf_error_status(&err),
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn resolve_wf_notice(raw: &str) -> &'static str {
    match raw {
        "Decision recorded" | "decision_recorded" => "Decision recorded",
        "Form submitted and workflow started" | "form_submitted" => {
            "Form submitted and workflow started"
        }
        "validation_error" => "Invalid form input: please check required fields",
        "Project created" | "project_created" => "Project created",
        "Stage-gate workflow launched" | "stage_gate_launched" => "Stage-gate workflow launched",
        "Freeze window created" | "freeze_created" => "Freeze window created",
        "Freeze window cancelled" | "freeze_cancelled" => "Freeze window cancelled",
        _ => "",
    }
}

// --- REST JSON API ---

#[derive(Deserialize)]
pub struct ApiCreateWorkflow {
    pub slug: String,
    pub name: String,
    pub entity_id: Uuid,
    pub target_kind: TargetKind,
    pub nodes: Vec<WorkflowNode>,
    pub edges: Vec<WorkflowEdge>,
}

pub async fn api_list_workflows(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.workflows.list_workflows(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

pub async fn api_create_workflow(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ApiCreateWorkflow>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .create_workflow(
            &ctx,
            CreateWorkflowInput {
                slug: body.slug,
                name: body.name,
                entity_id: body.entity_id,
                target_kind: body.target_kind,
                nodes: body.nodes,
                edges: body.edges,
            },
        )
        .await
    {
        Ok(def) => (StatusCode::CREATED, Json(def)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiSimulateRequest {
    #[serde(default = "default_empty_obj")]
    pub context: Value,
    #[serde(default)]
    pub simulated_decisions: BTreeMap<String, String>,
}

fn default_empty_obj() -> Value {
    json!({})
}

pub async fn api_simulate_workflow(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ApiSimulateRequest>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .simulate_workflow(&ctx, id, &body.context, &body.simulated_decisions)
        .await
    {
        Ok(trace) => (StatusCode::OK, Json(trace)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiStartWorkflow {
    pub entity_id: Uuid,
    #[serde(default = "default_target_type")]
    pub target_type: String,
    #[serde(default = "default_target_id")]
    pub target_id: String,
    #[serde(default = "default_empty_obj")]
    pub context: Value,
}

fn default_target_type() -> String {
    "Ticket".to_string()
}

fn default_target_id() -> String {
    Uuid::new_v4().to_string()
}

pub async fn api_start_workflow(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ApiStartWorkflow>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let entity = match state.db.get_entity(body.entity_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            return wf_error_response(WorkflowError::NotFound(format!(
                "entity {}",
                body.entity_id
            )));
        }
        Err(err) => return wf_error_response(WorkflowError::Db(err)),
    };
    if !ctx.can(Permission::WorkflowManage, &entity.path)
        && !ctx.can(Permission::TicketWrite, &entity.path)
    {
        return wf_error_response(WorkflowError::Authz(ferrum_core::AuthzError::Forbidden {
            permission: Permission::WorkflowManage,
            entity_path: entity.path.as_str().to_string(),
        }));
    }
    let clean_context = match sanitize_json_value(&state, entity.path.as_str(), body.context, 0) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    match state
        .workflows
        .start_instance(
            &ctx,
            id,
            body.entity_id,
            body.target_type,
            body.target_id,
            clean_context,
        )
        .await
    {
        Ok(inst) => (StatusCode::CREATED, Json(inst)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiDecideApproval {
    pub decision: ApprovalDecisionKind,
    #[serde(default)]
    pub comment: String,
}

pub async fn api_decide_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ApiDecideApproval>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .decide_approval(&ctx, id, body.decision, body.comment)
        .await
    {
        Ok((approval, instance)) => (
            StatusCode::OK,
            Json(json!({ "approval": approval, "instance": instance })),
        )
            .into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiCreateForm {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub entity_id: Uuid,
    #[serde(default = "default_form_kind")]
    pub target_kind: TargetKind,
    #[serde(default)]
    pub workflow_definition_id: Option<Uuid>,
    pub questions: Vec<FormQuestion>,
}

fn default_form_kind() -> TargetKind {
    TargetKind::Form
}

pub async fn api_list_forms(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.workflows.list_forms(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

pub async fn api_create_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ApiCreateForm>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .create_form(
            &ctx,
            CreateFormInput {
                slug: body.slug,
                name: body.name,
                description: body.description,
                entity_id: body.entity_id,
                target_kind: body.target_kind,
                workflow_definition_id: body.workflow_definition_id,
                questions: body.questions,
            },
        )
        .await
    {
        Ok(form) => (StatusCode::CREATED, Json(form)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiSubmitForm {
    pub answers: Map<String, Value>,
}

const MAX_SANITIZE_DEPTH: usize = 32;

fn sanitize_json_value(
    state: &AppState,
    entity_path: &str,
    value: Value,
    depth: usize,
) -> Result<Value, String> {
    if depth > MAX_SANITIZE_DEPTH {
        return Err("JSON nesting depth exceeded".into());
    }
    match value {
        Value::String(s) => {
            let (scrubbed, _) = state.scan_text(entity_path, &s)?;
            Ok(Value::String(scrubbed))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(sanitize_json_value(state, entity_path, item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                clean.insert(k, sanitize_json_value(state, entity_path, v, depth + 1)?);
            }
            Ok(Value::Object(clean))
        }
        other => Ok(other),
    }
}

fn sanitize_form_answers(
    state: &AppState,
    entity_path: &str,
    normalized: Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    match sanitize_json_value(state, entity_path, Value::Object(normalized), 0)? {
        Value::Object(map) => Ok(map),
        _ => Ok(Map::new()),
    }
}

fn format_form_answer_value(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "Yes".to_string()
            } else {
                "No".to_string()
            }
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
            {
                format!("{f:.0}")
            } else {
                n.to_string()
            }
        }
        other => other.to_string(),
    }
}

fn format_form_ticket_description(form: &FormDefinition, sanitized: &Map<String, Value>) -> String {
    let mut lines = Vec::new();
    let mut seen_keys = HashSet::new();

    for q in &form.questions {
        if let Some(val) = sanitized.get(&q.key) {
            seen_keys.insert(q.key.as_str());
            lines.push(format!("{}: {}", q.label, format_form_answer_value(val)));
        }
    }
    for (k, val) in sanitized {
        if !seen_keys.contains(k.as_str()) {
            lines.push(format!("{k}: {}", format_form_answer_value(val)));
        }
    }
    if form.workflow_definition_id.is_some() {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("Workflow: Automated approval routing initiated.".to_string());
    }
    lines.join("\n")
}

pub async fn api_submit_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<ApiSubmitForm>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let form = match state.workflows.get_form_by_slug(&ctx, &slug).await {
        Ok(f) => f,
        Err(err) => return wf_error_response(err),
    };
    if let Err(authz) = ctx.require(Permission::TicketWrite, &form.entity_path) {
        return wf_error_response(WorkflowError::Authz(authz));
    }

    // Validate form answers BEFORE creating any linked ticket to avoid orphan tickets.
    let normalized = match ferrum_workflows::validate_submission(&form, &body.answers) {
        Ok(n) => n,
        Err(err) => return wf_error_response(WorkflowError::Form(err)),
    };

    // Scan all string answers with SecretGuard before persisting to ticket or workflow context.
    let sanitized = match sanitize_form_answers(&state, form.entity_path.as_str(), normalized) {
        Ok(s) => s,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };

    let summary_title = sanitized
        .get("title")
        .or_else(|| sanitized.get("item"))
        .and_then(Value::as_str)
        .map(|s| format!("{}: {}", form.name, s))
        .unwrap_or_else(|| format!("Form submission: {}", form.name));
    let description = format_form_ticket_description(&form, &sanitized);

    let ticket_kind = match form.target_kind {
        TargetKind::Change => TicketKind::Change,
        _ => TicketKind::Request,
    };

    let created_ticket = match state
        .tickets
        .create_ticket(
            &ctx,
            CreateTicketInput {
                entity_id: form.entity_id,
                kind: ticket_kind,
                impact: Impact::Medium,
                urgency: Urgency::Medium,
                title: summary_title,
                description,
            },
        )
        .await
    {
        Ok(t) => {
            state.notify_ticket_created(&t).await;
            t
        }
        Err(ferrum_tickets::TicketError::Authz(e)) => {
            return wf_error_response(WorkflowError::Authz(e));
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    match state
        .workflows
        .submit_form(&ctx, &slug, &sanitized, created_ticket.id.to_string())
        .await
    {
        Ok(outcome) => (
            StatusCode::CREATED,
            Json(json!({
                "form_slug": outcome.form_slug,
                "answers": outcome.normalized_answers,
                "ticket_id": Some(created_ticket.id),
                "workflow_instance": outcome.workflow_instance,
            })),
        )
            .into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiCreateProject {
    pub entity_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_stage")]
    pub stage: ProjectStage,
    #[serde(default)]
    pub budget: f64,
}

fn default_stage() -> ProjectStage {
    ProjectStage::Proposal
}

pub async fn api_list_projects(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.workflows.list_projects(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

pub async fn api_create_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ApiCreateProject>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .create_project(
            &ctx,
            CreateProjectInput {
                entity_id: body.entity_id,
                name: body.name,
                description: body.description,
                stage: body.stage,
                budget: body.budget,
            },
        )
        .await
    {
        Ok(proj) => (StatusCode::CREATED, Json(proj)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ApiCreateFreezeWindow {
    pub entity_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    #[serde(default = "default_enforcement")]
    pub enforcement: FreezeEnforcement,
}

fn default_enforcement() -> FreezeEnforcement {
    FreezeEnforcement::Block
}

pub async fn api_list_freeze_windows(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.workflows.list_freeze_windows(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

pub async fn api_create_freeze_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ApiCreateFreezeWindow>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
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
        .workflows
        .create_freeze_window(
            &ctx,
            CreateFreezeWindowInput {
                entity_id: body.entity_id,
                name: body.name,
                reason: body.reason,
                starts_at: body.starts_at,
                ends_at: body.ends_at,
                enforcement: body.enforcement,
            },
        )
        .await
    {
        Ok(fw) => (StatusCode::CREATED, Json(fw)).into_response(),
        Err(err) => wf_error_response(err),
    }
}

pub async fn api_cancel_freeze_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = require_workflows_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    match state.workflows.cancel_freeze_window(&ctx, id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "cancelled": true }))).into_response(),
        Err(err) => wf_error_response(err),
    }
}

// --- SSR UI Templates & Handlers ---

struct WorkflowSummaryView {
    id: Uuid,
    name: String,
    target_kind: String,
    node_count: usize,
}

struct PendingApprovalView {
    approval_id: Uuid,
    workflow_slug: String,
    node_id: String,
    approver_role: String,
    quorum_progress: String,
    entity_path: String,
    due_at: String,
    target_href: Option<String>,
    target_label: String,
}

#[derive(Template)]
#[template(path = "workflows.html")]
struct WorkflowsPageTemplate {
    nav: NavCaps,
    workflows: Vec<WorkflowSummaryView>,
    workflows_json: String,
    pending_approvals: Vec<PendingApprovalView>,
    active_instances_count: usize,
    total_workflows: usize,
    message: String,
}

#[derive(Deserialize, Default)]
pub struct FlashQuery {
    #[serde(default)]
    pub msg: String,
    #[serde(default)]
    pub ticket_id: Option<String>,
    #[serde(default)]
    pub ticket_number: Option<i64>,
}

pub async fn workflows_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };

    let defs = state
        .workflows
        .list_workflows(&ctx)
        .await
        .unwrap_or_default();
    let instances = state
        .workflows
        .list_instances(&ctx)
        .await
        .unwrap_or_default();
    let pending = state
        .workflows
        .list_pending_approvals(&ctx)
        .await
        .unwrap_or_default();

    let workflows_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".into());
    let workflows: Vec<WorkflowSummaryView> = defs
        .iter()
        .map(|d| WorkflowSummaryView {
            id: d.id,
            name: d.name.clone(),
            target_kind: d.target_kind.as_str().to_string(),
            node_count: d.nodes.len(),
        })
        .collect();

    let pending_approvals: Vec<PendingApprovalView> = pending
        .into_iter()
        .map(|(a, inst)| {
            let approved_cnt = a
                .decisions
                .iter()
                .filter(|d| d.decision == ApprovalDecisionKind::Approve)
                .count();
            let (target_href, target_label) = if inst.target_type.eq_ignore_ascii_case("project") {
                (Some("/projects".to_string()), "View Project".to_string())
            } else if Uuid::parse_str(inst.target_id.trim()).is_ok() {
                (
                    Some(format!("/tickets/{}", inst.target_id.trim())),
                    format!("View {}", inst.target_type),
                )
            } else {
                (None, format!("{}: {}", inst.target_type, inst.target_id))
            };
            PendingApprovalView {
                approval_id: a.id,
                workflow_slug: inst.definition_slug,
                node_id: a.node_id,
                approver_role: a.approver_role,
                quorum_progress: format!(
                    "{approved_cnt}/{} (of {})",
                    a.quorum_required, a.total_approvers
                ),
                entity_path: inst.entity_path.as_str().to_string(),
                due_at: a
                    .due_at
                    .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "—".into()),
                target_href,
                target_label,
            }
        })
        .collect();

    let tpl = WorkflowsPageTemplate {
        nav: NavCaps::from_ctx(&ctx),
        total_workflows: workflows.len(),
        workflows,
        workflows_json,
        pending_approvals,
        active_instances_count: instances.len(),
        message: resolve_wf_notice(&q.msg).to_string(),
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct ApprovalDecisionForm {
    pub decision: String,
    #[serde(default)]
    pub comment: String,
}

pub async fn decide_approval_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<ApprovalDecisionForm>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let kind = if form.decision.eq_ignore_ascii_case("reject") {
        ApprovalDecisionKind::Reject
    } else {
        ApprovalDecisionKind::Approve
    };
    let trimmed_comment = form.comment.trim();
    let comment = if trimmed_comment.is_empty() {
        match kind {
            ApprovalDecisionKind::Approve => "Approved via inbox".to_string(),
            ApprovalDecisionKind::Reject => "Rejected via inbox".to_string(),
        }
    } else {
        trimmed_comment.to_string()
    };
    match state
        .workflows
        .decide_approval(&ctx, id, kind, comment)
        .await
    {
        Ok(_) => Redirect::to("/workflows?msg=Decision+recorded").into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}

struct FormQuestionView {
    key: String,
    label: String,
    kind: &'static str,
    required: bool,
    options: Vec<String>,
    placeholder: String,
}

struct FormCardView {
    slug: String,
    name: String,
    description: String,
    target_kind: String,
    entity_path: String,
    questions: Vec<FormQuestionView>,
}

#[derive(Template)]
#[template(path = "forms.html")]
struct FormsPageTemplate {
    nav: NavCaps,
    show_console: bool,
    username: String,
    forms: Vec<FormCardView>,
    message: String,
    created_ticket_href: Option<String>,
    created_ticket_number: Option<i64>,
}

pub async fn forms_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let show_console = crate::state::is_technician(&ctx);
    let defs = state.workflows.list_forms(&ctx).await.unwrap_or_default();
    let forms: Vec<FormCardView> = defs
        .into_iter()
        .filter(|f| show_console || !matches!(f.target_kind, TargetKind::Change))
        .map(|f| FormCardView {
            slug: f.slug,
            name: f.name,
            description: f.description,
            target_kind: f.target_kind.as_str().to_string(),
            entity_path: f.entity_path.as_str().to_string(),
            questions: f
                .questions
                .into_iter()
                .map(|q| FormQuestionView {
                    key: q.key,
                    label: q.label,
                    kind: match q.kind {
                        QuestionKind::Text => "text",
                        QuestionKind::Number => "number",
                        QuestionKind::Select => "select",
                        QuestionKind::Boolean => "boolean",
                        QuestionKind::CiReference => "ci",
                    },
                    required: q.required,
                    options: q.options,
                    placeholder: q.placeholder.unwrap_or_default(),
                })
                .collect(),
        })
        .collect();

    let created_ticket_href = q
        .ticket_id
        .as_deref()
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        .map(|tid| {
            if show_console {
                format!("/tickets/{tid}")
            } else {
                format!("/portal/tickets/{tid}")
            }
        });

    let nav = NavCaps::from_ctx(&ctx);
    let tpl = FormsPageTemplate {
        nav,
        show_console,
        username: ctx.display_name,
        forms,
        message: resolve_wf_notice(&q.msg).to_string(),
        created_ticket_href,
        created_ticket_number: q.ticket_number.filter(|n| *n > 0),
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

pub async fn submit_form_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(raw_fields): Form<HashMap<String, String>>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };

    let form = match state.workflows.get_form_by_slug(&ctx, &slug).await {
        Ok(f) => f,
        Err(err) => {
            return (wf_error_status(&err), err.to_string()).into_response();
        }
    };
    if let Err(authz) = ctx.require(Permission::TicketWrite, &form.entity_path) {
        return (StatusCode::FORBIDDEN, authz.to_string()).into_response();
    }

    let mut answers = Map::new();
    for (k, v) in raw_fields {
        answers.insert(k, Value::String(v));
    }

    // Validate form answers BEFORE creating any linked ticket to avoid orphan tickets.
    let normalized = match ferrum_workflows::validate_submission(&form, &answers) {
        Ok(n) => n,
        Err(_) => {
            return Redirect::to("/forms?msg=validation_error").into_response();
        }
    };

    // Scan all string answers with SecretGuard before persisting to ticket or workflow context.
    let sanitized = match sanitize_form_answers(&state, form.entity_path.as_str(), normalized) {
        Ok(s) => s,
        Err(msg) => {
            return (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response();
        }
    };

    let summary_title = sanitized
        .get("title")
        .or_else(|| sanitized.get("item"))
        .and_then(Value::as_str)
        .map(|s| format!("{}: {}", form.name, s))
        .unwrap_or_else(|| format!("Form submission: {}", form.name));
    let description = format_form_ticket_description(&form, &sanitized);

    let ticket_kind = match form.target_kind {
        TargetKind::Change => TicketKind::Change,
        _ => TicketKind::Request,
    };
    let (ticket_id, ticket_number) = match state
        .tickets
        .create_ticket(
            &ctx,
            CreateTicketInput {
                entity_id: form.entity_id,
                kind: ticket_kind,
                impact: Impact::Medium,
                urgency: Urgency::Medium,
                title: summary_title,
                description,
            },
        )
        .await
    {
        Ok(t) => {
            state.notify_ticket_created(&t).await;
            (t.id.to_string(), t.number)
        }
        Err(TicketError::Authz(e)) => {
            return (StatusCode::FORBIDDEN, e.to_string()).into_response();
        }
        Err(TicketError::NotFound | TicketError::EntityNotFound) => {
            return (StatusCode::NOT_FOUND, "target entity or ticket not found").into_response();
        }
        Err(err) => {
            return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    };

    match state
        .workflows
        .submit_form(&ctx, &slug, &sanitized, ticket_id.clone())
        .await
    {
        Ok(_) => Redirect::to(&format!(
            "/forms?msg=Form+submitted+and+workflow+started&ticket_id={ticket_id}&ticket_number={ticket_number}"
        ))
        .into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}

struct ProjectRowView {
    id: Uuid,
    name: String,
    description: String,
    stage: String,
    budget_fmt: String,
    entity_path: String,
    has_workflow: bool,
    has_pending_gate: bool,
    can_advance: bool,
}

struct FreezeRowView {
    id: Uuid,
    name: String,
    reason: String,
    entity_path: String,
    window: String,
    enforcement: String,
    status: &'static str,
    can_manage: bool,
}

#[derive(Template)]
#[template(path = "projects.html")]
struct ProjectsPageTemplate {
    nav: NavCaps,
    projects: Vec<ProjectRowView>,
    freezes: Vec<FreezeRowView>,
    entities: Vec<Entity>,
    message: String,
}

pub async fn projects_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlashQuery>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let now = Utc::now();
    let pending_approvals = state
        .workflows
        .list_pending_approvals(&ctx)
        .await
        .unwrap_or_default();
    let mut pending_instances = HashSet::new();
    let mut pending_targets = HashSet::new();
    for (_approval, inst) in pending_approvals {
        pending_instances.insert(inst.id);
        if inst.target_type.eq_ignore_ascii_case("project") {
            pending_targets.insert(inst.target_id);
        }
    }

    let projects = state
        .workflows
        .list_projects(&ctx)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let has_pending_gate = p
                .linked_workflow_instance_id
                .is_some_and(|id| pending_instances.contains(&id))
                || pending_targets.contains(&p.id.to_string());
            ProjectRowView {
                id: p.id,
                name: p.name,
                description: p.description,
                stage: p.stage.as_str().to_string(),
                budget_fmt: format!("{:.0} EUR", p.budget),
                entity_path: p.entity_path.as_str().to_string(),
                has_workflow: p.linked_workflow_instance_id.is_some(),
                has_pending_gate,
                can_advance: p.stage.next().is_some(),
            }
        })
        .collect();

    let freezes = state
        .workflows
        .list_freeze_windows(&ctx)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|fw| {
            let status = if now < fw.starts_at {
                "Scheduled"
            } else if now <= fw.ends_at {
                "ACTIVE"
            } else {
                "Ended"
            };
            let can_manage = ctx.can(Permission::WorkflowManage, &fw.entity_path);
            FreezeRowView {
                id: fw.id,
                name: fw.name,
                reason: fw.reason,
                entity_path: fw.entity_path.as_str().to_string(),
                window: format!(
                    "{} -> {}",
                    fw.starts_at.format("%Y-%m-%d %H:%M"),
                    fw.ends_at.format("%Y-%m-%d %H:%M UTC")
                ),
                enforcement: fw.enforcement.as_str().to_uppercase(),
                status,
                can_manage,
            }
        })
        .collect();

    let entities: Vec<Entity> = state
        .db
        .list_entities()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| {
            ctx.can(Permission::ProjectManage, &e.path)
                || ctx.can(Permission::WorkflowManage, &e.path)
        })
        .collect();

    let tpl = ProjectsPageTemplate {
        nav: NavCaps::from_ctx(&ctx),
        projects,
        freezes,
        entities,
        message: resolve_wf_notice(&q.msg).to_string(),
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateProjectForm {
    pub entity_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub budget: f64,
}

pub async fn create_project_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateProjectForm>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    match state
        .workflows
        .create_project(
            &ctx,
            CreateProjectInput {
                entity_id: form.entity_id,
                name: form.name,
                description: form.description,
                stage: ProjectStage::Proposal,
                budget: form.budget,
            },
        )
        .await
    {
        Ok(_) => Redirect::to("/projects?msg=Project+created").into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}

pub async fn advance_project_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    match state.workflows.request_project_stage_gate(&ctx, id).await {
        Ok(_) => Redirect::to("/projects?msg=Stage-gate+workflow+launched").into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateFreezeForm {
    pub entity_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub starts_at: String,
    #[serde(default)]
    pub ends_at: String,
    #[serde(default = "default_freeze_hours")]
    pub duration_hours: i64,
    #[serde(default)]
    pub enforcement: String,
}

fn default_freeze_hours() -> i64 {
    48
}

fn parse_optional_utc_datetime(raw: &str) -> Result<Option<DateTime<Utc>>, Response> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    for fmt in ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Ok(Some(ndt.and_utc()));
        }
    }
    Err((
        StatusCode::BAD_REQUEST,
        "invalid datetime format; expected YYYY-MM-DDTHH:MM (UTC) or RFC3339",
    )
        .into_response())
}

pub async fn create_freeze_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateFreezeForm>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    let now = Utc::now();
    let starts_at = match parse_optional_utc_datetime(&form.starts_at) {
        Ok(Some(dt)) => dt,
        Ok(None) => now,
        Err(resp) => return resp,
    };
    let ends_at = match parse_optional_utc_datetime(&form.ends_at) {
        Ok(Some(dt)) => dt,
        Ok(None) => starts_at + Duration::hours(form.duration_hours.clamp(1, 720)),
        Err(resp) => return resp,
    };
    let enforcement =
        FreezeEnforcement::parse(&form.enforcement).unwrap_or(FreezeEnforcement::Block);
    match state
        .workflows
        .create_freeze_window(
            &ctx,
            CreateFreezeWindowInput {
                entity_id: form.entity_id,
                name: form.name,
                reason: form.reason,
                starts_at,
                ends_at,
                enforcement,
            },
        )
        .await
    {
        Ok(_) => Redirect::to("/projects?msg=Freeze+window+created").into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}

pub async fn cancel_freeze_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(resp) = require_workflows_ui_enabled(&state) {
        return resp;
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return Redirect::to("/login").into_response();
    };
    match state.workflows.cancel_freeze_window(&ctx, id).await {
        Ok(()) => Redirect::to("/projects?msg=Freeze+window+cancelled").into_response(),
        Err(err) => (wf_error_status(&err), err.to_string()).into_response(),
    }
}
