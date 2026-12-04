#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use askama::Template;
use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::{DateTime, Duration, Utc};
use ferrum_core::{Entity, ModuleId, Permission};
use ferrum_db::EntityRepo;
use ferrum_tickets::{CreateTicketInput, Impact, TicketKind, Urgency};
use ferrum_workflows::{
    ApprovalDecisionKind, CreateFormInput, CreateFreezeWindowInput, CreateProjectInput,
    CreateWorkflowInput, FormQuestion, FreezeEnforcement, ProjectStage, QuestionKind, TargetKind,
    WorkflowEdge, WorkflowError, WorkflowNode,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::state::AppState;

const WORKFLOW_DESIGNER_JS: &str = include_str!("../static/js/workflow-designer.js");

pub async fn static_workflow_designer_js() -> Response {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        WORKFLOW_DESIGNER_JS,
    )
        .into_response()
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

fn wf_error_response(err: WorkflowError) -> Response {
    let status = match &err {
        WorkflowError::Authz(_) => StatusCode::FORBIDDEN,
        WorkflowError::NotFound(_) => StatusCode::NOT_FOUND,
        WorkflowError::Dag(_)
        | WorkflowError::Expr(_)
        | WorkflowError::Form(_)
        | WorkflowError::Invalid(_) => StatusCode::BAD_REQUEST,
        WorkflowError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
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
    match state
        .workflows
        .start_instance(
            &ctx,
            id,
            body.entity_id,
            body.target_type,
            body.target_id,
            body.context,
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

    let summary_title = body
        .answers
        .get("title")
        .or_else(|| body.answers.get("item"))
        .and_then(Value::as_str)
        .map(|s| format!("{}: {}", form.name, s))
        .unwrap_or_else(|| format!("Form submission: {}", form.name));
    let description = serde_json::to_string_pretty(&body.answers).unwrap_or_default();

    let ticket_kind = match form.target_kind {
        TargetKind::Change => TicketKind::Change,
        _ => TicketKind::Request,
    };

    let created_ticket = state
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
        .await;

    let ticket_id_str = match &created_ticket {
        Ok(t) => t.id.to_string(),
        Err(_) => Uuid::new_v4().to_string(),
    };

    match state
        .workflows
        .submit_form(&ctx, &slug, &body.answers, ticket_id_str)
        .await
    {
        Ok(outcome) => (
            StatusCode::CREATED,
            Json(json!({
                "form_slug": outcome.form_slug,
                "answers": outcome.normalized_answers,
                "ticket_id": created_ticket.ok().map(|t| t.id),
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
}

#[derive(Template)]
#[template(path = "workflows.html")]
struct WorkflowsPageTemplate {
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
            }
        })
        .collect();

    let tpl = WorkflowsPageTemplate {
        total_workflows: workflows.len(),
        workflows,
        workflows_json,
        pending_approvals,
        active_instances_count: instances.len(),
        message: q.msg,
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
    match state
        .workflows
        .decide_approval(&ctx, id, kind, form.comment)
        .await
    {
        Ok(_) => Redirect::to("/workflows?msg=Decision+recorded").into_response(),
        Err(err) => {
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            Redirect::to(&format!("/workflows?msg={encoded}")).into_response()
        }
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
    forms: Vec<FormCardView>,
    message: String,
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
    let defs = state.workflows.list_forms(&ctx).await.unwrap_or_default();
    let forms: Vec<FormCardView> = defs
        .into_iter()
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

    let tpl = FormsPageTemplate {
        forms,
        message: q.msg,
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
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            return Redirect::to(&format!("/forms?msg={encoded}")).into_response();
        }
    };

    let mut answers = Map::new();
    for (k, v) in raw_fields {
        answers.insert(k, Value::String(v));
    }

    let summary_title = answers
        .get("title")
        .or_else(|| answers.get("item"))
        .and_then(Value::as_str)
        .map(|s| format!("{}: {}", form.name, s))
        .unwrap_or_else(|| format!("Form submission: {}", form.name));
    let description = serde_json::to_string_pretty(&answers).unwrap_or_default();
    let ticket_kind = match form.target_kind {
        TargetKind::Change => TicketKind::Change,
        _ => TicketKind::Request,
    };
    let ticket_id = state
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
        .map(|t| t.id.to_string())
        .unwrap_or_else(|_| Uuid::new_v4().to_string());

    match state
        .workflows
        .submit_form(&ctx, &slug, &answers, ticket_id)
        .await
    {
        Ok(_) => Redirect::to("/forms?msg=Form+submitted+and+workflow+started").into_response(),
        Err(err) => {
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            Redirect::to(&format!("/forms?msg={encoded}")).into_response()
        }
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
    can_advance: bool,
}

struct FreezeRowView {
    name: String,
    reason: String,
    entity_path: String,
    window: String,
    enforcement: String,
    active: bool,
}

#[derive(Template)]
#[template(path = "projects.html")]
struct ProjectsPageTemplate {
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
    let projects = state
        .workflows
        .list_projects(&ctx)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| ProjectRowView {
            id: p.id,
            name: p.name,
            description: p.description,
            stage: p.stage.as_str().to_string(),
            budget_fmt: format!("{:.0} EUR", p.budget),
            entity_path: p.entity_path.as_str().to_string(),
            has_workflow: p.linked_workflow_instance_id.is_some(),
            can_advance: p.stage.next().is_some(),
        })
        .collect();

    let freezes = state
        .workflows
        .list_freeze_windows(&ctx)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|fw| {
            let active = now >= fw.starts_at && now <= fw.ends_at;
            FreezeRowView {
                name: fw.name,
                reason: fw.reason,
                entity_path: fw.entity_path.as_str().to_string(),
                window: format!(
                    "{} -> {}",
                    fw.starts_at.format("%Y-%m-%d %H:%M"),
                    fw.ends_at.format("%Y-%m-%d %H:%M UTC")
                ),
                enforcement: fw.enforcement.as_str().to_uppercase(),
                active,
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
        projects,
        freezes,
        entities,
        message: q.msg,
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
        Err(err) => {
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            Redirect::to(&format!("/projects?msg={encoded}")).into_response()
        }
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
        Err(err) => {
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            Redirect::to(&format!("/projects?msg={encoded}")).into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct CreateFreezeForm {
    pub entity_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default = "default_freeze_hours")]
    pub duration_hours: i64,
    #[serde(default)]
    pub enforcement: String,
}

fn default_freeze_hours() -> i64 {
    48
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
                starts_at: now,
                ends_at: now + Duration::hours(form.duration_hours.clamp(1, 720)),
                enforcement,
            },
        )
        .await
    {
        Ok(_) => Redirect::to("/projects?msg=Freeze+window+created").into_response(),
        Err(err) => {
            let encoded = url::form_urlencoded::byte_serialize(err.to_string().as_bytes())
                .collect::<String>();
            Redirect::to(&format!("/projects?msg={encoded}")).into_response()
        }
    }
}
