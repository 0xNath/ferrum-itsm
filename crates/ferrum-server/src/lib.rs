#![forbid(unsafe_code)]

pub mod attachments;
pub mod backup;
pub mod cmdb;
pub mod entities;
pub mod iam;
pub mod kb_ai;
pub mod mail;
pub mod middleware;
pub mod oidc;
pub mod routes;
pub mod seed;
pub mod state;
pub mod vault_siem;
pub mod workflows;
pub mod ws;

use axum::extract::DefaultBodyLimit;
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware as axum_mw;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::json;
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

const NOT_FOUND_HTML: &str = "<!doctype html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>404 Not Found — Ferrum ITSM</title>\
<link rel=\"stylesheet\" href=\"/static/css/app.css\">\
</head>\
<body>\
<main class=\"container\">\
<section class=\"card error-card\">\
<h1>404 — Page Not Found</h1>\
<p class=\"muted\">The requested resource could not be found.</p>\
<div class=\"toolbar\">\
<a class=\"btn btn-primary\" href=\"/\">Go Home</a>\
<a class=\"btn btn-secondary\" href=\"/login\">Sign In</a>\
</div>\
</section>\
</main>\
</body>\
</html>";

async fn fallback_not_found(uri: Uri, headers: HeaderMap) -> Response {
    let wants_json = uri.path().starts_with("/api/")
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"));
    if wants_json {
        (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response()
    } else {
        (StatusCode::NOT_FOUND, Html(NOT_FOUND_HTML)).into_response()
    }
}

pub fn build_router(state: AppState) -> Router {
    let max_body_bytes = state
        .config
        .storage
        .max_upload_bytes
        .saturating_add(1024 * 1024);

    let compress_dynamic = state.config.server.compression;

    let static_router = Router::new()
        .route("/static/css/app.css", get(routes::static_css))
        .route("/static/js/app.js", get(routes::static_js))
        .route(
            "/static/js/workflow-designer.js",
            get(workflows::static_workflow_designer_js),
        )
        .layer(CompressionLayer::new());

    let router = Router::new()
        // Static assets (embedded, zero CDN, always gzip/br compressed)
        .merge(static_router)
        // Operational
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .route("/metrics", get(routes::metrics))
        // SSR UI
        .route("/", get(routes::index_redirect))
        .route("/login", get(routes::login_page).post(routes::login_submit))
        .route("/logout", post(routes::logout_submit))
        // OIDC Authorization Code + PKCE
        .route("/auth/oidc/login", get(oidc::oidc_login))
        .route("/auth/oidc/callback", get(oidc::oidc_callback))
        // Self-service portal
        .route(
            "/portal",
            get(routes::portal_page).post(routes::portal_create),
        )
        .route("/portal/cards", get(routes::portal_cards))
        .route("/portal/tickets/{id}", get(routes::portal_ticket_page))
        .route("/portal/tickets/{id}/reply", post(routes::portal_reply))
        .route(
            "/portal/tickets/{id}/attachments",
            post(attachments::upload_portal_attachment),
        )
        // Technician console
        .route(
            "/tickets",
            get(routes::tickets_page).post(routes::tickets_create_form),
        )
        .route("/tickets/rows", get(routes::tickets_rows))
        .route("/tickets/{id}", get(routes::ticket_detail_page))
        .route("/tickets/{id}/status", post(routes::ticket_status_form))
        .route("/tickets/{id}/assign", post(routes::ticket_assign_form))
        .route("/tickets/{id}/details", post(routes::ticket_details_form))
        .route(
            "/tickets/{id}/followups",
            post(routes::ticket_followup_form),
        )
        .route(
            "/tickets/{id}/attachments",
            post(attachments::upload_ticket_attachment),
        )
        .route("/tickets/{id}/cis", post(cmdb::ticket_link_ci_form))
        .route(
            "/tickets/{id}/cis/{ci_id}/unlink",
            post(cmdb::ticket_unlink_ci_form),
        )
        .route("/attachments/{id}", get(attachments::download_attachment))
        // CMDB SSR UI
        .route(
            "/cmdb",
            get(cmdb::cmdb_explorer_page).post(cmdb::cmdb_create_ci_form),
        )
        .route("/cmdb/{id}", get(cmdb::cmdb_detail_page))
        .route("/cmdb/{id}/update", post(cmdb::cmdb_update_ci_form))
        .route(
            "/cmdb/{id}/relations",
            post(cmdb::cmdb_create_relation_form),
        )
        .route(
            "/cmdb/{ci_id}/relations/{rel_id}/delete",
            post(cmdb::cmdb_delete_relation_form),
        )
        .route(
            "/cmdb/drift/{id}/reconcile",
            post(cmdb::cmdb_drift_reconcile_form),
        )
        .route("/admin/audit", get(routes::audit_page))
        .route(
            "/admin/entities",
            get(entities::entities_page).post(entities::entities_create_form),
        )
        .route(
            "/admin/entities/{id}/rename",
            post(entities::entities_rename_form),
        )
        .route(
            "/admin/users",
            get(iam::users_page).post(iam::users_create_form),
        )
        .route("/admin/users/{id}/update", post(iam::users_update_form))
        .route(
            "/admin/users/{id}/password",
            post(iam::users_reset_password_form),
        )
        .route("/admin/roles", get(iam::roles_page))
        .route("/admin/roles/assign", post(iam::roles_assign_form))
        .route(
            "/admin/roles/assignments/{id}/revoke",
            post(iam::roles_revoke_form),
        )
        .route("/admin/finops", get(kb_ai::finops_page))
        .route(
            "/admin/finops/policies",
            post(kb_ai::finops_upsert_policy_form),
        )
        .route("/admin/siem", get(vault_siem::siem_page))
        .route(
            "/admin/siem/legal-hold",
            post(vault_siem::siem_legal_hold_form),
        )
        // Ephemeral Vault & 2-Person Break-Glass SSR UI
        .route(
            "/vault",
            get(vault_siem::vault_page).post(vault_siem::vault_create_form),
        )
        .route("/vault/{id}/approve", post(vault_siem::vault_approve_form))
        .route("/vault/{id}/reveal", post(vault_siem::vault_reveal_form))
        // Knowledge Base SSR UI
        .route("/kb", get(kb_ai::kb_page).post(kb_ai::kb_create_form))
        .route("/kb/{id}", post(kb_ai::kb_edit_form))
        // Workflows, Dynamic Forms & Projects SSR UI
        .route("/workflows", get(workflows::workflows_page))
        .route(
            "/approvals/{id}/decide",
            post(workflows::decide_approval_form),
        )
        .route("/forms", get(workflows::forms_page))
        .route("/forms/{slug}/submit", post(workflows::submit_form_ui))
        .route(
            "/projects",
            get(workflows::projects_page).post(workflows::create_project_ui),
        )
        .route(
            "/projects/{id}/advance",
            post(workflows::advance_project_ui),
        )
        .route("/freeze-windows", post(workflows::create_freeze_ui))
        .route(
            "/freeze-windows/{id}/cancel",
            post(workflows::cancel_freeze_ui),
        )
        // REST JSON API
        .route("/api/v1/auth/login", post(routes::api_login))
        .route("/api/v1/mail/ingest", post(mail::api_mail_ingest))
        .route(
            "/api/v1/tickets",
            get(routes::api_list_tickets).post(routes::api_create_ticket),
        )
        .route(
            "/api/v1/tickets/{id}",
            get(routes::api_get_ticket).patch(routes::api_patch_ticket),
        )
        .route(
            "/api/v1/tickets/{id}/followups",
            get(routes::api_list_followups).post(routes::api_create_followup),
        )
        .route("/api/v1/tickets/{id}/cis", post(cmdb::api_link_ticket_ci))
        .route(
            "/api/v1/tickets/{id}/cis/{ci_id}",
            axum::routing::delete(cmdb::api_unlink_ticket_ci),
        )
        // CMDB REST JSON API
        .route(
            "/api/v1/cmdb/cis",
            get(cmdb::api_list_cis).post(cmdb::api_create_ci),
        )
        .route(
            "/api/v1/cmdb/cis/{id}",
            get(cmdb::api_get_ci).patch(cmdb::api_patch_ci),
        )
        .route("/api/v1/cmdb/relations", post(cmdb::api_create_relation))
        .route(
            "/api/v1/cmdb/relations/{id}",
            delete(cmdb::api_delete_relation),
        )
        .route("/api/v1/cmdb/cis/{id}/impact", get(cmdb::api_ci_impact))
        .route("/api/v1/cmdb/ingest", post(cmdb::api_cmdb_ingest))
        .route("/api/v1/cmdb/drift", get(cmdb::api_list_drift))
        .route(
            "/api/v1/cmdb/drift/{id}/reconcile",
            post(cmdb::api_reconcile_drift),
        )
        .route(
            "/api/v1/entities",
            get(routes::api_list_entities).post(entities::api_create_entity),
        )
        .route("/api/v1/entities/{id}", patch(entities::api_rename_entity))
        .route(
            "/api/v1/users",
            get(iam::api_list_users).post(iam::api_create_user),
        )
        .route("/api/v1/users/{id}", patch(iam::api_patch_user))
        .route("/api/v1/roles", get(iam::api_list_roles))
        .route(
            "/api/v1/roles/assignments",
            get(iam::api_list_role_assignments).post(iam::api_assign_role),
        )
        .route(
            "/api/v1/roles/assignments/{id}",
            delete(iam::api_revoke_role_assignment),
        )
        .route("/api/v1/audit/verify", get(routes::api_verify_audit))
        // Workflows, Forms, Projects & Freeze Windows REST JSON API
        .route(
            "/api/v1/workflows",
            get(workflows::api_list_workflows).post(workflows::api_create_workflow),
        )
        .route(
            "/api/v1/workflows/{id}/simulate",
            post(workflows::api_simulate_workflow),
        )
        .route(
            "/api/v1/workflows/{id}/start",
            post(workflows::api_start_workflow),
        )
        .route(
            "/api/v1/approvals/{id}/decide",
            post(workflows::api_decide_approval),
        )
        .route(
            "/api/v1/forms",
            get(workflows::api_list_forms).post(workflows::api_create_form),
        )
        .route(
            "/api/v1/forms/{slug}/submit",
            post(workflows::api_submit_form),
        )
        .route(
            "/api/v1/projects",
            get(workflows::api_list_projects).post(workflows::api_create_project),
        )
        .route(
            "/api/v1/freeze-windows",
            get(workflows::api_list_freeze_windows).post(workflows::api_create_freeze_window),
        )
        .route(
            "/api/v1/freeze-windows/{id}",
            delete(workflows::api_cancel_freeze_window),
        )
        // Knowledge Base & Sovereign AI REST + SSE API
        .route(
            "/api/v1/kb",
            get(kb_ai::api_list_kb).post(kb_ai::api_create_kb),
        )
        .route("/api/v1/kb/deflect", get(kb_ai::api_deflect_kb))
        .route(
            "/api/v1/kb/{id}",
            get(kb_ai::api_get_kb).patch(kb_ai::api_patch_kb),
        )
        .route("/api/v1/ai/copilot", post(kb_ai::api_ai_copilot))
        .route(
            "/api/v1/ai/copilot/stream",
            post(kb_ai::api_ai_copilot_stream),
        )
        .route(
            "/api/v1/ai/workflows/generate",
            post(kb_ai::api_ai_generate_workflow),
        )
        .route("/api/v1/ai/finops", get(kb_ai::api_ai_finops))
        .route("/api/v1/ai/finops.csv", get(kb_ai::api_ai_finops_csv))
        .route("/api/v1/ai/policies", put(kb_ai::api_upsert_ai_policy))
        // Ephemeral Vault & SIEM Compliance REST API
        .route(
            "/api/v1/vault/secrets",
            get(vault_siem::api_list_vault_secrets).post(vault_siem::api_create_vault_secret),
        )
        .route(
            "/api/v1/vault/secrets/{id}/approve",
            post(vault_siem::api_approve_vault_secret),
        )
        .route(
            "/api/v1/vault/secrets/{id}/reveal",
            post(vault_siem::api_reveal_vault_secret),
        )
        .route("/api/v1/siem/export", get(vault_siem::api_siem_export))
        .route(
            "/api/v1/siem/legal-hold",
            post(vault_siem::api_siem_legal_hold),
        )
        // Live WebSocket
        .route("/ws", get(ws::ws_handler))
        .fallback(fallback_not_found)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(axum_mw::from_fn(middleware::csrf_guard))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::security_headers,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    if compress_dynamic {
        router.layer(CompressionLayer::new())
    } else {
        router
    }
}
