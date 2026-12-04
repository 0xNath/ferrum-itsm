#![forbid(unsafe_code)]

pub mod attachments;
pub mod cmdb;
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

use axum::Router;
use axum::middleware as axum_mw;
use axum::routing::{get, post};
use tower_http::trace::TraceLayer;

use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Static assets (embedded, zero CDN)
        .route("/static/css/app.css", get(routes::static_css))
        .route("/static/js/app.js", get(routes::static_js))
        .route(
            "/static/js/workflow-designer.js",
            get(workflows::static_workflow_designer_js),
        )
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
        .route(
            "/tickets/{id}/followups",
            post(routes::ticket_followup_form),
        )
        .route(
            "/tickets/{id}/attachments",
            post(attachments::upload_ticket_attachment),
        )
        .route("/tickets/{id}/cis", post(cmdb::ticket_link_ci_form))
        .route("/attachments/{id}", get(attachments::download_attachment))
        // CMDB SSR UI
        .route("/cmdb", get(cmdb::cmdb_explorer_page))
        .route("/cmdb/{id}", get(cmdb::cmdb_detail_page))
        .route(
            "/cmdb/drift/{id}/reconcile",
            post(cmdb::cmdb_drift_reconcile_form),
        )
        .route("/admin/audit", get(routes::audit_page))
        .route("/admin/finops", get(kb_ai::finops_page))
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
        .route("/api/v1/cmdb/cis/{id}/impact", get(cmdb::api_ci_impact))
        .route("/api/v1/cmdb/ingest", post(cmdb::api_cmdb_ingest))
        .route("/api/v1/cmdb/drift", get(cmdb::api_list_drift))
        .route(
            "/api/v1/cmdb/drift/{id}/reconcile",
            post(cmdb::api_reconcile_drift),
        )
        .route("/api/v1/entities", get(routes::api_list_entities))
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
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::security_headers,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
