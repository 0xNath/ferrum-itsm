#![forbid(unsafe_code)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use ferrum_core::{AppConfig, HashChain};
use ferrum_db::{AuditRepo, CmdbRepo, Database, TicketRepo};
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn setup_demo_app() -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = true;
    cfg.modules.knowledge_base = true;
    cfg.modules.sovereign_ai = true;
    cfg.modules.vault = true;
    cfg.modules.siem = true;
    let db = Database::connect(&cfg.database.url, 1).await.unwrap();
    let state = AppState::new(cfg, db);
    seed_demo(&state).await.unwrap();
    let app = build_router(state.clone());
    (app, state)
}

async fn login_cookie(app: &axum::Router, username: &str, password: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": username, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn requester_pages_never_leak_admin_nav_or_change_forms() {
    let (app, state) = setup_demo_app().await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;

    for path in ["/portal", "/kb", "/forms"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::COOKIE, &req_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path} must return 200");
        let html = body_text(resp).await;
        assert!(html.contains("/portal"));
        assert!(html.contains("/forms"));
        assert!(html.contains("/kb"));
        for forbidden_nav in [
            "href=\"/vault\"",
            "href=\"/admin/siem\"",
            "href=\"/admin/finops\"",
            "href=\"/admin/audit\"",
            "href=\"/admin/entities\"",
            "href=\"/admin/users\"",
            "href=\"/admin/roles\"",
            "href=\"/cmdb\"",
            "href=\"/workflows\"",
        ] {
            assert!(
                !html.contains(forbidden_nav),
                "{path} leaked privileged nav link {forbidden_nav} to requester"
            );
        }
        if path == "/forms" {
            assert!(
                html.contains("Workstation") && html.contains("Hardware Request"),
                "/forms must include Hardware Request form for requesters"
            );
            assert!(
                !html.contains("Production Change Request (CAB)"),
                "/forms must hide infrastructure Change (CAB) forms from regular requesters"
            );
        }
    }

    // Submitting a form as requester includes direct View Request link on /forms redirect target.
    let submit = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/forms/hardware-request/submit")
                .header(header::COOKIE, &req_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "item=Dell+UltraSharp+32+4K&amount=650&justification=Workstation&urgent=false",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::SEE_OTHER);
    let loc = submit
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.contains("Form+submitted"));
    assert!(loc.contains("ticket_id="));

    let after = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&loc)
                .header(header::COOKIE, &req_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);
    let after_html = body_text(after).await;
    assert!(after_html.contains("View Request #"));
    assert!(after_html.contains("/portal/tickets/"));

    // Portal ticket detail includes Priority, Assignee, SLA target, and employee nav without nanoseconds.
    let ticket = state
        .db
        .list_tickets()
        .await
        .unwrap()
        .into_iter()
        .max_by_key(|t| t.created_at)
        .unwrap();
    let detail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/portal/tickets/{}", ticket.id))
                .header(header::COOKIE, &req_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    let detail_html = body_text(detail).await;
    assert!(detail_html.contains("Priority:"));
    assert!(detail_html.contains("Waiting for IT triage"));
    assert!(detail_html.contains("Target resolution:"));
    assert!(detail_html.contains("href=\"/kb\""));
    assert!(detail_html.contains("href=\"/forms\""));
}

#[tokio::test]
async fn technician_can_assign_edit_details_unlink_ci_and_see_workbench() {
    let (app, state) = setup_demo_app().await;
    let tech_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;

    // 1. /tickets renders queue-first with modal Create Ticket dialog and Assignee column.
    let queue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tickets")
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(queue_resp.status(), StatusCode::OK);
    let queue_html = body_text(queue_resp).await;
    assert!(queue_html.contains("id=\"open-create-ticket-btn\""));
    assert!(queue_html.contains("id=\"create-ticket-dialog\""));
    assert!(queue_html.contains("<th>Assignee</th>"));

    let ticket = state
        .db
        .list_tickets()
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.entity_path == "/root/corp/fr/")
        .unwrap();

    // 2. Assign to self via SSR POST /tickets/{id}/assign (`assignee_id=me`).
    let assign_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/tickets/{}/assign", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("assignee_id=me"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(assign_resp.status(), StatusCode::SEE_OTHER);

    // Ticket now appears in ?view=mine and displays Claire (FR Tech) in Assignee column.
    let mine_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tickets/rows?view=mine")
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mine_resp.status(), StatusCode::OK);
    let mine_html = body_text(mine_resp).await;
    assert!(mine_html.contains(&ticket.title));
    assert!(mine_html.contains("Claire (FR Tech)"));

    // 3. Edit details via SSR POST /tickets/{id}/details -> recomputes priority & SecretGuard scrubs.
    let details_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/tickets/{}/details", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "kind=Incident&impact=High&urgency=High&title=Major+VPN+outage&description=Escalated+for+Paris+gateway",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(details_resp.status(), StatusCode::SEE_OTHER);

    let updated = state.db.get_ticket(ticket.id).await.unwrap().unwrap();
    assert_eq!(updated.title, "Major VPN outage");
    assert_eq!(updated.priority, "Critical");

    // 4. REST PATCH unassign and REST + SSR CI link/unlink work cleanly.
    let unassign_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/tickets/{}", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "unassign": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unassign_resp.status(), StatusCode::OK);
    let unassign_json: Value = serde_json::from_str(&body_text(unassign_resp).await).unwrap();
    assert!(unassign_json["assignee_id"].is_null());

    // Link then unlink CI via SSR and REST API (seeded ticket already links other CIs).
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let ci_id = state
        .db
        .list_cis()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.entity_path == "/root/corp/fr/")
        .unwrap()
        .id;
    let link_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/tickets/{}/cis", ticket.id))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("ci_id={ci_id}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(link_resp.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .db
            .list_cis_for_ticket(ticket.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == ci_id)
    );

    let unlink_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/tickets/{}/cis/{ci_id}/unlink", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        unlink_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("/tickets/{}", ticket.id).as_str())
    );
    assert!(
        !state
            .db
            .list_cis_for_ticket(ticket.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == ci_id)
    );

    let api_link_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/tickets/{}/cis", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "ci_id": ci_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_link_resp.status(), StatusCode::OK);
    assert!(
        state
            .db
            .list_cis_for_ticket(ticket.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == ci_id)
    );

    let api_unlink_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/tickets/{}/cis/{ci_id}", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_unlink_resp.status(), StatusCode::OK);
    assert!(
        !state
            .db
            .list_cis_for_ticket(ticket.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == ci_id)
    );

    // 5. Detail page uses 2-column workbench and includes Copilot insert button.
    let detail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tickets/{}", ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_html = body_text(detail_resp).await;
    assert!(detail_html.contains("class=\"ticket-workbench\""));
    assert!(detail_html.contains("id=\"ai-copilot-insert-btn\""));

    // Audit chain intact and captures ticket.update + cmdb.ticket_ci_unlinked.
    let audit = state.db.list_audit_entries().await.unwrap();
    HashChain::verify(&audit).unwrap();
    assert!(audit.iter().any(|e| e.action == "ticket.update"));
    assert!(audit.iter().any(|e| e.action == "cmdb.ticket_ci_unlinked"));
}
