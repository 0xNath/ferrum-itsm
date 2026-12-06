#![forbid(unsafe_code)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use ferrum_core::AppConfig;
use ferrum_db::{Database, TicketRepo, UserRepo};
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
async fn form_submissions_create_human_readable_ticket_descriptions_and_hide_internal_paths() {
    let (app, state) = setup_demo_app().await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;

    // 1. Portal navbar shows display name; Forms & KB hide internal entity paths/slugs from requesters.
    let portal_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/portal")
                .header(header::COOKIE, &req_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(portal_resp.status(), StatusCode::OK);
    let portal_html = body_text(portal_resp).await;
    assert!(portal_html.contains("Luc (FR Requester)"));

    let forms_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/forms")
                .header(header::COOKIE, &req_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forms_resp.status(), StatusCode::OK);
    let forms_html = body_text(forms_resp).await;
    assert!(forms_html.contains("USB-C Dock / Ethernet Adapter"));
    assert!(!forms_html.contains("/root/corp/fr/"));

    let kb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/kb")
                .header(header::COOKIE, &req_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(kb_resp.status(), StatusCode::OK);
    let kb_html = body_text(kb_resp).await;
    assert!(!kb_html.contains("/root/corp/fr/"));
    assert!(!kb_html.contains("slug:"));

    // 2. Submit hardware-request via SSR UI and verify readable ticket description.
    let form_body = "item=ThinkPad+X1+Carbon+Gen+12&amount=1200&justification=USB-C+dock+and+laptop+for+onboarding&urgent=false";
    let submit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/forms/hardware-request/submit")
                .header(header::COOKIE, &req_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::SEE_OTHER);
    let loc = submit_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let ticket_id_str = loc
        .split("ticket_id=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let ticket_id = uuid::Uuid::parse_str(ticket_id_str).unwrap();
    let ticket = state.db.get_ticket(ticket_id).await.unwrap().unwrap();
    assert!(
        ticket
            .description
            .contains("Equipment Model: ThinkPad X1 Carbon Gen 12")
    );
    assert!(ticket.description.contains("Estimated Cost (EUR): 1200"));
    assert!(
        ticket
            .description
            .contains("Business Justification: USB-C dock and laptop for onboarding")
    );
    assert!(
        ticket
            .description
            .contains("Expedited Shipping Required: No")
    );
    assert!(
        ticket
            .description
            .contains("Workflow: Automated approval routing initiated.")
    );
    assert!(!ticket.description.contains("{\"amount\""));
}

#[tokio::test]
async fn rbac_navbar_copilot_initial_state_projects_gate_guard_and_roles_self_guard() {
    let (app, state) = setup_demo_app().await;
    let tech_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;

    // 1. Tech sees permitted Ops & Vault nav items, but NOT Administration / SIEM / FinOps.
    let tech_queue_resp = app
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
    assert_eq!(tech_queue_resp.status(), StatusCode::OK);
    let tech_queue_html = body_text(tech_queue_resp).await;
    assert!(tech_queue_html.contains("CMDB Explorer"));
    assert!(tech_queue_html.contains("Ephemeral Vault"));
    assert!(!tech_queue_html.contains("/admin/users"));
    assert!(!tech_queue_html.contains("/admin/roles"));
    assert!(!tech_queue_html.contains("/admin/entities"));
    assert!(!tech_queue_html.contains("/admin/audit"));
    assert!(!tech_queue_html.contains("/admin/siem"));
    assert!(!tech_queue_html.contains("/admin/finops"));
    assert!(!tech_queue_html.contains(">Administration<"));

    // Admin sees full Administration / SIEM / FinOps nav.
    let admin_queue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tickets")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_queue_resp.status(), StatusCode::OK);
    let admin_queue_html = body_text(admin_queue_resp).await;
    assert!(admin_queue_html.contains("/admin/users"));
    assert!(admin_queue_html.contains("/admin/roles"));
    assert!(admin_queue_html.contains("/admin/siem"));
    assert!(admin_queue_html.contains("/admin/finops"));
    assert!(admin_queue_html.contains("Administration"));

    // 2. Copilot initial button state has no false btn-primary highlight.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/tickets")
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let tickets: Vec<Value> = serde_json::from_str(&body_text(list_resp).await).unwrap();
    let ticket_id = tickets[0]["id"].as_str().unwrap();

    let detail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tickets/{ticket_id}"))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_html = body_text(detail_resp).await;
    assert!(detail_html.contains(
        r#"<button class="btn btn-secondary btn-sm" type="button" data-ai-action="summarize_ticket" aria-pressed="false">Summarize</button>"#
    ));

    // 3. Projects page disables Request Next Gate when a stage-gate approval is pending.
    let projects_list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/projects")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projects: Vec<Value> = serde_json::from_str(&body_text(projects_list_resp).await).unwrap();
    let project_id = projects[0]["id"].as_str().unwrap();

    let adv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/projects/{project_id}/advance"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adv_resp.status(), StatusCode::SEE_OTHER);

    let proj_page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/projects")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proj_page_resp.status(), StatusCode::OK);
    let proj_html = body_text(proj_page_resp).await;
    assert!(proj_html.contains("Gate Pending"));
    assert!(proj_html.contains("/workflows#approvals"));
    assert!(!proj_html.contains(&format!("/projects/{project_id}/advance")));

    // 4. Roles page masks self-admin Revoke with disabled "Current session" button while leaving peer grants revocable.
    let admin_user = state
        .db
        .get_user_by_username("admin")
        .await
        .unwrap()
        .unwrap();
    let roles_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/roles")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(roles_resp.status(), StatusCode::OK);
    let roles_html = body_text(roles_resp).await;
    assert!(roles_html.contains("Current session"));
    let all_assignments = state.db.list_all_role_assignments().await.unwrap();
    let admin_grants: Vec<_> = all_assignments
        .into_iter()
        .filter(|a| a.user_id == admin_user.id)
        .collect();
    assert!(!admin_grants.is_empty());
    assert!(!roles_html.contains(&format!(
        "/admin/roles/assignments/{}/revoke",
        admin_grants[0].id
    )));
    assert!(roles_html.contains(">Revoke<"));

    // 5. Ticket queue links use block-level `.ticket-link` class for both #number and title.
    assert!(tech_queue_html.contains(r#"class="ticket-link" href="/tickets/"#));

    // Have tech-fr submit an above-threshold hardware request so admin (distinct user) can approve it cleanly.
    let wf_form_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/forms/hardware-request/submit")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "item=ThinkPad+X1+Carbon+Gen+12&amount=1800&justification=Approval+comment+test&urgent=false",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wf_form_resp.status(), StatusCode::SEE_OTHER);

    // 6. Workflows Pending Approvals renders inline comment input and accepts custom decision notes,
    //    while `production_change_cab` provides >= 48px clearance between `split_cab` and `cab_approval`.
    let wf_page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/workflows")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wf_page_resp.status(), StatusCode::OK);
    let wf_html = body_text(wf_page_resp).await;
    assert!(wf_html.contains(r#"class="form-control form-control-sm" type="text" name="comment""#));

    let wf_api_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/workflows")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wf_api_resp.status(), StatusCode::OK);
    let wf_defs: Vec<Value> = serde_json::from_str(&body_text(wf_api_resp).await).unwrap();
    let cab = wf_defs
        .iter()
        .find(|w| w["slug"] == "production_change_cab")
        .unwrap();
    let cab_nodes = cab["nodes"].as_array().unwrap();
    let split_x = cab_nodes.iter().find(|n| n["id"] == "split_cab").unwrap()["x"]
        .as_f64()
        .unwrap();
    let cab_approval_x = cab_nodes
        .iter()
        .find(|n| n["id"] == "cab_approval")
        .unwrap()["x"]
        .as_f64()
        .unwrap();
    assert!(cab_approval_x - (split_x + 148.0) >= 48.0);

    let approval_id = wf_html
        .split("id=\"approvals\"")
        .nth(1)
        .unwrap()
        .split("it_purchase_tiered")
        .nth(1)
        .unwrap()
        .split("action=\"/approvals/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();

    let decide_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/approvals/{approval_id}/decide"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "decision=approve&comment=Security+signoff+verified",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decide_resp.status(), StatusCode::SEE_OTHER);

    // 7. Audit Trail truncates long target IDs via `.audit-target-cell` with full `title=` attribute.
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/audit")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_html = body_text(audit_resp).await;
    assert!(audit_html.contains(r#"class="mono audit-target-cell" title=""#));
}
