#![forbid(unsafe_code)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use ferrum_core::AppConfig;
use ferrum_db::{AttachmentRepo, CmdbRepo, Database, EntityRepo, TicketRepo};
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn setup_demo_app(sg_policy: &str) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = true;
    cfg.modules.knowledge_base = true;
    cfg.modules.sovereign_ai = true;
    cfg.modules.vault = true;
    cfg.modules.siem = true;
    cfg.secret_guard.policy = sg_policy.into();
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

fn multipart_portal_body(
    boundary: &str,
    entity_id: &str,
    title: &str,
    description: &str,
    filename: &str,
    file_content: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, value) in [
        ("entity_id", entity_id),
        ("kind", "Incident"),
        ("urgency", "High"),
        ("title", title),
        ("description", description),
    ] {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n{file_content}\r\n--{boundary}--\r\n"
        )
        .as_bytes(),
    );
    body
}

#[tokio::test]
async fn grouped_nav_portal_multipart_stepper_kb_cmdb_wf_and_copilot_polish() {
    let (app, state) = setup_demo_app("redact").await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let tech_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;

    // 1. Grouped navigation for console users, strictly absent on requester portal/kb/forms.
    for path in ["/tickets", "/cmdb", "/kb", "/forms"] {
        let html = body_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &tech_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(
            html.contains("class=\"nav-group\""),
            "{path} must render grouped nav"
        );
        assert!(html.contains("Service Desk"));
        assert!(html.contains("Ops &amp; Changes"));
        assert!(!html.contains(">Administration<"));
    }

    for path in ["/portal", "/kb", "/forms"] {
        let html = body_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &req_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(
            !html.contains("class=\"nav-group\""),
            "{path} must keep simple nav for requester"
        );
    }

    // 2. Portal multipart ticket creation attaches screenshot/log cleanly + SecretGuard redacts text.
    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();
    let boundary = "ferrumwave3boundary";
    let mp_body = multipart_portal_body(
        boundary,
        &fr.id.to_string(),
        "Wifi drops on 4th floor",
        "Packet loss spikes when roaming between AP-4A and AP-4B.",
        "wifi-diag.txt",
        "Diagnostic log leaked token ghp_1234567890abcdef1234567890abcdef1234 here.",
    );
    let create_mp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/portal")
                .header(header::COOKIE, &req_cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_mp.status(), StatusCode::SEE_OTHER);
    let loc = create_mp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.starts_with("/portal/tickets/"));

    let created_ticket = state
        .db
        .list_tickets()
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.title == "Wifi drops on 4th floor")
        .unwrap();
    let atts = state
        .db
        .list_attachments_for_ticket(created_ticket.id)
        .await
        .unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].filename, "wifi-diag.txt");
    assert!(atts[0].redacted_count >= 1);

    // 3. Portal ticket page renders visual status stepper + downloadable scrubbed attachment.
    let portal_ticket_html = body_text(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(&loc)
                    .header(header::COOKIE, &req_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(portal_ticket_html.contains("class=\"status-stepper\""));
    assert!(portal_ticket_html.contains("aria-current=\"step\""));
    assert!(portal_ticket_html.contains("wifi-diag.txt"));

    // Transition status to InProgress and verify stepper tracks progress.
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/tickets/{}", created_ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "status": "InProgress" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let prog_html = body_text(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(&loc)
                    .header(header::COOKIE, &req_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(prog_html.contains("stepper-step is-current\" aria-current=\"step\">In Progress</li>"));

    // 4. KB progressive Markdown + Reader Dialog; CMDB visual dependency SVG; Workflows node inspector.
    let kb_html = body_text(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/kb")
                    .header(header::COOKIE, &req_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(kb_html.contains("data-md-render=\"true\""));
    assert!(kb_html.contains("id=\"kb-reader-dialog\""));

    let ci = state
        .db
        .list_cis()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.entity_path == "/root/corp/fr/")
        .unwrap();
    let cmdb_detail_html = body_text(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/cmdb/{}", ci.id))
                    .header(header::COOKIE, &tech_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(cmdb_detail_html.contains("id=\"cmdb-dep-graph\""));
    assert!(cmdb_detail_html.contains("data-graph="));

    let wf_html = body_text(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/workflows")
                    .header(header::COOKIE, &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(wf_html.contains("id=\"wf-node-inspector\""));

    // 5. Copilot enrichment: add public + private followup, verify summarize_ticket cites description,
    // and draft_reply NEVER leaks `[PRIVATE]` note text.
    let _pub_f = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/tickets/{}/followups", created_ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "body": "Public diagnostics scheduled on floor 4 switches.", "is_private": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let _priv_f = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/tickets/{}/followups", created_ticket.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "body": "SECRET_INTERNAL_NOTES_DO_NOT_LEAK_42 switch reboot needed.", "is_private": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let sum_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ai/copilot")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ticket_id": created_ticket.id,
                        "action": "summarize_ticket",
                        "prompt": ""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sum_resp.status(), StatusCode::OK);
    let sum_json: Value = serde_json::from_str(&body_text(sum_resp).await).unwrap();
    assert!(
        sum_json["output"]
            .as_str()
            .unwrap()
            .contains("AP-4A and AP-4B")
    );

    let draft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ai/copilot")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ticket_id": created_ticket.id,
                        "action": "draft_reply",
                        "prompt": ""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(draft_resp.status(), StatusCode::OK);
    let draft_json: Value = serde_json::from_str(&body_text(draft_resp).await).unwrap();
    let draft_text = draft_json["output"].as_str().unwrap();
    assert!(draft_text.contains("Public diagnostics scheduled on floor 4 switches."));
    assert!(!draft_text.contains("SECRET_INTERNAL_NOTES_DO_NOT_LEAK_42"));
}

#[tokio::test]
async fn portal_multipart_secret_block_prevents_orphan_ticket() {
    let (app, state) = setup_demo_app("block").await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;
    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();
    let before_count = state.db.list_tickets().await.unwrap().len();

    let boundary = "ferrumblockboundary";
    let mp_body = multipart_portal_body(
        boundary,
        &fr.id.to_string(),
        "Upload blocked key",
        "Safe description",
        "leaked.txt",
        "Token ghp_1234567890abcdef1234567890abcdef1234 must be blocked.",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/portal")
                .header(header::COOKIE, &req_cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(state.db.list_tickets().await.unwrap().len(), before_count);
}
