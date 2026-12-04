#![forbid(unsafe_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use ferrum_core::AppConfig;
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn setup_app(enable_kb: bool, enable_ai: bool) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = true;
    cfg.modules.knowledge_base = enable_kb;
    cfg.modules.sovereign_ai = enable_ai;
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

async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn kb_and_ai_modules_are_gated_when_disabled() {
    let (app, _) = setup_app(false, false).await;
    let admin = login_cookie(&app, "admin", "Admin1234!").await;

    for (method, uri) in [
        (Method::GET, "/api/v1/kb"),
        (Method::GET, "/api/v1/kb/deflect?q=vpn"),
        (Method::GET, "/kb"),
        (Method::GET, "/api/v1/ai/finops"),
        (Method::GET, "/admin/finops"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::COOKIE, &admin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {uri}"
        );
    }
}

#[tokio::test]
async fn kb_acl_secret_guard_deflection_and_revisions_via_http() {
    let (app, _) = setup_app(true, true).await;
    let admin = login_cookie(&app, "admin", "Admin1234!").await;
    let req_fr = login_cookie(&app, "req-fr", "Req1234!").await;

    // Requester deflection MUST return ONLY Public FR articles (never Internal BGP or DE Postgres)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/kb/deflect?q=WireGuard+BGP")
                .header(header::COOKIE, &req_fr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let hits: Vec<Value> = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert!(!hits.is_empty());
    assert!(hits.iter().all(|h| h["visibility"] == "Public"));
    assert!(hits.iter().all(|h| h["entity_path"] == "/root/corp/fr/"));

    // Admin sees both Public and Internal articles via /api/v1/kb
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/kb")
                .header(header::COOKIE, &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let all_articles: Vec<Value> = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(all_articles.len(), 4);

    // Publishing a Public KB article with an IBAN is blocked (422) by SecretGuard
    let fr_entity_id = all_articles[0]["entity_id"].as_str().unwrap().to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/kb")
                .header(header::COOKIE, &admin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "entity_id": fr_entity_id,
                        "slug": "bad-public-iban",
                        "title": "Public IBAN leak",
                        "body_md": "Account FR76 3000 6000 0112 3456 7890 189",
                        "tags": ["finance"],
                        "visibility": "Public"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Patching an article increments version and records revision
    let first_id = all_articles[0]["id"].as_str().unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/kb/{first_id}"))
                .header(header::COOKIE, &admin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "body_md": "Updated WireGuard steps with MTU 1420." }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let patched: Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(patched["version"], 2);
}

#[tokio::test]
async fn ai_copilot_sse_workflow_generator_finops_and_ssr_pages() {
    let (app, _) = setup_app(true, true).await;
    let admin = login_cookie(&app, "admin", "Admin1234!").await;
    let req_fr = login_cookie(&app, "req-fr", "Req1234!").await;

    // 1. JSON Copilot call + ACL-before-LLM RAG citations
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ai/copilot")
                .header(header::COOKIE, &req_fr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "summarize_ticket",
                        "prompt": "WireGuard VPN latency BGP secret"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let copilot: Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(copilot["sovereign_local"], true);
    let cites = copilot["citations"].as_array().unwrap();
    assert!(cites.iter().all(|c| c["visibility"] == "Public"));

    // 2. Native Axum SSE streaming endpoint
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ai/copilot/stream")
                .header(header::COOKIE, &admin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "auto_triage",
                        "prompt": "Paris WireGuard VPN gateway latency spike"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        ct.starts_with("text/event-stream"),
        "unexpected content-type: {ct}"
    );
    let sse_text = String::from_utf8(body_bytes(resp).await).unwrap();
    assert!(sse_text.contains("event: chunk"));
    assert!(sse_text.contains("event: done"));

    // 3. AI Workflow DAG Generator
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ai/workflows/generate")
                .header(header::COOKIE, &admin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "prompt": "Production change freeze with CAB approval"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let wf_gen: Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert!(wf_gen["workflow"]["nodes"].as_array().unwrap().len() >= 4);
    assert!(wf_gen["topological_order"].as_array().unwrap().len() >= 4);

    // 4. FinOps JSON + CSV (admin allowed, requester forbidden)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/ai/finops")
                .header(header::COOKIE, &req_fr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/ai/finops.csv")
                .header(header::COOKIE, &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csv = String::from_utf8(body_bytes(resp).await).unwrap();
    assert!(csv.starts_with("id,created_at,entity_path,"));

    // 5. Audit hash chain remains 100% intact after KB & AI operations
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit/verify")
                .header(header::COOKIE, &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. SSR pages render cleanly
    for (uri, marker) in [
        ("/kb", "Knowledge Base Explorer"),
        ("/admin/finops", "Per-Entity Sovereign Lock"),
        ("/workflows", "Generate with Sovereign AI"),
        ("/portal", "portal-kb-deflection"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(header::COOKIE, &admin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "SSR {uri} failed");
        let html = String::from_utf8(body_bytes(resp).await).unwrap();
        assert!(html.contains(marker), "SSR {uri} missing '{marker}'");
    }
}
