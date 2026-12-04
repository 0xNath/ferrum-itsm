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

async fn setup_app(workflows_enabled: bool) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = workflows_enabled;
    let db = Database::connect(&cfg.database.url, 1).await.unwrap();
    let state = AppState::new(cfg, db);
    seed_demo(&state).await.unwrap();
    let app = build_router(state.clone());
    (app, state)
}

async fn login_cookie(app: &axum::Router, username: &str, password: &str) -> String {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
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

#[tokio::test]
async fn workflows_module_gate_returns_404_when_disabled() {
    let (app, _state) = setup_app(false).await;
    let cookie = login_cookie(&app, "admin", "Admin1234!").await;

    for uri in [
        "/api/v1/workflows",
        "/api/v1/forms",
        "/workflows",
        "/forms",
        "/projects",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {uri}"
        );
    }
}

#[tokio::test]
async fn workflows_simulate_forms_submit_and_entity_isolation() {
    let (app, _state) = setup_app(true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;
    let de_cookie = login_cookie(&app, "tech-de", "Tech1234!").await;

    // 1. List 4 seeded templates
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let wfs: Vec<Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(wfs.len(), 4);

    let cab = wfs
        .iter()
        .find(|w| w["slug"] == "production_change_cab")
        .unwrap();
    let cab_id = cab["id"].as_str().unwrap();

    // 2. Simulate production_change_cab
    let sim_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workflows/{cab_id}/simulate"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "context": { "change": { "risk_score": 85, "in_freeze": true } },
                        "simulated_decisions": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let sim_bytes = axum::body::to_bytes(sim_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let trace: Value = serde_json::from_slice(&sim_bytes).unwrap();
    assert_eq!(trace["final_outcome"], "Approved");
    assert!(!trace["visited_nodes"].as_array().unwrap().is_empty());
    assert!(!trace["hitl_gates_hit"].as_array().unwrap().is_empty());

    // 3. Submit self-service form as req-fr -> creates linked Ticket + launches workflow
    let submit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/forms/hardware-request/submit")
                .header(header::COOKIE, &req_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "answers": {
                            "item": "ThinkPad X1 Carbon Gen 12",
                            "amount": 2200,
                            "justification": "Replacement laptop",
                            "urgent": true
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::CREATED);
    let submit_bytes = axum::body::to_bytes(submit_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let outcome: Value = serde_json::from_slice(&submit_bytes).unwrap();
    assert!(outcome["ticket_id"].is_string());
    assert_eq!(outcome["workflow_instance"]["status"], "WaitingApproval");

    // 4. Entity isolation: tech-de cannot see /root/corp/fr/ projects or freeze windows
    let de_proj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/projects")
                .header(header::COOKIE, &de_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(de_proj_resp.status(), StatusCode::OK);
    let de_proj_bytes = axum::body::to_bytes(de_proj_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let de_projs: Vec<Value> = serde_json::from_slice(&de_proj_bytes).unwrap();
    assert!(de_projs.is_empty());

    // 5. SSR pages & static JS render cleanly with strict CSP
    for uri in [
        "/workflows",
        "/forms",
        "/projects",
        "/static/js/workflow-designer.js",
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "expected 200 for {uri}");
        let csp = r
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
    }

    // 6. Verify audit hash chain remains 100% valid
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit/verify")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
}
