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

async fn setup_app(enable_vault: bool, enable_siem: bool) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = true;
    cfg.modules.knowledge_base = true;
    cfg.modules.sovereign_ai = true;
    cfg.modules.vault = enable_vault;
    cfg.modules.siem = enable_siem;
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

#[tokio::test]
async fn vault_and_siem_modules_are_cleanly_gated_when_disabled() {
    let (app, _state) = setup_app(false, false).await;
    let cookie = login_cookie(&app, "admin", "Admin1234!").await;

    for uri in [
        "/api/v1/vault/secrets",
        "/vault",
        "/api/v1/siem/export?format=json",
        "/admin/siem",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &cookie)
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
async fn vault_breakglass_burn_after_reading_and_siem_export_e2e() {
    let (app, _state) = setup_app(true, true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let tech_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;

    // 1. Tech creates a 2-person break-glass secret
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/secrets")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "entity_path": "/root/corp/fr/",
                        "label": "Core Router Break-Glass",
                        "plaintext": "s3cr3t-breakglass-payload-999",
                        "require_second_approver": true,
                        "ttl_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(create_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let created: Value = serde_json::from_slice(&body).unwrap();
    let secret_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["status"], "PendingApproval");
    assert!(!String::from_utf8_lossy(&body).contains("s3cr3t-breakglass-payload-999"));

    // 2. Self-approval MUST fail with 403 Forbidden
    let self_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/vault/secrets/{secret_id}/approve"))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);

    // 3. Reveal before approval MUST fail with 409 Conflict
    let early_reveal = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/vault/secrets/{secret_id}/reveal"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(early_reveal.status(), StatusCode::CONFLICT);

    // 4. Distinct admin approves break-glass
    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/vault/secrets/{secret_id}/approve"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // 5. One-time POST reveal succeeds with Cache-Control: no-store
    let reveal_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/vault/secrets/{secret_id}/reveal"))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reveal_resp.status(), StatusCode::OK);
    assert_eq!(
        reveal_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let rev_bytes = axum::body::to_bytes(reveal_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let rev_json: Value = serde_json::from_slice(&rev_bytes).unwrap();
    assert_eq!(rev_json["plaintext"], "s3cr3t-breakglass-payload-999");
    assert_eq!(rev_json["burned"], true);

    // 6. Second reveal ALWAYS fails with 410 Gone
    let second_reveal = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/vault/secrets/{secret_id}/reveal"))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second_reveal.status(), StatusCode::GONE);

    // 7. SIEM export works in all 4 formats and NEVER contains vault plaintext
    for fmt in ["json", "cef", "syslog", "grail"] {
        let exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/siem/export?format={fmt}"))
                    .header(header::COOKIE, &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp.status(), StatusCode::OK, "export format {fmt} failed");
        let text = String::from_utf8(
            axum::body::to_bytes(exp.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!text.contains("s3cr3t-breakglass-payload-999"));
        assert!(!text.is_empty());
    }

    // 8. Place legal hold via API
    let hold_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/siem/legal-hold")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "audit_seq": 1,
                        "reason": "ISO 27001 annual audit sample"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hold_resp.status(), StatusCode::CREATED);

    // 9. SSR pages /vault and /admin/siem render cleanly with strict CSP
    for page in ["/vault", "/admin/siem"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(page)
                    .header(header::COOKIE, &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "SSR page {page} failed");
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
    }
}

#[tokio::test]
async fn vault_form_parses_require_second_approver_false_explicitly() {
    let (app, _state) = setup_app(true, true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;

    let form_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vault")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "entity_path=%2Froot%2F&label=SingleCustodyFormTest&plaintext=topsecret123&require_second_approver=false&ttl_hours=2",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(form_resp.status(), StatusCode::SEE_OTHER);

    let list_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/vault/secrets")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let secrets: Vec<Value> = serde_json::from_slice(
        &axum::body::to_bytes(list_resp.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    let created = secrets
        .iter()
        .find(|s| s["label"] == "SingleCustodyFormTest")
        .expect("secret created from /vault form");
    assert_eq!(created["require_second_approver"], false);
    assert_eq!(created["status"], "Active");
}

#[tokio::test]
async fn vault_form_accepts_blank_optional_rotation_and_ttl_and_siem_sets_download_header() {
    let (app, _state) = setup_app(true, true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;

    // Empty rotation_days=&ttl_hours= must NOT return HTTP 422.
    let blank_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vault")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "entity_path=%2Froot%2F&label=BlankOptionalTest&plaintext=secretpayload99&ttl_hours=&rotation_days=",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blank_resp.status(), StatusCode::SEE_OTHER);

    // Non-numeric rotation_days re-renders /vault with 400 Bad Request flash error (not raw 422).
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vault")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "entity_path=%2Froot%2F&label=BadRot&plaintext=secretpayload99&ttl_hours=24&rotation_days=abc",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // SIEM Grail export sets Content-Disposition: attachment so browsers download cleanly.
    let export_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/siem/export?format=grail")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let disp = export_resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .expect("Content-Disposition header must be set on SIEM export")
        .to_str()
        .unwrap();
    assert!(disp.contains("attachment"));
    assert!(disp.contains("ferrum-siem-export.grail.json"));
}
