#![forbid(unsafe_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use ferrum_cmdb::{
    AGENT_SIGNATURE_HEADER, AGENT_TIMESTAMP_HEADER, AgentTelemetryPayload, sign_agent_payload,
};
use ferrum_core::AppConfig;
use ferrum_core::config::CmdbAgentIngestConfig;
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_app(cmdb_enabled: bool) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = cmdb_enabled;
    cfg.cmdb.agent_ingest = Some(CmdbAgentIngestConfig {
        enabled: true,
        secret: "test-agent-hmac-secret-32-bytes!".into(),
        default_entity_path: "/root/corp/fr/".into(),
        max_skew_secs: 300,
    });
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
async fn cmdb_module_gate_returns_404_when_disabled() {
    let (app, _state) = setup_app(false).await;
    let cookie = login_cookie(&app, "admin", "Admin1234!").await;

    let api_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/cmdb/cis")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_resp.status(), StatusCode::NOT_FOUND);

    let ui_resp = app
        .oneshot(
            Request::builder()
                .uri("/cmdb")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cmdb_rest_api_impact_ingest_hitl_and_ssr_ui() {
    let (app, _state) = setup_app(true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let tech_fr_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;
    let tech_de_cookie = login_cookie(&app, "tech-de", "Tech1234!").await;

    // Admin sees 4 seeded CIs in /root/corp/fr/
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/cmdb/cis")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let cis: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(cis.len(), 4);

    // Entity isolation: tech-de sees 0 FR CIs
    let de_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/cmdb/cis")
                .header(header::COOKIE, &tech_de_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(de_resp.status(), StatusCode::OK);
    let de_cis: Vec<Value> = serde_json::from_slice(
        &axum::body::to_bytes(de_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(de_cis.is_empty());

    // Find prd-db-01 and check blast radius reaches ERP Billing
    let db_ci = cis.iter().find(|c| c["name"] == "prd-db-01").unwrap();
    let db_ci_id = Uuid::parse_str(db_ci["id"].as_str().unwrap()).unwrap();

    let imp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/cmdb/cis/{db_ci_id}/impact"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(imp_resp.status(), StatusCode::OK);
    let imp_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(imp_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        imp_json["impacted_business_services"][0]["name"],
        "ERP Billing"
    );
    assert!(imp_json["impact_score"].as_u64().unwrap() >= 80);

    // Agent HMAC ingestion: unsigned/bad signature rejected with 401
    let payload = AgentTelemetryPayload {
        agent_id: "glpi-agent-rs-test".into(),
        hostname: "shadow-db-99".into(),
        fqdn: Some("shadow-db-99.fr.corp.local".into()),
        serial: None,
        os_name: Some("Debian".into()),
        os_version: Some("12".into()),
        cpu_cores: Some(4),
        memory_mb: Some(16384),
        ip_addresses: vec!["10.10.9.50".into()],
        listening_ports: vec![22, 5432],
        storage_summary: None,
        container_runtime: None,
        cert_alerts: vec![],
        tags: vec!["test".into()],
        observed_at: Utc::now(),
    };
    let raw_body = serde_json::to_vec(&payload).unwrap();
    let now_ts = Utc::now().timestamp();

    let bad_ingest = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cmdb/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .header(AGENT_TIMESTAMP_HEADER, now_ts.to_string())
                .header(AGENT_SIGNATURE_HEADER, "deadbeef")
                .body(Body::from(raw_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ingest.status(), StatusCode::UNAUTHORIZED);

    // Valid HMAC-SHA256 ingest creates ShadowIt drift finding
    let sig = sign_agent_payload(b"test-agent-hmac-secret-32-bytes!", now_ts, &raw_body);
    let good_ingest = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cmdb/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .header(AGENT_TIMESTAMP_HEADER, now_ts.to_string())
                .header(AGENT_SIGNATURE_HEADER, sig)
                .body(Body::from(raw_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_ingest.status(), StatusCode::OK);
    let ingest_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(good_ingest.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ingest_json["drift_kind"], "ShadowIt");
    let finding_id = ingest_json["finding_id"].as_str().unwrap();

    // tech-fr lacks Permission::CmdbReconcile -> 403
    let forbidden_rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/cmdb/drift/{finding_id}/reconcile"))
                .header(header::COOKIE, &tech_fr_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "decision": "approve" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_rec.status(), StatusCode::FORBIDDEN);

    // admin approves HITL CreateCi -> creates CI and seals audit chain
    let ok_rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/cmdb/drift/{finding_id}/reconcile"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "decision": "approve" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_rec.status(), StatusCode::OK);

    // SSR UI pages render 200 with strict CSP
    let explorer = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/cmdb")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(explorer.status(), StatusCode::OK);
    let csp = explorer
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    let html = String::from_utf8(
        axum::body::to_bytes(explorer.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("prd-db-01"));
    assert!(html.contains("ERP Billing"));
    assert!(html.contains("rogue-gpu-01"));

    let detail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/cmdb/{db_ci_id}"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    let detail_html = String::from_utf8(
        axum::body::to_bytes(detail.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(detail_html.contains("Business-Service Blast Radius"));
    assert!(detail_html.contains("ERP Billing"));

    // Audit chain remains 100% valid
    let audit = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit/verify")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit.status(), StatusCode::OK);
    let audit_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(audit.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(audit_json["valid"], true);
}

#[tokio::test]
async fn cmdb_api_rejects_invalid_status_and_criticality_instead_of_silently_coercing() {
    let (app, _state) = setup_app(true).await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;

    // Fetch a valid entity_id for POST /api/v1/cmdb/cis
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/cmdb/cis")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cis: Vec<Value> = serde_json::from_slice(
        &axum::body::to_bytes(list_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let entity_id = cis[0]["entity_id"].as_str().unwrap();

    // GET /api/v1/cmdb/cis with invalid status or criticality -> 400
    for uri in [
        "/api/v1/cmdb/cis?status=BogusStatus",
        "/api/v1/cmdb/cis?criticality=ExtremeMax",
    ] {
        let resp = app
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
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {uri}"
        );
    }

    // POST /api/v1/cmdb/cis with invalid status or criticality -> 400
    for (field, bad_val) in [("status", "BogusStatus"), ("criticality", "ExtremeMax")] {
        let mut body = json!({
            "entity_id": entity_id,
            "ci_type_slug": "server",
            "name": "strict-validation-srv",
            "external_key": "strict-validation-srv.fr.corp.local",
            "attributes": { "environment": "prod" }
        });
        body[field] = json!(bad_val);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/cmdb/cis")
                    .header(header::COOKIE, &admin_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 when creating CI with invalid {field}={bad_val}"
        );
    }
}
