#![forbid(unsafe_code)]

use std::time::Duration;

use ferrum_core::AppConfig;
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::middleware::CSP_POLICY;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

async fn spawn_test_server() -> (String, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let state = AppState::new(cfg, db);
    seed_demo(&state).await.unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

async fn login_cookie(
    client: &reqwest::Client,
    base: &str,
    username: &str,
    password: &str,
) -> String {
    let resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn operational_endpoints_and_csp_headers() {
    let (base, state) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let hz = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(hz.status(), 200);
    assert_eq!(
        hz.headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap(),
        CSP_POLICY
    );
    assert_eq!(
        hz.headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );

    let rz = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(rz.status(), 200);

    state.set_draining(true);
    let rz_draining = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(rz_draining.status(), 503);
    state.set_draining(false);

    let metrics = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("ferrum_http_requests_total"));
    assert!(metrics.contains("ferrum_ws_connections_active"));
}

#[tokio::test]
async fn rbac_entity_isolation_and_private_followup_filtering_rest_and_ws() {
    let (base, _state) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let admin_cookie = login_cookie(&client, &base, "admin", "Admin1234!").await;
    let tech_fr_cookie = login_cookie(&client, &base, "tech-fr", "Tech1234!").await;
    let req_fr_cookie = login_cookie(&client, &base, "req-fr", "Req1234!").await;
    let tech_de_cookie = login_cookie(&client, &base, "tech-de", "Tech1234!").await;

    // Admin sees both FR and DE tickets (2)
    let admin_tickets: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_tickets.len(), 2);

    // tech-fr sees ONLY /root/corp/fr/ ticket (1)
    let fr_tickets: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets"))
        .header("cookie", &tech_fr_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fr_tickets.len(), 1);
    assert_eq!(fr_tickets[0]["entity_path"], "/root/corp/fr/");
    let fr_ticket_id = fr_tickets[0]["id"].as_str().unwrap().to_string();

    // tech-de CANNOT read FR ticket
    let de_get_fr = client
        .get(format!("{base}/api/v1/tickets/{fr_ticket_id}"))
        .header("cookie", &tech_de_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(de_get_fr.status(), 403);

    // tech-fr sees both public and private followups on FR ticket (2)
    let tech_followups: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets/{fr_ticket_id}/followups"))
        .header("cookie", &tech_fr_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tech_followups.len(), 2);

    // req-fr sees ONLY public followup (1)
    let req_followups: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets/{fr_ticket_id}/followups"))
        .header("cookie", &req_fr_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(req_followups.len(), 1);
    assert_eq!(req_followups[0]["is_private"], false);

    // WebSocket filtering: connect req-fr and tech-fr to /ws, post a private followup then a public one.
    let ws_url = format!(
        "{}/ws?room=ticket:{fr_ticket_id}",
        base.replace("http://", "ws://")
    );

    let mut req_ws_request = ws_url.clone().into_client_request().unwrap();
    req_ws_request
        .headers_mut()
        .insert("cookie", HeaderValue::from_str(&req_fr_cookie).unwrap());
    let (mut req_ws, _) = tokio_tungstenite::connect_async(req_ws_request)
        .await
        .unwrap();

    let mut tech_ws_request = ws_url.into_client_request().unwrap();
    tech_ws_request
        .headers_mut()
        .insert("cookie", HeaderValue::from_str(&tech_fr_cookie).unwrap());
    let (mut tech_ws, _) = tokio_tungstenite::connect_async(tech_ws_request)
        .await
        .unwrap();

    // Post private followup as tech-fr
    let priv_resp = client
        .post(format!("{base}/api/v1/tickets/{fr_ticket_id}/followups"))
        .header("cookie", &tech_fr_cookie)
        .json(&json!({ "body": "Secret root cause", "is_private": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), 201);

    // Post public followup as tech-fr
    let pub_resp = client
        .post(format!("{base}/api/v1/tickets/{fr_ticket_id}/followups"))
        .header("cookie", &tech_fr_cookie)
        .json(&json!({ "body": "Public status update", "is_private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), 201);

    // Collect messages for tech-fr: must see private followup
    let mut tech_saw_private = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), tech_ws.next()).await {
            Ok(Some(Ok(msg))) if msg.is_text() => {
                let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                if v["type"] == "ticket_followup_added" && v["is_private"] == true {
                    tech_saw_private = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        tech_saw_private,
        "tech-fr must receive private followup WS event"
    );

    // Collect messages for req-fr: must see public followup and NEVER private followup
    let mut req_saw_public = false;
    let mut req_saw_private = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), req_ws.next()).await {
            Ok(Some(Ok(msg))) if msg.is_text() => {
                let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                if v["type"] == "ticket_followup_added" {
                    if v["is_private"] == true {
                        req_saw_private = true;
                    } else {
                        req_saw_public = true;
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    assert!(
        req_saw_public,
        "req-fr must receive public followup WS event"
    );
    assert!(
        !req_saw_private,
        "req-fr must NEVER receive private followup WS event"
    );

    // Verify tamper-evident audit chain via API
    let audit: Value = client
        .get(format!("{base}/api/v1/audit/verify"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["valid"], true);
    assert!(audit["entries"].as_u64().unwrap() >= 4);
}

#[tokio::test]
async fn bootstrap_admin_initializes_clean_db_without_demo_data_and_is_idempotent() {
    use ferrum_db::{EntityRepo, TicketRepo, UserRepo};
    use ferrum_server::seed::{BootstrapAdminInput, bootstrap_admin};

    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    let db = Database::connect(&cfg.database.url, 4).await.unwrap();

    // Weak password is rejected.
    let err = bootstrap_admin(
        &db,
        BootstrapAdminInput {
            username: "rootadmin".into(),
            display_name: "Root Admin".into(),
            email: "rootadmin@example.org".into(),
            password: "short".into(),
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("12"));

    // First bootstrap creates /root/, base roles, and admin user with no demo tickets.
    let res1 = bootstrap_admin(
        &db,
        BootstrapAdminInput {
            username: "rootadmin".into(),
            display_name: "Root Admin".into(),
            email: "rootadmin@example.org".into(),
            password: "ProductionAdminPassword2026!".into(),
        },
    )
    .await
    .unwrap();
    assert!(res1.root_created);
    assert!(res1.user_created);
    assert_eq!(db.list_entities().await.unwrap().len(), 1);
    assert_eq!(db.list_users().await.unwrap().len(), 1);
    assert_eq!(db.list_tickets().await.unwrap().len(), 0);
    assert!(db.get_role_by_name("admin").await.unwrap().is_some());
    assert!(db.get_role_by_name("technician").await.unwrap().is_some());
    assert!(db.get_role_by_name("requester").await.unwrap().is_some());

    // Second run is idempotent and preserves existing user.
    let res2 = bootstrap_admin(
        &db,
        BootstrapAdminInput {
            username: "rootadmin".into(),
            display_name: "Root Admin".into(),
            email: "rootadmin@example.org".into(),
            password: "AnotherPassword2026!".into(),
        },
    )
    .await
    .unwrap();
    assert!(!res2.root_created);
    assert!(!res2.user_created);

    // Bootstrapped admin can log in and access /admin/audit.
    let state = AppState::new(cfg, db);
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let cookie = login_cookie(&client, &base, "rootadmin", "ProductionAdminPassword2026!").await;
    let resp = client
        .get(format!("{base}/admin/audit"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}
