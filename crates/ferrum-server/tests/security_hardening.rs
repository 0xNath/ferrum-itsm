#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use ferrum_core::AppConfig;
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::middleware::{
    COOP_POLICY, CSP_POLICY, HSTS_POLICY, PERMISSIONS_POLICY, REFERRER_POLICY,
};
use ferrum_server::seed::{BootstrapAdminInput, bootstrap_admin, generate_random_password};
use ferrum_server::state::{
    AppState, IP_LOGIN_RATE_LIMIT_MAX_ATTEMPTS, LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as WsHeaderValue;

async fn spawn_clean_server(cookie_secure: bool) -> (String, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.server.cookie_secure = cookie_secure;
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let state = AppState::new(cfg, db);

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn assert_strict_security_headers(
    headers: &reqwest::header::HeaderMap,
    context: &str,
    expect_hsts: bool,
) {
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(CSP_POLICY),
        "{context}: missing or mismatched Content-Security-Policy"
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "{context}: missing X-Content-Type-Options: nosniff"
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "{context}: missing X-Frame-Options: DENY"
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some(REFERRER_POLICY),
        "{context}: missing or mismatched Referrer-Policy"
    );
    assert_eq!(
        headers
            .get("permissions-policy")
            .and_then(|v| v.to_str().ok()),
        Some(PERMISSIONS_POLICY),
        "{context}: missing or mismatched Permissions-Policy"
    );
    assert_eq!(
        headers
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some(COOP_POLICY),
        "{context}: missing or mismatched Cross-Origin-Opener-Policy"
    );
    assert!(
        headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.is_empty()),
        "{context}: missing X-Request-Id"
    );
    let hsts = headers
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok());
    if expect_hsts {
        assert_eq!(hsts, Some(HSTS_POLICY), "{context}: missing HSTS header");
    } else {
        assert_eq!(
            hsts, None,
            "{context}: HSTS should not be sent when cookie_secure=false"
        );
    }
}

#[tokio::test]
async fn static_assets_serve_200_etag_304_and_strict_security_headers() {
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::new();

    for (path, expected_ct) in [
        ("/static/css/app.css", "text/css"),
        ("/static/js/app.js", "application/javascript"),
        ("/static/js/workflow-designer.js", "application/javascript"),
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{path} must return 200 OK");
        assert_strict_security_headers(resp.headers(), path, false);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.contains(expected_ct),
            "{path} expected Content-Type containing {expected_ct}, got {ct}"
        );
        let cc = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            cc.contains("public"),
            "{path} expected public Cache-Control, got {cc}"
        );
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .expect("static asset must include ETag")
            .to_string();
        assert!(
            etag.starts_with('"') && etag.ends_with('"'),
            "{path} ETag should be quoted, got {etag}"
        );
        let body = resp.text().await.unwrap();
        assert!(!body.trim().is_empty(), "{path} body must not be empty");
        if path == "/static/css/app.css" {
            assert!(
                body.contains(".btn.navbar-toggle"),
                "app.css must qualify .btn.navbar-toggle so .btn does not show mobile Menu button on desktop"
            );
        } else if path == "/static/js/app.js" {
            assert!(
                body.contains("#main-content input[type=\"search\"]")
                    && body.contains("quick-search-dialog")
                    && body.contains("NumpadDivide"),
                "app.js must scope inline search to #main-content, support NumpadDivide, and fall back to quick-search-dialog"
            );
        }

        // Conditional request with matching ETag must return 304 Not Modified.
        let not_modified = client
            .get(format!("{base}{path}"))
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(
            not_modified.status(),
            304,
            "{path} with matching If-None-Match must return 304"
        );
        assert_eq!(
            not_modified
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok()),
            Some(etag.as_str())
        );
        assert!(
            not_modified
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("public"))
        );
    }
}

#[tokio::test]
async fn defense_in_depth_headers_request_id_and_hsts() {
    let (base_insecure, _) = spawn_clean_server(false).await;
    let (base_secure, _) = spawn_clean_server(true).await;
    let client = reqwest::Client::new();

    // Auto-generated X-Request-Id and default Cache-Control: no-store on API/HTML.
    let resp = client
        .get(format!("{base_insecure}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_strict_security_headers(resp.headers(), "/healthz (insecure)", false);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Valid incoming X-Request-Id is echoed verbatim.
    let custom_id = "trace_req-2026.01";
    let echoed = client
        .get(format!("{base_insecure}/healthz"))
        .header("x-request-id", custom_id)
        .send()
        .await
        .unwrap();
    assert_eq!(
        echoed
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some(custom_id)
    );

    // Unsafe / overlong incoming X-Request-Id is replaced with a fresh UUID.
    let invalid_id = "bad id/with spaces";
    let sanitized = client
        .get(format!("{base_insecure}/healthz"))
        .header("x-request-id", invalid_id)
        .send()
        .await
        .unwrap();
    let returned_id = sanitized
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert_ne!(returned_id, invalid_id);
    assert!(uuid::Uuid::parse_str(returned_id).is_ok());

    // Strict-Transport-Security is emitted when cookie_secure=true.
    let secure_resp = client
        .get(format!("{base_secure}/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(secure_resp.status(), 200);
    assert_strict_security_headers(secure_resp.headers(), "/login (secure)", true);
    assert_eq!(
        secure_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn login_page_renders_cleanly_with_strict_csp_and_no_inline_scripts_or_styles() {
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::new();

    let resp = client.get(format!("{base}/login")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_strict_security_headers(resp.headers(), "/login", false);

    let html = resp.text().await.unwrap();
    let lower = html.to_ascii_lowercase();

    assert!(lower.contains("<form"), "/login must render a login form");
    assert!(
        !lower.contains("<style"),
        "/login must not contain inline <style> tags"
    );
    assert!(
        !lower.contains("style="),
        "/login must not contain inline style= attributes"
    );

    // Verify any <script ...> tag has no inline body (only external src="..." allowed).
    let mut rest = lower.as_str();
    while let Some(start) = rest.find("<script") {
        let after_tag_start = &rest[start + "<script".len()..];
        let end_open = after_tag_start
            .find('>')
            .expect("unclosed <script> tag in /login");
        let after_open = &after_tag_start[end_open + 1..];
        let close_pos = after_open
            .find("</script>")
            .expect("missing </script> closing tag in /login");
        let inner = &after_open[..close_pos];
        assert!(
            inner.trim().is_empty(),
            "/login must not contain inline <script> body, found: {inner}"
        );
        rest = &after_open[close_pos + "</script>".len()..];
    }

    // Verify no inline event handler attributes (e.g., onclick=, onload=, onsubmit=).
    for attr in [
        " onclick=",
        " onload=",
        " onsubmit=",
        " onchange=",
        " onerror=",
        " onmouseover=",
    ] {
        assert!(
            !lower.contains(attr),
            "/login must not contain inline event handler {attr}"
        );
    }
}

#[tokio::test]
async fn bootstrap_admin_rejects_passwords_shorter_than_12_chars() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();

    for short_pw in ["", "12345678901", "short!pw"] {
        let err = bootstrap_admin(
            &db,
            BootstrapAdminInput {
                username: "admin".into(),
                display_name: "Admin".into(),
                email: "admin@example.org".into(),
                password: short_pw.into(),
            },
        )
        .await
        .expect_err("password shorter than 12 chars must be rejected");
        assert!(
            err.to_string().contains("12"),
            "error should mention minimum 12 characters, got: {err}"
        );
    }

    // Boundary check: exactly 12 characters must be accepted.
    let res = bootstrap_admin(
        &db,
        BootstrapAdminInput {
            username: "admin12".into(),
            display_name: "Admin 12".into(),
            email: "admin12@example.org".into(),
            password: "Exact12Char!".into(),
        },
    )
    .await
    .expect("12-character password must be accepted");
    assert!(res.user_created);

    // Generated fallback passwords must also comfortably exceed the 12-char minimum.
    let generated = generate_random_password();
    assert!(
        generated.chars().count() >= 12,
        "generated password must be at least 12 chars"
    );
}

#[tokio::test]
async fn login_rate_limiting_blocks_brute_force_and_resets_on_success() {
    let (base, state) = spawn_clean_server(false).await;
    bootstrap_admin(
        &state.db,
        BootstrapAdminInput {
            username: "rateadmin".into(),
            display_name: "Rate Admin".into(),
            email: "rateadmin@example.org".into(),
            password: "CorrectPassword2026!".into(),
        },
    )
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 5 bad attempts followed by a valid login must reset the counter.
    for _ in 0..5 {
        let r = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "username": "rateadmin", "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }
    let ok = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "rateadmin", "password": "CorrectPassword2026!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // Now exhaust the full 10-attempt window via JSON API (mixing case to verify normalization).
    for i in 0..LOGIN_RATE_LIMIT_MAX_ATTEMPTS {
        let uname = if i % 2 == 0 { "rateadmin" } else { "RateAdmin" };
        let r = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "username": uname, "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "attempt {} should be 401", i + 1);
    }

    // 11th attempt on /api/v1/auth/login must return 429 + Retry-After (even with correct password).
    let limited_api = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "rateadmin", "password": "CorrectPassword2026!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited_api.status(), 429);
    let retry_after: u64 = limited_api
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .expect("429 response must include Retry-After")
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let body: Value = limited_api.json().await.unwrap();
    assert_eq!(body["error"], "too_many_requests");

    // HTML form POST /login for the same user must also return 429 + Retry-After.
    let limited_html = client
        .post(format!("{base}/login"))
        .form(&[("username", "rateadmin"), ("password", "wrong-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(limited_html.status(), 429);
    assert!(limited_html.headers().get("retry-after").is_some());
    let html_body = limited_html.text().await.unwrap();
    assert!(html_body.contains("Too many failed login attempts"));
}

#[tokio::test]
async fn logout_cookie_preserves_secure_attribute_when_configured() {
    let (base, _state) = spawn_clean_server(true).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let resp = client.post(format!("{base}/logout")).send().await.unwrap();
    assert!(resp.status().is_redirection());
    assert_strict_security_headers(resp.headers(), "POST /logout", true);

    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("logout must emit Set-Cookie");
    assert!(set_cookie.contains("Max-Age=0"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(
        set_cookie.contains("Secure"),
        "logout Set-Cookie must include Secure when cookie_secure=true, got: {set_cookie}"
    );
}

async fn login_admin_cookie(base: &str, state: &AppState) -> String {
    bootstrap_admin(
        &state.db,
        BootstrapAdminInput {
            username: "wsadmin".into(),
            display_name: "WS Admin".into(),
            email: "wsadmin@example.org".into(),
            password: "WsAdminPassword2026!".into(),
        },
    )
    .await
    .unwrap();
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "wsadmin", "password": "WsAdminPassword2026!" }))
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
async fn websocket_cswsh_origin_and_room_validation() {
    let (base, state) = spawn_clean_server(false).await;
    let cookie = login_admin_cookie(&base, &state).await;
    let ws_base = base.replace("http://", "ws://");

    // Cross-origin upgrade must be rejected with 403 Forbidden.
    let mut bad_origin_req = format!("{ws_base}/ws?room=tickets")
        .into_client_request()
        .unwrap();
    bad_origin_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
    bad_origin_req
        .headers_mut()
        .insert("origin", WsHeaderValue::from_static("https://evil.example"));
    let err = tokio_tungstenite::connect_async(bad_origin_req)
        .await
        .expect_err("cross-origin WS upgrade must fail");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), 403);
        }
        other => panic!("expected HTTP 403 error, got: {other:?}"),
    }

    // Invalid room name must be rejected with 400 Bad Request.
    let mut bad_room_req = format!("{ws_base}/ws?room=../bad!room")
        .into_client_request()
        .unwrap();
    bad_room_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
    let err = tokio_tungstenite::connect_async(bad_room_req)
        .await
        .expect_err("invalid WS room must fail");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), 400);
        }
        other => panic!("expected HTTP 400 error, got: {other:?}"),
    }

    // Matching Origin succeeds.
    let mut ok_origin_req = format!("{ws_base}/ws?room=tickets")
        .into_client_request()
        .unwrap();
    ok_origin_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
    ok_origin_req
        .headers_mut()
        .insert("origin", WsHeaderValue::from_str(&base).unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ok_origin_req)
        .await
        .expect("same-origin WS upgrade must succeed");
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn websocket_multitab_presence_and_cross_room_isolation() {
    let (base, state) = spawn_clean_server(false).await;
    let cookie = login_admin_cookie(&base, &state).await;
    let ws_base = base.replace("http://", "ws://");

    let connect = |room: &str| {
        let mut req = format!("{ws_base}/ws?room={room}")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
        tokio_tungstenite::connect_async(req)
    };

    // Open 2 tabs for wsadmin in ticket:test.
    let (mut tab1, _) = connect("ticket:test").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), tab1.next()).await;

    let (mut tab2, _) = connect("ticket:test").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), tab2.next()).await;
    // Drain the join broadcast on tab1.
    let _ = tokio::time::timeout(Duration::from_millis(200), tab1.next()).await;

    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 2);

    // Open a third socket in room-a, then connect another socket to room-b to verify isolation.
    let (mut room_a_ws, _) = connect("room-a").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), room_a_ws.next()).await;

    let (mut room_b_ws, _) = connect("room-b").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), room_b_ws.next()).await;

    // room-a must NOT receive PresenceChanged from room-b.
    let leaked = tokio::time::timeout(Duration::from_millis(200), room_a_ws.next()).await;
    if let Ok(Some(Ok(msg))) = leaked
        && msg.is_text()
    {
        let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        assert_ne!(
            v["room"], "room-b",
            "room-a must never receive PresenceChanged from room-b"
        );
    }

    // Closing tab1 must keep wsadmin in ticket:test active_users!
    let _ = tab1.close(None).await;
    drop(tab1);

    let mut saw_still_present = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), tab2.next()).await {
            Ok(Some(Ok(msg))) if msg.is_text() => {
                let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                if v["type"] == "presence_changed" && v["room"] == "ticket:test" {
                    let users = v["active_users"].as_array().unwrap();
                    assert!(
                        users.iter().any(|u| u.as_str() == Some("wsadmin")),
                        "wsadmin must stay in active_users while tab2 is still open"
                    );
                    saw_still_present = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        saw_still_present,
        "tab2 must observe presence_changed with wsadmin still present after tab1 closes"
    );

    // Close tab2 and verify wsadmin is removed from ticket:test presence.
    let _ = tab2.close(None).await;
    drop(tab2);
    let _ = room_a_ws.close(None).await;
    drop(room_a_ws);
    let _ = room_b_ws.close(None).await;
    drop(room_b_ws);

    // Wait briefly for server disconnect cleanup tasks to finish.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        let empty = {
            let map = state.presence.read().await;
            !map.contains_key("ticket:test")
        };
        if empty && state.ws_connections_active.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    {
        let map = state.presence.read().await;
        assert!(
            !map.contains_key("ticket:test"),
            "ticket:test presence must be cleared after last tab disconnects"
        );
    }
    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn csrf_guard_blocks_cross_site_and_cross_origin_but_allows_same_origin_and_ingest() {
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Sec-Fetch-Site: cross-site on POST must be rejected with 403.
    let r_cross_site = client
        .post(format!("{base}/logout"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cross_site.status(), 403);
    assert_strict_security_headers(r_cross_site.headers(), "CSRF cross-site", false);

    // Cross-origin Origin header on API POST must be rejected with 403 JSON.
    let r_cross_origin = client
        .post(format!("{base}/api/v1/auth/login"))
        .header("origin", "https://evil.example")
        .json(&json!({ "username": "a", "password": "b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cross_origin.status(), 403);
    let body: Value = r_cross_origin.json().await.unwrap();
    assert_eq!(body["error"], "csrf_rejected");

    // Origin: null on POST must be rejected with 403.
    let r_null_origin = client
        .post(format!("{base}/logout"))
        .header("origin", "null")
        .send()
        .await
        .unwrap();
    assert_eq!(r_null_origin.status(), 403);

    // Same-origin POST must be allowed.
    let r_same_origin = client
        .post(format!("{base}/logout"))
        .header("origin", &base)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert!(r_same_origin.status().is_redirection());

    // Machine ingest endpoint /api/v1/mail/ingest must NOT be blocked by CSRF guard with 403.
    let r_ingest = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("origin", "https://mail-gateway.example")
        .header("sec-fetch-site", "cross-site")
        .body("From: a@example.org\r\nSubject: Hi\r\n\r\nBody")
        .send()
        .await
        .unwrap();
    assert_ne!(
        r_ingest.status(),
        403,
        "/api/v1/mail/ingest must bypass browser CSRF guard"
    );
}

#[tokio::test]
async fn login_page_referrer_policy_is_same_origin_and_compatible_with_csrf_guard() {
    let (base, state) = spawn_clean_server(false).await;
    let password = generate_random_password();
    bootstrap_admin(
        &state.db,
        BootstrapAdminInput {
            username: "login_admin".into(),
            display_name: "Login Admin".into(),
            email: "login_admin@example.org".into(),
            password: password.clone(),
        },
    )
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // GET /login must emit Referrer-Policy: same-origin (not no-referrer, which causes browsers to
    // send Origin: null on same-origin <form method="post"> submissions).
    let login_page = client.get(format!("{base}/login")).send().await.unwrap();
    assert_eq!(login_page.status(), 200);
    assert_strict_security_headers(login_page.headers(), "GET /login", false);
    assert_eq!(
        login_page
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin"),
        "GET /login must send Referrer-Policy: same-origin"
    );

    // Same-origin HTML form POST /login must succeed with redirect + session cookie.
    let r_ok = client
        .post(format!("{base}/login"))
        .header("origin", &base)
        .header("sec-fetch-site", "same-origin")
        .form(&[("username", "login_admin"), ("password", password.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_ok.status(),
        303,
        "same-origin form POST /login must succeed instead of hitting 403 CSRF rejection"
    );
    assert_eq!(
        r_ok.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/tickets")
    );
    assert!(
        r_ok.headers().contains_key("set-cookie"),
        "successful POST /login must issue session cookie"
    );

    // Explicitly spoofed/null Origin on form POST /login must still be rejected by csrf_guard.
    let r_null = client
        .post(format!("{base}/login"))
        .header("origin", "null")
        .form(&[("username", "login_admin"), ("password", password.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_null.status(), 403);
    assert_eq!(
        r_null.text().await.unwrap(),
        "cross-origin request rejected"
    );
}

#[tokio::test]
async fn attachment_download_forces_octet_stream_for_active_mime_and_supports_etag_304() {
    use ferrum_blobs::LocalFsBlobStore;
    use ferrum_db::EntityRepo;
    use std::sync::Arc;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let state = AppState::new(cfg, db)
        .with_blob_store(Arc::new(LocalFsBlobStore::new(tmp.path(), 1024 * 1024)));
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");

    let cookie = login_admin_cookie(&base, &state).await;
    let root = state
        .db
        .get_entity_by_path("/root/")
        .await
        .unwrap()
        .unwrap();
    let client = reqwest::Client::new();

    // Create a ticket to attach files to.
    let ticket_resp = client
        .post(format!("{base}/api/v1/tickets"))
        .header("cookie", &cookie)
        .json(&json!({
            "entity_id": root.id,
            "kind": "Incident",
            "impact": "Low",
            "urgency": "Low",
            "title": "Attachment XSS test",
            "description": "Testing active MIME download neutralization"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), 201);
    let ticket: Value = ticket_resp.json().await.unwrap();
    let ticket_id = ticket["id"].as_str().unwrap();

    for (filename, mime, content) in [
        (
            "diagram.svg",
            "image/svg+xml",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
        ),
        (
            "report.html",
            "text/html; charset=utf-8",
            "<html><body>hello</body></html>",
        ),
    ] {
        let part = reqwest::multipart::Part::bytes(content.as_bytes().to_vec())
            .file_name(filename.to_string())
            .mime_str(mime)
            .unwrap();
        let form = reqwest::multipart::Form::new().part("file", part);
        let upload = client
            .post(format!("{base}/tickets/{ticket_id}/attachments"))
            .header("cookie", &cookie)
            .header("accept", "application/json")
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(upload.status(), 201, "upload of {filename} must succeed");
        let att: Value = upload.json().await.unwrap();
        let att_id = att["id"].as_str().unwrap();

        let dl = client
            .get(format!("{base}/attachments/{att_id}"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), 200);
        assert_strict_security_headers(dl.headers(), filename, false);
        assert_eq!(
            dl.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream"),
            "{filename} ({mime}) must be forced to application/octet-stream"
        );
        assert_eq!(
            dl.headers()
                .get("x-download-options")
                .and_then(|v| v.to_str().ok()),
            Some("noopen")
        );
        assert!(
            dl.headers()
                .get("content-disposition")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("attachment; filename="))
        );
        assert_eq!(
            dl.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("private, max-age=300")
        );
        let etag = dl
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .expect("attachment download must emit ETag")
            .to_string();

        // Conditional request with matching ETag returns 304 Not Modified.
        let not_mod = client
            .get(format!("{base}/attachments/{att_id}"))
            .header("cookie", &cookie)
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(not_mod.status(), 304);
        assert_eq!(
            not_mod
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("private, max-age=300")
        );
        assert_eq!(
            not_mod
                .headers()
                .get("x-download-options")
                .and_then(|v| v.to_str().ok()),
            Some("noopen")
        );
    }
}

#[tokio::test]
async fn branded_404_fallback_serves_strict_csp_html_and_json_for_api() {
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::new();

    // Unknown HTML route returns branded 404 HTML with strict CSP and no inline scripts/styles.
    let html_resp = client
        .get(format!("{base}/this-route-does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), 404);
    assert_strict_security_headers(html_resp.headers(), "404 HTML", false);
    let html = html_resp.text().await.unwrap();
    let lower = html.to_ascii_lowercase();
    assert!(html.contains("/static/css/app.css"));
    assert!(html.contains("error-card"));
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("<style"));
    assert!(!lower.contains("style="));

    // Unknown /api/* route returns 404 JSON.
    let api_resp = client
        .get(format!("{base}/api/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_resp.status(), 404);
    assert_strict_security_headers(api_resp.headers(), "404 API", false);
    let api_json: Value = api_resp.json().await.unwrap();
    assert_eq!(api_json["error"], "not_found");

    // Unknown route with Accept: application/json returns 404 JSON.
    let json_resp = client
        .get(format!("{base}/missing-resource"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), 404);
    let json_body: Value = json_resp.json().await.unwrap();
    assert_eq!(json_body["error"], "not_found");
}

#[tokio::test]
async fn sre_metrics_track_auth_outcomes_and_5xx_counter() {
    let (base, state) = spawn_clean_server(false).await;
    bootstrap_admin(
        &state.db,
        BootstrapAdminInput {
            username: "metricsadmin".into(),
            display_name: "Metrics Admin".into(),
            email: "metricsadmin@example.org".into(),
            password: "MetricsAdminPassword2026!".into(),
        },
    )
    .await
    .unwrap();

    let client = reqwest::Client::new();

    // Baseline metrics expose all four new counters at 0.
    let initial = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(initial.contains("ferrum_auth_login_success_total 0"));
    assert!(initial.contains("ferrum_auth_login_failures_total 0"));
    assert!(initial.contains("ferrum_auth_rate_limited_total 0"));
    assert!(initial.contains("ferrum_http_responses_5xx_total 0"));

    // 1 successful login.
    let ok = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "username": "metricsadmin",
            "password": "MetricsAdminPassword2026!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // 1 failed login for a non-existent user (exercises dummy-hash timing-oracle shield).
    let ghost = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "username": "nonexistent-user",
            "password": "any-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ghost.status(), 401);

    // Exhaust the 10-attempt window for metricsadmin.
    for _ in 0..LOGIN_RATE_LIMIT_MAX_ATTEMPTS {
        let bad = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({
                "username": "metricsadmin",
                "password": "wrong-password"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 401);
    }

    // 11th attempt triggers rate limiting (429).
    let limited = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "username": "metricsadmin",
            "password": "MetricsAdminPassword2026!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);

    // Trigger a 503 response via draining /readyz to verify 5xx counter.
    state.set_draining(true);
    let draining = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(draining.status(), 503);
    state.set_draining(false);

    let after = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        after.contains("ferrum_auth_login_success_total 1"),
        "expected 1 login success, metrics:\n{after}"
    );
    assert!(
        after.contains(&format!(
            "ferrum_auth_login_failures_total {}",
            LOGIN_RATE_LIMIT_MAX_ATTEMPTS + 1
        )),
        "expected {} login failures, metrics:\n{after}",
        LOGIN_RATE_LIMIT_MAX_ATTEMPTS + 1
    );
    assert!(
        after.contains("ferrum_auth_rate_limited_total 1"),
        "expected 1 rate-limited attempt, metrics:\n{after}"
    );
    assert!(
        after.contains("ferrum_http_responses_5xx_total 1"),
        "expected 1 5xx response, metrics:\n{after}"
    );
}

#[tokio::test]
async fn websocket_closes_gracefully_on_draining_and_rejects_new_upgrades() {
    let (base, state) = spawn_clean_server(false).await;
    let cookie = login_admin_cookie(&base, &state).await;
    let ws_base = base.replace("http://", "ws://");

    let make_req = || {
        let mut req = format!("{ws_base}/ws?room=tickets")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
        req
    };

    let (mut ws, _) = tokio_tungstenite::connect_async(make_req()).await.unwrap();
    // Consume initial presence snapshot.
    let _ = tokio::time::timeout(Duration::from_secs(1), ws.next()).await;
    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 1);

    // Trigger draining: existing WS must receive Close(1001) / clean close promptly.
    state.set_draining(true);

    let mut saw_close = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(frame)))) => {
                if let Some(cf) = frame {
                    assert_eq!(u16::from(cf.code), 1001);
                }
                saw_close = true;
                break;
            }
            Ok(None) => {
                saw_close = true;
                break;
            }
            Ok(Some(Ok(_))) => continue,
            _ => break,
        }
    }
    assert!(
        saw_close,
        "connected WebSocket must close promptly when draining starts"
    );
    drop(ws);

    // Wait briefly for server connection guard cleanup.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if state.ws_connections_active.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 0);

    // New WebSocket upgrade while draining must be rejected with 503 Service Unavailable.
    let err = tokio_tungstenite::connect_async(make_req())
        .await
        .expect_err("new WS upgrade while draining must fail");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), 503);
        }
        other => panic!("expected HTTP 503 error, got: {other:?}"),
    }
}

#[tokio::test]
async fn metrics_exposes_http_request_duration_histogram() {
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::new();

    // Issue a request first so at least 1 observation is recorded before /metrics renders.
    let hz = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(hz.status(), 200);

    let metrics = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(metrics.contains("# TYPE ferrum_http_request_duration_seconds histogram"));
    assert!(metrics.contains("ferrum_http_request_duration_seconds_bucket{le=\"0.005\"}"));
    assert!(metrics.contains("ferrum_http_request_duration_seconds_bucket{le=\"+Inf\"}"));
    assert!(metrics.contains("ferrum_http_request_duration_seconds_sum "));

    let count_line = metrics
        .lines()
        .find(|l| l.starts_with("ferrum_http_request_duration_seconds_count "))
        .expect("missing ferrum_http_request_duration_seconds_count");
    let count: u64 = count_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        count >= 1,
        "expected histogram count >= 1, got {count_line}"
    );
}

#[tokio::test]
async fn ip_login_rate_limiter_blocks_horizontal_password_spray() {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let state = AppState::new(cfg, db);

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Send 30 failed logins across 30 distinct usernames from the same peer IP.
    for i in 0..IP_LOGIN_RATE_LIMIT_MAX_ATTEMPTS {
        let resp = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({
                "username": format!("spray-{i}"),
                "password": "WrongPassword2026!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "spray attempt {i} should return 401");
    }

    // 31st login on a brand-new username must be rejected with 429 + Retry-After.
    let limited = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "username": "spray-30",
            "password": "WrongPassword2026!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);
    let retry_after: u64 = limited
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .expect("429 response must include Retry-After")
        .parse()
        .unwrap();
    assert!(retry_after >= 1);

    let metrics = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("ferrum_auth_rate_limited_total 1"),
        "expected ferrum_auth_rate_limited_total 1, got:\n{metrics}"
    );
}

#[tokio::test]
async fn audit_page_strictly_isolates_entities_and_entries_by_audit_read_scope() {
    use std::collections::BTreeSet;

    use chrono::Utc;
    use ferrum_core::auth::hash_password;
    use ferrum_core::{Permission, Role};
    use ferrum_db::{EntityRepo, UserRecord, UserRepo};
    use ferrum_server::seed::seed_demo;
    use uuid::Uuid;

    let (base, state) = spawn_clean_server(false).await;
    seed_demo(&state).await.unwrap();

    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();

    // Provision an auditor whose audit:read permission is scoped ONLY to /root/corp/fr/.
    let auditor_role = Role {
        id: Uuid::new_v4(),
        name: "fr_auditor".into(),
        permissions: BTreeSet::from([Permission::AuditRead]),
    };
    state.db.create_role(&auditor_role).await.unwrap();

    let auditor = UserRecord {
        id: Uuid::new_v4(),
        username: "auditor-fr".into(),
        display_name: "FR Auditor".into(),
        email: "auditor-fr@ferrum.local".into(),
        password_hash: hash_password("AuditorFrPassword2026!").unwrap(),
        active: true,
        created_at: Utc::now(),
    };
    state.db.create_user(&auditor).await.unwrap();
    state
        .db
        .assign_role(auditor.id, fr.id, auditor_role.id, true)
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "username": "auditor-fr",
            "password": "AuditorFrPassword2026!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let resp = client
        .get(format!("{base}/admin/audit"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let html = resp.text().await.unwrap();

    assert!(
        html.contains("/root/corp/fr/"),
        "FR auditor must see /root/corp/fr/ entity and audit entries"
    );
    assert!(
        !html.contains("/root/corp/de/"),
        "FR auditor must NEVER see /root/corp/de/ entity or audit entries"
    );
    assert!(
        !html.contains("Germany"),
        "FR auditor must NEVER see Germany entity name"
    );
    assert!(
        !html.contains("Acme Corp"),
        "FR auditor must NEVER see parent /root/corp/ entity"
    );
}

#[tokio::test]
async fn ws_drains_gracefully_and_rejects_new_upgrades() {
    let (base, state) = spawn_clean_server(false).await;
    let cookie = login_admin_cookie(&base, &state).await;
    let ws_base = base.replace("http://", "ws://");

    let mut req = format!("{ws_base}/ws?room=drain-test")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Read initial presence_changed snapshot.
    let first = tokio::time::timeout(Duration::from_secs(1), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(first.is_text());
    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 1);

    // Trigger draining shutdown signal.
    state.set_draining(true);

    // Connected client must receive WebSocket Close(1001 Away) promptly.
    let mut saw_away_close = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(frame)))) => {
                if let Some(cf) = frame {
                    assert_eq!(u16::from(cf.code), 1001);
                }
                saw_away_close = true;
                break;
            }
            Ok(Some(Ok(_))) => continue,
            _ => break,
        }
    }
    assert!(
        saw_away_close,
        "draining must send WebSocket Close(1001) to connected clients"
    );
    drop(ws);

    // Connection gauge and presence map must drain to 0.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if state.ws_connections_active.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.ws_connections_active.load(Ordering::Relaxed), 0);

    // New WebSocket upgrades while draining must be rejected with 503 Service Unavailable.
    let mut new_req = format!("{ws_base}/ws?room=drain-test")
        .into_client_request()
        .unwrap();
    new_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&cookie).unwrap());
    let err = tokio_tungstenite::connect_async(new_req)
        .await
        .expect_err("new WS upgrades must be rejected while draining");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 503);
        }
        other => panic!("expected HTTP 503 during drain, got: {other:?}"),
    }
}

#[tokio::test]
async fn static_assets_compress_while_dynamic_pages_stay_breach_safe_by_default() {
    // Default config: server.compression = false
    let (base, _state) = spawn_clean_server(false).await;
    let client = reqwest::Client::new();

    let css = client
        .get(format!("{base}/static/css/app.css"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(css.status(), 200);
    assert_eq!(
        css.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "embedded static assets must be gzip-compressed when client accepts gzip"
    );

    let login = client
        .get(format!("{base}/login"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    assert!(
        login.headers().get("content-encoding").is_none(),
        "dynamic HTML must NOT be compressed when server.compression = false (BREACH safety)"
    );

    // Opt-in config: server.compression = true
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.server.compression = true;
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let opt_state = AppState::new(cfg, db);
    let app = build_router(opt_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let login_opt = client
        .get(format!("http://{addr}/login"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(login_opt.status(), 200);
    assert_eq!(
        login_opt
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
}

async fn spawn_full_demo_server(
    secret_guard_policy: &str,
    mail_ingest_secret: Option<&str>,
) -> (String, AppState) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.modules.cmdb = true;
    cfg.modules.workflows = true;
    cfg.modules.knowledge_base = true;
    cfg.modules.sovereign_ai = true;
    cfg.modules.vault = true;
    cfg.modules.siem = true;
    cfg.secret_guard.policy = secret_guard_policy.into();
    if let Some(secret) = mail_ingest_secret {
        cfg.mail.ingest = Some(ferrum_core::config::MailIngestConfig {
            enabled: true,
            secret: secret.into(),
            default_entity_path: "/root/corp/fr/".into(),
            max_skew_secs: 300,
        });
    }
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let state = AppState::new(cfg, db);
    ferrum_server::seed::seed_demo(&state).await.unwrap();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

async fn login_user_cookie(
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
    assert_eq!(resp.status(), 200, "login failed for {username}");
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
async fn requester_cannot_bypass_portal_via_console_endpoints_or_ai_copilot() {
    let (base, _state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let admin = login_user_cookie(&client, &base, "admin", "Admin1234!").await;
    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;

    // Locate the seeded FR ticket (opened by admin, NOT by req-fr).
    let fr_tickets: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets?q=vpn"))
        .header("cookie", &admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let foreign_ticket_id = fr_tickets[0]["id"].as_str().unwrap();

    // 1. Requester MUST NOT fetch technician console /tickets/rows fragment.
    let rows_resp = client
        .get(format!("{base}/tickets/rows?q=vpn"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(
        rows_resp.status(),
        403,
        "requester must be forbidden from technician /tickets/rows fragment"
    );

    // 2. Requester MUST NOT transition ticket status via POST /tickets/{id}/status.
    let status_resp = client
        .post(format!("{base}/tickets/{foreign_ticket_id}/status"))
        .header("cookie", &req_fr)
        .form(&[("status", "Resolved")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        status_resp.status(),
        403,
        "requester must be forbidden from technician /tickets/{{id}}/status"
    );

    // 3. Requester MUST NOT bypass portal ownership via POST /tickets/{id}/followups.
    let followup_resp = client
        .post(format!("{base}/tickets/{foreign_ticket_id}/followups"))
        .header("cookie", &req_fr)
        .form(&[("body", "unauthorized console followup")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        followup_resp.status(),
        403,
        "requester must be forbidden from technician /tickets/{{id}}/followups"
    );

    // 4. Requester MUST NOT invoke AI Copilot on another user's ticket_id.
    let ai_resp = client
        .post(format!("{base}/api/v1/ai/copilot"))
        .header("cookie", &req_fr)
        .json(&json!({
            "ticket_id": foreign_ticket_id,
            "action": "summarize_ticket",
            "prompt": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ai_resp.status(),
        403,
        "requester must not summarize another user's ticket via AI Copilot"
    );

    // 5. Requester CAN invoke AI Copilot on their OWN ticket.
    let entities: Vec<Value> = client
        .get(format!("{base}/api/v1/entities"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fr_id = entities[0]["id"].as_str().unwrap();
    let own_ticket: Value = client
        .post(format!("{base}/api/v1/tickets"))
        .header("cookie", &req_fr)
        .json(&json!({
            "entity_id": fr_id,
            "kind": "Incident",
            "impact": "Low",
            "urgency": "Low",
            "title": "My own laptop issue",
            "description": "Screen flickers after sleep"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let own_ai = client
        .post(format!("{base}/api/v1/ai/copilot"))
        .header("cookie", &req_fr)
        .json(&json!({
            "ticket_id": own_ticket["id"],
            "action": "summarize_ticket",
            "prompt": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        own_ai.status(),
        200,
        "requester should still be able to invoke AI Copilot on their own ticket"
    );
}

#[tokio::test]
async fn audit_page_vault_page_and_siem_legal_hold_enforce_entity_rbac() {
    use ferrum_core::{Permission, Role};
    use ferrum_db::{EntityRepo, UserRecord, UserRepo};
    use std::collections::BTreeSet;

    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Create an FR-scoped auditor (AuditRead only on /root/corp/fr/, NOT /root/corp/de/).
    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();
    let auditor_role = Role {
        id: uuid::Uuid::new_v4(),
        name: "fr_auditor".into(),
        permissions: BTreeSet::from([Permission::AuditRead]),
    };
    state.db.create_role(&auditor_role).await.unwrap();
    let auditor_id = uuid::Uuid::new_v4();
    state
        .db
        .create_user(&UserRecord {
            id: auditor_id,
            username: "auditor-fr".into(),
            display_name: "FR Auditor".into(),
            email: "auditor-fr@example.test".into(),
            password_hash: ferrum_core::auth::hash_password("AuditPass2026!").unwrap(),
            active: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    state
        .db
        .assign_role(auditor_id, fr.id, auditor_role.id, true)
        .await
        .unwrap();

    let auditor_fr = login_user_cookie(&client, &base, "auditor-fr", "AuditPass2026!").await;
    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;
    let tech_fr = login_user_cookie(&client, &base, "tech-fr", "Tech1234!").await;

    // 1. /admin/audit MUST filter both entities and audit entries to /root/corp/fr/ only.
    let audit_resp = client
        .get(format!("{base}/admin/audit"))
        .header("cookie", &auditor_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), 200);
    let audit_html = audit_resp.text().await.unwrap();
    assert!(audit_html.contains("/root/corp/fr/"));
    assert!(
        !audit_html.contains("/root/corp/de/"),
        "FR-scoped auditor must NEVER see /root/corp/de/ entities or audit rows on /admin/audit"
    );

    // 2. Requester with zero Vault permissions MUST get 403 on GET /vault.
    let req_vault = client
        .get(format!("{base}/vault"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(
        req_vault.status(),
        403,
        "user without Vault permissions must get 403 on /vault"
    );

    // 3. FR technician on GET /vault MUST NOT see out-of-scope /root/corp/de/ in entity dropdown.
    let tech_vault = client
        .get(format!("{base}/vault"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(tech_vault.status(), 200);
    let vault_html = tech_vault.text().await.unwrap();
    assert!(vault_html.contains("/root/corp/fr/"));
    assert!(
        !vault_html.contains("/root/corp/de/"),
        "FR tech must NEVER see /root/corp/de/ in /vault entity selector"
    );

    // 4. Unauthorized user posting to /admin/siem/legal-hold MUST get 403 (not silent 303).
    let hold_resp = client
        .post(format!("{base}/admin/siem/legal-hold"))
        .header("cookie", &req_fr)
        .form(&[("audit_seq", "1"), ("reason", "unauthorized hold")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        hold_resp.status(),
        403,
        "unauthorized /admin/siem/legal-hold must return 403, not silent redirect"
    );
}

#[tokio::test]
async fn websocket_ticket_room_enforces_entity_authorization_and_scoped_presence() {
    let (base, _state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::new();
    let admin = login_user_cookie(&client, &base, "admin", "Admin1234!").await;
    let tech_de = login_user_cookie(&client, &base, "tech-de", "Tech1234!").await;
    let ws_base = base.replace("http://", "ws://");

    let fr_tickets: Vec<Value> = client
        .get(format!("{base}/api/v1/tickets?q=vpn"))
        .header("cookie", &admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fr_ticket_id = fr_tickets[0]["id"].as_str().unwrap();

    // Cross-entity tech-de MUST be rejected with 403 when joining ticket:<fr_ticket_id>.
    let mut de_req = format!("{ws_base}/ws?room=ticket:{fr_ticket_id}")
        .into_client_request()
        .unwrap();
    de_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&tech_de).unwrap());
    let err = tokio_tungstenite::connect_async(de_req)
        .await
        .expect_err("cross-entity tech-de must be rejected from FR ticket WS room");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 403);
        }
        other => panic!("expected HTTP 403, got: {other:?}"),
    }

    // Non-existent ticket UUID room MUST return 404.
    let missing_id = uuid::Uuid::new_v4();
    let mut missing_req = format!("{ws_base}/ws?room=ticket:{missing_id}")
        .into_client_request()
        .unwrap();
    missing_req
        .headers_mut()
        .insert("cookie", WsHeaderValue::from_str(&admin).unwrap());
    let err = tokio_tungstenite::connect_async(missing_req)
        .await
        .expect_err("non-existent ticket WS room must return 404");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 404);
        }
        other => panic!("expected HTTP 404, got: {other:?}"),
    }
}

#[tokio::test]
async fn dynamic_forms_enforce_secret_guard_and_avoid_orphan_tickets_on_validation_error() {
    use ferrum_db::TicketRepo;

    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::new();
    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;

    let before_count = state.db.list_tickets().await.unwrap().len();

    // 1. Invalid form submission (missing required fields) MUST return 400 and create ZERO tickets!
    let bad_resp = client
        .post(format!("{base}/api/v1/forms/hardware-request/submit"))
        .header("cookie", &req_fr)
        .json(&json!({ "answers": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), 400);
    assert_eq!(
        state.db.list_tickets().await.unwrap().len(),
        before_count,
        "invalid form submission must not leave an orphan ticket"
    );

    // 2. Valid form submission containing a GitHub PAT MUST be redacted by SecretGuard before
    //    persisting into BOTH the ticket and the workflow context / response!
    let secret_token = "ghp_1234567890abcdef1234567890abcdef1234";
    let ok_resp = client
        .post(format!("{base}/api/v1/forms/hardware-request/submit"))
        .header("cookie", &req_fr)
        .json(&json!({
            "answers": {
                "item": "MacBook Pro 16 M4",
                "amount": 1800,
                "justification": format!("Token {secret_token} needed for CI"),
                "urgent": false
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 201);
    let body: Value = ok_resp.json().await.unwrap();
    let body_text = body.to_string();
    assert!(
        !body_text.contains(secret_token),
        "dynamic form response/workflow context must be scrubbed by SecretGuard"
    );
    let ticket_id = uuid::Uuid::parse_str(body["ticket_id"].as_str().unwrap()).unwrap();
    let stored = state.db.get_ticket(ticket_id).await.unwrap().unwrap();
    assert!(
        !stored.description.contains(secret_token),
        "dynamic form ticket description must be scrubbed by SecretGuard"
    );
    assert!(stored.description.contains("[REDACTED:TOKEN]"));

    // 3. Under `block` policy, form submission with a secret returns 422 and creates ZERO tickets!
    let (block_base, block_state) = spawn_full_demo_server("block", None).await;
    let block_req = login_user_cookie(&client, &block_base, "req-fr", "Req1234!").await;
    let block_before = block_state.db.list_tickets().await.unwrap().len();
    let blocked = client
        .post(format!("{block_base}/api/v1/forms/hardware-request/submit"))
        .header("cookie", &block_req)
        .json(&json!({
            "answers": {
                "item": "MacBook Pro 16 M4",
                "amount": 1800,
                "justification": format!("Token {secret_token} leaked"),
                "urgent": false
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 422);
    assert_eq!(
        block_state.db.list_tickets().await.unwrap().len(),
        block_before,
        "blocked dynamic form submission must not create a ticket"
    );
}

#[tokio::test]
async fn mail_ingest_blocks_disabled_senders_and_unauthorized_thread_injection() {
    use ferrum_db::{TicketRepo, UserRecord, UserRepo};

    const SECRET: &str = "mail-hardening-secret-key-32-chars!";
    let (base, state) = spawn_full_demo_server("redact", Some(SECRET)).await;
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp();

    // Create a disabled user in DB.
    state
        .db
        .create_user(&UserRecord {
            id: uuid::Uuid::new_v4(),
            username: "disabled-ex-employee".into(),
            display_name: "Disabled User".into(),
            email: "terminated@example.test".into(),
            password_hash: "!disabled".into(),
            active: false,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    // 1. Disabled sender MUST be rejected with 403 Forbidden.
    let disabled_mail = b"From: terminated@example.test\r\n\
                          Subject: Open ticket anyway\r\n\
                          \r\n\
                          Should not be accepted.";
    let sig = ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, disabled_mail);
    let resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig)
        .body(disabled_mail.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        403,
        "disabled user must not create tickets via mail ingest"
    );

    // 2. Unauthorized external stranger guessing [#number] of an existing ticket MUST be rejected (403).
    let seeded_tickets = state.db.list_tickets().await.unwrap();
    let fr_ticket = seeded_tickets
        .iter()
        .find(|t| t.entity_path == "/root/corp/fr/")
        .unwrap();
    let target_num = fr_ticket.number;
    let hijack_mail = format!(
        "From: outsider@evil.example\r\n\
         Subject: Re: [#{target_num}] Hijack thread\r\n\
         \r\n\
         Injected spam into another tenant's ticket."
    );
    let sig2 = ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, hijack_mail.as_bytes());
    let hijack_resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig2)
        .body(hijack_mail)
        .send()
        .await
        .unwrap();
    assert_eq!(
        hijack_resp.status(),
        403,
        "unauthorized external sender must not inject followups into existing tickets by guessing [#number]"
    );

    // 3. Cross-entity DE technician (max@ferrum.local) MUST be rejected (403) when replying to FR ticket.
    let cross_entity_mail = format!(
        "From: max@ferrum.local\r\n\
         Subject: Re: [#{target_num}] Cross-entity reply\r\n\
         \r\n\
         DE tech should not inject into FR ticket."
    );
    let sig3 =
        ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, cross_entity_mail.as_bytes());
    let cross_resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig3)
        .body(cross_entity_mail)
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_resp.status(),
        403,
        "cross-entity technician must not inject followups into another entity's ticket via mail"
    );

    // 4. Same-entity requester (luc@ferrum.local) MUST be rejected (403) when replying to someone else's ticket.
    let same_entity_req_mail = format!(
        "From: luc@ferrum.local\r\n\
         Subject: Re: [#{target_num}] Same-entity requester reply\r\n\
         \r\n\
         Requester should not inject into another user's ticket via mail."
    );
    let sig_req =
        ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, same_entity_req_mail.as_bytes());
    let req_resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig_req)
        .body(same_entity_req_mail)
        .send()
        .await
        .unwrap();
    assert_eq!(
        req_resp.status(),
        403,
        "same-entity requester must not inject followups into another user's ticket via mail"
    );

    // 5. Authorized FR technician (claire@ferrum.local) CAN reply to the FR ticket via email (200 OK).
    let tech_mail = format!(
        "From: claire@ferrum.local\r\n\
         Subject: Re: [#{target_num}] Legitimate FR tech reply\r\n\
         \r\n\
         Updating from mail client."
    );
    let sig4 = ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, tech_mail.as_bytes());
    let ok_resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig4)
        .body(tech_mail)
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_resp.status(),
        200,
        "authorized entity technician must be allowed to reply via email"
    );
}

#[tokio::test]
async fn requester_cannot_bypass_portal_via_post_tickets_or_post_vault_or_siem_release() {
    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;
    let admin = login_user_cookie(&client, &base, "admin", "Admin1234!").await;

    let fr_entities: Vec<Value> = client
        .get(format!("{base}/api/v1/entities"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fr_id = fr_entities[0]["id"].as_str().unwrap();

    // 1. Requester MUST NOT bypass /portal impact/kind restrictions via technician POST /tickets.
    let post_ticket = client
        .post(format!("{base}/tickets"))
        .header("cookie", &req_fr)
        .form(&[
            ("entity_id", fr_id),
            ("kind", "Change"),
            ("impact", "Critical"),
            ("urgency", "Critical"),
            ("title", "Escalated P1 Change"),
            ("description", "Bypassing portal form"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_ticket.status(),
        403,
        "requester must be forbidden from technician console POST /tickets"
    );

    // 2. Requester with zero Vault permissions MUST get 403 on ALL Vault SSR POST endpoints
    //    (NOT 200 OK with rendered Vault HTML!).
    let vault_create = client
        .post(format!("{base}/vault"))
        .header("cookie", &req_fr)
        .form(&[
            ("entity_path", "/root/corp/fr/"),
            ("label", "Unauthorized secret"),
            ("plaintext", "super-secret"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(
        vault_create.status(),
        403,
        "POST /vault must return 403 for user without vault permissions"
    );

    let fake_secret_id = uuid::Uuid::new_v4();
    let vault_approve = client
        .post(format!("{base}/vault/{fake_secret_id}/approve"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(
        vault_approve.status(),
        403,
        "POST /vault/{{id}}/approve must return 403 for user without vault permissions"
    );

    let vault_reveal = client
        .post(format!("{base}/vault/{fake_secret_id}/reveal"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(
        vault_reveal.status(),
        403,
        "POST /vault/{{id}}/reveal must return 403 for user without vault permissions"
    );

    // 3. Unauthorized caller releasing a non-existent SIEM legal hold MUST get 403 (NOT 200/303!).
    let api_release = client
        .post(format!("{base}/api/v1/siem/legal-hold"))
        .header("cookie", &req_fr)
        .json(&json!({ "audit_seq": 999999, "release": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        api_release.status(),
        403,
        "POST /api/v1/siem/legal-hold release must return 403 for unauthorized caller"
    );

    let ssr_release = client
        .post(format!("{base}/admin/siem/legal-hold"))
        .header("cookie", &req_fr)
        .form(&[("audit_seq", "999999"), ("action", "release")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        ssr_release.status(),
        403,
        "POST /admin/siem/legal-hold release must return 403 for unauthorized caller"
    );

    // 4. GET /admin/siem?preview=invalid-fmt must use canonical `format=grail` in download link.
    let siem_html = client
        .get(format!("{base}/admin/siem?preview=bogus-fmt"))
        .header("cookie", &admin)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        siem_html.contains("/api/v1/siem/export?format=grail"),
        "invalid preview query param must normalize to canonical format=grail in download link"
    );
    assert!(
        !siem_html.contains("format=bogus-fmt"),
        "unvalidated preview query param must not be reflected into download link"
    );
    drop(state);
}

#[tokio::test]
async fn workflow_start_and_ssr_form_submit_enforce_rbac_and_secret_guard() {
    use ferrum_core::{Permission, Role};
    use ferrum_db::{EntityRepo, TicketRepo, UserRecord, UserRepo, WorkflowRepo};
    use std::collections::BTreeSet;

    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let admin = login_user_cookie(&client, &base, "admin", "Admin1234!").await;
    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;
    let tech_de = login_user_cookie(&client, &base, "tech-de", "Tech1234!").await;

    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();
    let de = state
        .db
        .get_entity_by_path("/root/corp/de/")
        .await
        .unwrap()
        .unwrap();

    // 1. Create an FR-scoped workflow definition and confirm DE tech CANNOT start it using DE entity_id.
    let fr_wf: Value = client
        .post(format!("{base}/api/v1/workflows"))
        .header("cookie", &admin)
        .json(&json!({
            "slug": "fr-only-wf",
            "name": "FR Only Workflow",
            "entity_id": fr.id,
            "target_kind": "Ticket",
            "nodes": [
                { "id": "start", "label": "Start", "kind": { "type": "Start" }, "x": 0, "y": 0 },
                { "id": "end", "label": "End", "kind": { "type": "End", "outcome": "Approved" }, "x": 100, "y": 0 }
            ],
            "edges": [
                { "id": "e1", "from": "start", "to": "end", "condition_branch": null, "label": null }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fr_wf_id = fr_wf["id"].as_str().unwrap();

    let cross_start = client
        .post(format!("{base}/api/v1/workflows/{fr_wf_id}/start"))
        .header("cookie", &tech_de)
        .json(&json!({ "entity_id": de.id, "context": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_start.status(),
        403,
        "DE technician must not start an FR-scoped workflow definition"
    );

    // 2. Starting a workflow with a secret nested in context MUST be scrubbed by SecretGuard.
    let pat = "ghp_1234567890abcdef1234567890abcdef1234";
    let start_resp = client
        .post(format!("{base}/api/v1/workflows/{fr_wf_id}/start"))
        .header("cookie", &admin)
        .json(&json!({
            "entity_id": fr.id,
            "context": { "nested": { "note": format!("leak {pat}") } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), 201);
    let inst_json: Value = start_resp.json().await.unwrap();
    let inst_id = uuid::Uuid::parse_str(inst_json["id"].as_str().unwrap()).unwrap();
    let stored_inst = state
        .db
        .get_workflow_instance(inst_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !stored_inst.context_json.contains(pat),
        "workflow start context must be scrubbed by SecretGuard before persisting"
    );
    assert!(stored_inst.context_json.contains("[REDACTED:TOKEN]"));

    // 3. Read-only WorkflowRead user (NO TicketWrite) MUST get 403 on form submit (no silent fake ticket_id).
    let ro_role = Role {
        id: uuid::Uuid::new_v4(),
        name: "wf_readonly".into(),
        permissions: BTreeSet::from([Permission::WorkflowRead]),
    };
    state.db.create_role(&ro_role).await.unwrap();
    let ro_id = uuid::Uuid::new_v4();
    state
        .db
        .create_user(&UserRecord {
            id: ro_id,
            username: "wf-reader".into(),
            display_name: "WF Reader".into(),
            email: "wf-reader@example.test".into(),
            password_hash: ferrum_core::auth::hash_password("Reader1234!").unwrap(),
            active: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    state
        .db
        .assign_role(ro_id, fr.id, ro_role.id, true)
        .await
        .unwrap();
    let ro_cookie = login_user_cookie(&client, &base, "wf-reader", "Reader1234!").await;

    let ro_submit = client
        .post(format!("{base}/api/v1/forms/hardware-request/submit"))
        .header("cookie", &ro_cookie)
        .json(&json!({
            "answers": {
                "item": "Monitor",
                "amount": 300,
                "justification": "Desk setup",
                "urgent": false
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ro_submit.status(),
        403,
        "user lacking TicketWrite must get 403 on form submission"
    );

    // 4. SSR POST /forms/hardware-request/submit under `redact` scrubs secret and creates ticket;
    //    under `block` returns 422 and creates ZERO tickets.
    let before_ssr = state.db.list_tickets().await.unwrap().len();
    let ssr_bad = client
        .post(format!("{base}/forms/hardware-request/submit"))
        .header("cookie", &req_fr)
        .form(&[("item", ""), ("amount", "not-a-number")])
        .send()
        .await
        .unwrap();
    assert_eq!(ssr_bad.status(), 303);
    assert_eq!(
        state.db.list_tickets().await.unwrap().len(),
        before_ssr,
        "invalid SSR form submission must not create an orphan ticket"
    );

    let ssr_ok = client
        .post(format!("{base}/forms/hardware-request/submit"))
        .header("cookie", &req_fr)
        .form(&[
            ("item", "Dell UltraSharp 32 4K"),
            ("amount", "650"),
            ("justification", &format!("Use key {pat}")),
            ("urgent", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ssr_ok.status(), 303);
    assert!(
        ssr_ok
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Form+submitted"),
        "valid SSR form submit must redirect with success flash message"
    );
    let tickets_after = state.db.list_tickets().await.unwrap();
    assert_eq!(tickets_after.len(), before_ssr + 1);
    let newest = tickets_after.iter().max_by_key(|t| t.created_at).unwrap();
    assert!(
        !newest.description.contains(pat),
        "SSR form submission ticket must be scrubbed by SecretGuard"
    );
    assert!(newest.description.contains("[REDACTED:TOKEN]"));

    let (block_base, block_state) = spawn_full_demo_server("block", None).await;
    let block_req = login_user_cookie(&client, &block_base, "req-fr", "Req1234!").await;
    let block_before = block_state.db.list_tickets().await.unwrap().len();
    let ssr_blocked = client
        .post(format!("{block_base}/forms/hardware-request/submit"))
        .header("cookie", &block_req)
        .form(&[
            ("item", "Dell UltraSharp 32 4K"),
            ("amount", "650"),
            ("justification", &format!("Secret {pat}")),
            ("urgent", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(
        ssr_blocked.status(),
        422,
        "SSR form submit under SecretGuard block policy must return 422"
    );
    assert_eq!(
        block_state.db.list_tickets().await.unwrap().len(),
        block_before,
        "blocked SSR form submit must not create a ticket"
    );
}

#[tokio::test]
async fn mail_ingest_checks_sender_authz_before_secret_guard_oracle() {
    use ferrum_db::TicketRepo;

    const SECRET: &str = "mail-order-secret-key-32-chars!!";
    let (base, state) = spawn_full_demo_server("block", Some(SECRET)).await;
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp();

    let fr_ticket = state
        .db
        .list_tickets()
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.entity_path == "/root/corp/fr/")
        .unwrap();

    // Unauthorized stranger replying to [#number] with a secret under `block` policy
    // MUST receive 403 Forbidden (NOT 422 SecretGuard oracle).
    let probe = format!(
        "From: stranger@evil.example\r\n\
         Subject: Re: [#{}] Probe with secret\r\n\
         \r\n\
         Token ghp_1234567890abcdef1234567890abcdef1234",
        fr_ticket.number
    );
    let sig = ferrum_mail::sign_ingest_payload(SECRET.as_bytes(), now, probe.as_bytes());
    let resp = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig)
        .body(probe)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        403,
        "unauthorized mail reply must fail with 403 before SecretGuard scanning (no 422 oracle)"
    );
}

#[tokio::test]
async fn existence_oracles_return_403_for_unprivileged_callers_across_vault_cmdb_kb_ai() {
    use ferrum_core::{Permission, Role};
    use ferrum_db::{EntityRepo, UserRecord, UserRepo};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Create a minimal requester-like user with ONLY TicketRead on /root/corp/fr/.
    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();
    let role = Role {
        id: Uuid::new_v4(),
        name: "ticket_read_only".into(),
        permissions: BTreeSet::from([Permission::TicketRead]),
    };
    state.db.create_role(&role).await.unwrap();
    let uid = Uuid::new_v4();
    state
        .db
        .create_user(&UserRecord {
            id: uid,
            username: "min-user".into(),
            display_name: "Min User".into(),
            email: "min-user@example.test".into(),
            password_hash: ferrum_core::auth::hash_password("MinPass1234!").unwrap(),
            active: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    state
        .db
        .assign_role(uid, fr.id, role.id, true)
        .await
        .unwrap();
    let min_cookie = login_user_cookie(&client, &base, "min-user", "MinPass1234!").await;

    let missing_id = Uuid::new_v4();

    // Vault break-glass & reveal on nonexistent UUID must return 403 (not 404).
    let vault_approve = client
        .post(format!("{base}/api/v1/vault/secrets/{missing_id}/approve"))
        .header("cookie", &min_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(vault_approve.status(), 403);

    let vault_reveal = client
        .post(format!("{base}/api/v1/vault/secrets/{missing_id}/reveal"))
        .header("cookie", &min_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(vault_reveal.status(), 403);

    // CMDB get CI, drift reconcile, and ticket CI link must return 403 (not 404).
    let cmdb_get = client
        .get(format!("{base}/api/v1/cmdb/cis/{missing_id}"))
        .header("cookie", &min_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(cmdb_get.status(), 403);

    let cmdb_reconcile = client
        .post(format!("{base}/cmdb/drift/{missing_id}/reconcile"))
        .header("cookie", &min_cookie)
        .form(&[("decision", "approve")])
        .send()
        .await
        .unwrap();
    assert_eq!(cmdb_reconcile.status(), 403);

    let cmdb_link = client
        .post(format!("{base}/tickets/{missing_id}/cis"))
        .header("cookie", &min_cookie)
        .form(&[("ci_id", missing_id.to_string())])
        .send()
        .await
        .unwrap();
    assert_eq!(cmdb_link.status(), 403);

    // KB read/create on nonexistent UUID must return 403 (not 404).
    let kb_get = client
        .get(format!("{base}/api/v1/kb/{missing_id}"))
        .header("cookie", &min_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(kb_get.status(), 403);

    let kb_create = client
        .post(format!("{base}/api/v1/kb"))
        .header("cookie", &min_cookie)
        .json(&json!({
            "entity_id": missing_id,
            "slug": "oracle-probe",
            "title": "Oracle probe",
            "body_md": "Probe body",
            "tags": [],
            "visibility": "Public"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(kb_create.status(), 403);

    // AI copilot & workflow generation on nonexistent UUIDs must return 403 (not 404).
    let ai_copilot = client
        .post(format!("{base}/api/v1/ai/copilot"))
        .header("cookie", &min_cookie)
        .json(&json!({
            "entity_id": missing_id,
            "ticket_id": missing_id,
            "action": "summarize_ticket",
            "prompt": "Probe"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ai_copilot.status(), 403);

    let ai_wf = client
        .post(format!("{base}/api/v1/ai/workflows/generate"))
        .header("cookie", &min_cookie)
        .json(&json!({
            "entity_id": missing_id,
            "prompt": "Probe"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ai_wf.status(), 403);
}

#[tokio::test]
async fn ssr_pages_do_not_reflect_untrusted_flash_params_and_return_accurate_error_statuses() {
    use ferrum_core::{Permission, Role};
    use ferrum_db::{CmdbRepo, EntityRepo, UserRecord, UserRepo, WorkflowRepo};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let (base, state) = spawn_full_demo_server("redact", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let tech_fr = login_user_cookie(&client, &base, "tech-fr", "Tech1234!").await;
    let req_fr = login_user_cookie(&client, &base, "req-fr", "Req1234!").await;

    // 1. Untrusted ?msg= / ?err= query parameters MUST NOT be reflected into SSR HTML.
    let kb_spoof = client
        .get(format!(
            "{base}/kb?msg=SPOOFED_KB_BANNER&err=SPOOFED_KB_ERROR"
        ))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(kb_spoof.status(), 200);
    let kb_html = kb_spoof.text().await.unwrap();
    assert!(!kb_html.contains("SPOOFED_KB_BANNER"));
    assert!(!kb_html.contains("SPOOFED_KB_ERROR"));

    for (path, token) in [
        ("/workflows?msg=SPOOFED_WF_BANNER", "SPOOFED_WF_BANNER"),
        ("/forms?msg=SPOOFED_FORM_BANNER", "SPOOFED_FORM_BANNER"),
        ("/projects?msg=SPOOFED_PROJ_BANNER", "SPOOFED_PROJ_BANNER"),
    ] {
        let resp = client
            .get(format!("{base}{path}"))
            .header("cookie", &tech_fr)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains(token),
            "{path} reflected untrusted msg param"
        );
    }

    // 2. KB, workflow approval, and project SSR POST errors return accurate HTTP statuses (never 303 masking).
    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();

    let fr_id = fr.id.to_string();

    let kb_unauth = client
        .post(format!("{base}/kb"))
        .header("cookie", &req_fr)
        .form(&[
            ("entity_id", fr_id.as_str()),
            ("title", "Unauthorized"),
            ("body_md", "Body"),
            ("visibility", "Public"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(kb_unauth.status(), 403);

    let kb_empty = client
        .post(format!("{base}/kb"))
        .header("cookie", &tech_fr)
        .form(&[
            ("entity_id", fr_id.as_str()),
            ("title", ""),
            ("body_md", ""),
            ("visibility", "Public"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(kb_empty.status(), 400);

    let kb_secret = client
        .post(format!("{base}/kb"))
        .header("cookie", &tech_fr)
        .form(&[
            ("entity_id", fr_id.as_str()),
            ("title", "Public Secret Leak"),
            ("body_md", "Token ghp_1234567890abcdef1234567890abcdef1234"),
            ("visibility", "Public"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(kb_secret.status(), 422);

    let pending_approval = state
        .db
        .list_workflow_approvals(None)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("demo seed must create a pending approval");
    let wf_unauth = client
        .post(format!("{base}/approvals/{}/decide", pending_approval.id))
        .header("cookie", &req_fr)
        .form(&[("decision", "approve")])
        .send()
        .await
        .unwrap();
    assert_eq!(wf_unauth.status(), 403);

    let proj_unauth = client
        .post(format!("{base}/projects"))
        .header("cookie", &req_fr)
        .form(&[
            ("entity_id", fr_id.as_str()),
            ("name", "Rogue project"),
            ("budget", "100"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(proj_unauth.status(), 403);

    // 3. CMDB CI detail page must filter linked tickets horizontally for non-technician viewers.
    let role = Role {
        id: Uuid::new_v4(),
        name: "cmdb_ticket_reader".into(),
        permissions: BTreeSet::from([Permission::CmdbRead, Permission::TicketRead]),
    };
    state.db.create_role(&role).await.unwrap();
    let viewer_id = Uuid::new_v4();
    state
        .db
        .create_user(&UserRecord {
            id: viewer_id,
            username: "cmdb-viewer".into(),
            display_name: "CMDB Viewer".into(),
            email: "cmdb-viewer@example.test".into(),
            password_hash: ferrum_core::auth::hash_password("ViewerPass12!").unwrap(),
            active: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    state
        .db
        .assign_role(viewer_id, fr.id, role.id, true)
        .await
        .unwrap();
    let viewer_cookie = login_user_cookie(&client, &base, "cmdb-viewer", "ViewerPass12!").await;

    let linked_ci = state
        .db
        .list_cis()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.entity_path == "/root/corp/fr/" && c.name == "prd-db-01")
        .unwrap();
    let ticket_ids = state.db.list_ticket_ids_for_ci(linked_ci.id).await.unwrap();
    assert!(
        !ticket_ids.is_empty(),
        "demo seed should link at least one ticket to a FR CI"
    );
    let detail_resp = client
        .get(format!("{base}/cmdb/{}", linked_ci.id))
        .header("cookie", &viewer_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), 200);
    let detail_html = detail_resp.text().await.unwrap();
    for tid in ticket_ids {
        assert!(
            !detail_html.contains(&tid.to_string()),
            "non-technician must NOT see another requester's ticket {tid} on /cmdb/cis/{{id}}"
        );
    }
}
