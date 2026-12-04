#![forbid(unsafe_code)]

//! OIDC (mock IdP), ACL-first search endpoints and the role-adapted UI.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use ferrum_core::{AppConfig, IdTokenClaims, OidcConfig, OidcError, OidcGroupMapping, Pkce};
use ferrum_db::{AuditRepo, Database, UserRepo};
use ferrum_server::build_router;
use ferrum_server::oidc::OidcClient;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const ISSUER: &str = "https://idp.example.test";
const CLIENT_ID: &str = "ferrum-itsm";

/// Stand-in IdP: the "authorization code" carries the claims to return, so each test
/// decides exactly what the IdP says (nonce echo, subject, groups).
#[derive(Default)]
struct MockOidc {
    verifiers: Mutex<Vec<String>>,
}

#[async_trait]
impl OidcClient for MockOidc {
    async fn authorization_endpoint(&self) -> Result<String, OidcError> {
        Ok("https://idp.example.test/authorize".into())
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<IdTokenClaims, OidcError> {
        self.verifiers
            .lock()
            .unwrap()
            .push(code_verifier.to_string());
        let mut nonce = String::new();
        let mut sub = String::from("sub-default");
        let mut groups: Vec<String> = Vec::new();
        for part in code.split(';') {
            if let Some(v) = part.strip_prefix("nonce=") {
                nonce = v.to_string();
            } else if let Some(v) = part.strip_prefix("sub=") {
                sub = v.to_string();
            } else if let Some(v) = part.strip_prefix("groups=") {
                groups = v
                    .split(',')
                    .filter(|g| !g.is_empty())
                    .map(str::to_string)
                    .collect();
            }
        }
        Ok(serde_json::from_value(json!({
            "iss": ISSUER,
            "sub": sub,
            "aud": CLIENT_ID,
            "exp": (Utc::now() + Duration::minutes(5)).timestamp(),
            "nonce": nonce,
            "email": format!("{sub}@corp.example.test"),
            "name": format!("User {sub}"),
            "preferred_username": sub,
            "groups": groups,
        }))
        .unwrap())
    }
}

fn oidc_config(default_entity: Option<&str>) -> OidcConfig {
    OidcConfig {
        enabled: true,
        issuer_url: ISSUER.into(),
        client_id: CLIENT_ID.into(),
        redirect_uri: "https://itsm.example.test/auth/oidc/callback".into(),
        client_secret: None,
        authorization_endpoint: None,
        token_endpoint: None,
        scopes: "openid profile email".into(),
        groups_claim: "groups".into(),
        default_entity_path: default_entity.map(str::to_string),
        default_role: "requester".into(),
        group_mappings: vec![
            OidcGroupMapping {
                claim_value: "itsm-techs-fr".into(),
                entity_path: "/root/corp/fr/".into(),
                role: "technician".into(),
                recursive: true,
            },
            OidcGroupMapping {
                claim_value: "itsm-admins".into(),
                entity_path: "/root/".into(),
                role: "admin".into(),
                recursive: true,
            },
        ],
    }
}

async fn spawn(oidc: Option<OidcConfig>) -> (String, AppState, Arc<MockOidc>) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    if let Some(o) = oidc.clone() {
        cfg.auth.oidc = Some(o);
    }
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let mock = Arc::new(MockOidc::default());
    let mut state = AppState::new(cfg, db);
    if oidc.is_some() {
        state = state.with_oidc_client(mock.clone());
    }
    seed_demo(&state).await.unwrap();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state, mock)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap()
}

fn location(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("location")
        .expect("location header")
        .to_str()
        .unwrap()
        .to_string()
}

fn set_cookies(resp: &reqwest::Response) -> Vec<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_string()
}

async fn password_cookie(c: &reqwest::Client, base: &str, user: &str, pass: &str) -> String {
    let resp = c
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": user, "password": pass }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    cookie_pair(&set_cookies(&resp)[0])
}

struct Started {
    state: String,
    nonce: String,
    challenge: String,
    tx_cookie: String,
}

async fn begin_login(c: &reqwest::Client, base: &str) -> Started {
    let resp = c
        .get(format!("{base}/auth/oidc/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let url = url::Url::parse(&location(&resp)).unwrap();
    assert_eq!(url.host_str(), Some("idp.example.test"));
    let q: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"].len(), 43);
    assert!(q["scope"].contains("openid"));

    let cookies = set_cookies(&resp);
    let tx = cookies
        .iter()
        .find(|c| c.starts_with("ferrum_oidc_tx="))
        .expect("transaction cookie");
    assert!(tx.contains("HttpOnly"));
    assert!(tx.contains("SameSite=Lax"));
    assert!(tx.contains("Max-Age=300"));
    Started {
        state: q["state"].clone(),
        nonce: q["nonce"].clone(),
        challenge: q["code_challenge"].clone(),
        tx_cookie: cookie_pair(tx),
    }
}

async fn callback(
    c: &reqwest::Client,
    base: &str,
    code: &str,
    state: &str,
    cookie: Option<&str>,
) -> reqwest::Response {
    let mut req = c
        .get(format!("{base}/auth/oidc/callback"))
        .query(&[("code", code), ("state", state)]);
    if let Some(cookie) = cookie {
        req = req.header("cookie", cookie);
    }
    req.send().await.unwrap()
}

fn session_of(resp: &reqwest::Response) -> Option<String> {
    set_cookies(resp)
        .iter()
        .find(|c| c.starts_with("ferrum_session=") && !c.contains("Max-Age=0"))
        .map(|c| cookie_pair(c))
}

#[tokio::test]
async fn oidc_login_redirects_with_pkce_s256_and_signed_transaction_cookie() {
    let (base, _state, _mock) = spawn(Some(oidc_config(Some("/root/corp/fr/")))).await;
    let c = client();
    let a = begin_login(&c, &base).await;
    let b = begin_login(&c, &base).await;
    assert_ne!(a.state, b.state, "state must be random per attempt");
    assert_ne!(a.nonce, b.nonce, "nonce must be random per attempt");
    assert_ne!(a.state, a.nonce);

    let page = c.get(format!("{base}/login")).send().await.unwrap();
    assert!(page.text().await.unwrap().contains("Sign in with SSO"));
}

#[tokio::test]
async fn oidc_disabled_hides_sso_button_and_routes() {
    let (base, _state, _mock) = spawn(None).await;
    let c = client();
    let page = c.get(format!("{base}/login")).send().await.unwrap();
    assert!(!page.text().await.unwrap().contains("Sign in with SSO"));
    assert_eq!(
        c.get(format!("{base}/auth/oidc/login"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        c.get(format!("{base}/auth/oidc/callback?code=x&state=y"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn oidc_callback_jit_provisions_maps_groups_and_resyncs_on_every_login() {
    let (base, state, mock) = spawn(Some(oidc_config(Some("/root/corp/fr/")))).await;
    let c = client();
    let users_before = state.db.list_users().await.unwrap().len();

    // First login: member of the FR technician group -> JIT user + recursive technician.
    let s = begin_login(&c, &base).await;
    let code = format!("nonce={};sub=jane;groups=itsm-techs-fr,noise", s.nonce);
    let resp = callback(&c, &base, &code, &s.state, Some(&s.tx_cookie)).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        location(&resp),
        "/tickets",
        "technicians land on the console"
    );
    let session = session_of(&resp).expect("session cookie");
    assert!(
        set_cookies(&resp)
            .iter()
            .any(|c| c.starts_with("ferrum_oidc_tx=;") && c.contains("Max-Age=0")),
        "transaction cookie is cleared"
    );

    // PKCE: the verifier sent to the token endpoint matches the S256 challenge.
    let verifier = mock.verifiers.lock().unwrap().last().cloned().unwrap();
    assert_eq!(Pkce::challenge_for(&verifier), s.challenge);

    assert_eq!(state.db.list_users().await.unwrap().len(), users_before + 1);
    let user = state
        .db
        .get_user_by_username("jane")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.display_name, "User jane");
    assert_eq!(user.password_hash, "!sso");

    // Entity isolation applies to the mapped scope: FR only (1 seeded FR ticket).
    let tickets: Vec<Value> = c
        .get(format!("{base}/api/v1/tickets"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tickets.len(), 1);
    assert_eq!(tickets[0]["entity_path"], "/root/corp/fr/");

    // The login and the provisioning are audited and the chain stays valid.
    let entries = state.db.list_audit_entries().await.unwrap();
    assert!(entries.iter().any(|e| e.action == "user.jit_provision"));
    assert!(entries.iter().any(|e| e.action == "auth.oidc_login"));
    ferrum_core::HashChain::verify(&entries).unwrap();

    // SSO users cannot use the local password form.
    let local = c
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "jane", "password": "!sso" }))
        .send()
        .await
        .unwrap();
    assert_eq!(local.status(), 401);

    // Second login after the IdP removed the group: same user, role re-synced to the
    // requester fallback, landing page follows.
    let s = begin_login(&c, &base).await;
    let code = format!("nonce={};sub=jane;groups=", s.nonce);
    let resp = callback(&c, &base, &code, &s.state, Some(&s.tx_cookie)).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(location(&resp), "/portal", "requesters land on the portal");
    let session = session_of(&resp).unwrap();
    assert_eq!(state.db.list_users().await.unwrap().len(), users_before + 1);
    let me = state
        .db
        .get_user_by_username("jane")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(me.id, user.id, "no duplicate account");
    let assignments = state.db.list_role_assignments(me.id).await.unwrap();
    assert_eq!(assignments.len(), 1);
    assert!(!assignments[0].recursive);
    assert!(
        !assignments[0]
            .permissions
            .contains(&ferrum_core::Permission::TicketAssign)
    );
    // The console now bounces her to the portal.
    let console = c
        .get(format!("{base}/tickets"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(console.status(), 303);
    assert_eq!(location(&console), "/portal");
}

#[tokio::test]
async fn oidc_callback_rejects_state_nonce_cookie_and_provider_errors() {
    let (base, state, _mock) = spawn(Some(oidc_config(Some("/root/corp/fr/")))).await;
    let c = client();

    // state mismatch
    let s = begin_login(&c, &base).await;
    let code = format!("nonce={};sub=evil", s.nonce);
    let resp = callback(&c, &base, &code, "forged-state", Some(&s.tx_cookie)).await;
    assert_eq!(resp.status(), 400);
    assert!(session_of(&resp).is_none());

    // nonce mismatch (replayed / swapped ID token)
    let s = begin_login(&c, &base).await;
    let resp = callback(
        &c,
        &base,
        "nonce=someone-elses;sub=evil",
        &s.state,
        Some(&s.tx_cookie),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(session_of(&resp).is_none());

    // no transaction cookie at all (login CSRF)
    let s = begin_login(&c, &base).await;
    let code = format!("nonce={};sub=evil", s.nonce);
    let resp = callback(&c, &base, &code, &s.state, None).await;
    assert_eq!(resp.status(), 400);

    // tampered transaction cookie
    let tampered = format!("{}0", s.tx_cookie);
    let resp = callback(&c, &base, &code, &s.state, Some(&tampered)).await;
    assert_eq!(resp.status(), 400);

    // error returned by the IdP
    let resp = c
        .get(format!("{base}/auth/oidc/callback?error=access_denied"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    assert!(
        state
            .db
            .get_user_by_username("evil")
            .await
            .unwrap()
            .is_none(),
        "rejected logins must not provision anybody"
    );
}

#[tokio::test]
async fn oidc_user_without_mapping_and_without_default_entity_is_refused() {
    let (base, _state, _mock) = spawn(Some(oidc_config(None))).await;
    let c = client();
    let s = begin_login(&c, &base).await;
    let code = format!("nonce={};sub=stranger;groups=unrelated", s.nonce);
    let resp = callback(&c, &base, &code, &s.state, Some(&s.tx_cookie)).await;
    assert_eq!(resp.status(), 403);
    assert!(session_of(&resp).is_none());
}

#[tokio::test]
async fn search_api_is_acl_first_and_never_matches_private_followups() {
    let (base, _state, _mock) = spawn(None).await;
    let c = client();
    let admin = password_cookie(&c, &base, "admin", "Admin1234!").await;
    let tech_fr = password_cookie(&c, &base, "tech-fr", "Tech1234!").await;
    let tech_de = password_cookie(&c, &base, "tech-de", "Tech1234!").await;
    let req_fr = password_cookie(&c, &base, "req-fr", "Req1234!").await;

    let search = |cookie: String, query: &'static str| {
        let c = c.clone();
        let base = base.clone();
        async move {
            let resp = c
                .get(format!("{base}/api/v1/tickets?{query}"))
                .header("cookie", cookie)
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }
    };
    let count = |v: &Value| v.as_array().map(Vec::len).unwrap_or(0);

    // Cross-entity isolation.
    let (_, body) = search(tech_fr.clone(), "q=vpn").await;
    assert_eq!(count(&body), 1);
    let (_, body) = search(tech_de.clone(), "q=vpn").await;
    assert_eq!(count(&body), 0, "tech-de must not find FR tickets");
    let (_, body) = search(req_fr.clone(), "q=berlin").await;
    assert_eq!(count(&body), 0, "req-fr must not find DE tickets");
    let (_, body) = search(admin.clone(), "q=berlin").await;
    assert_eq!(count(&body), 1);

    // The seeded private note mentions "BGP"; the public one mentions "ISP".
    for cookie in [&admin, &tech_fr, &req_fr] {
        let (_, body) = search(cookie.clone(), "q=bgp").await;
        assert_eq!(
            count(&body),
            0,
            "private followup text must not be searchable"
        );
    }
    let (_, body) = search(req_fr.clone(), "q=isp").await;
    assert_eq!(count(&body), 1, "public followups are searchable");

    // Filters and quick views.
    let (_, body) = search(admin.clone(), "view=unassigned").await;
    assert_eq!(count(&body), 2);
    let (_, body) = search(admin.clone(), "status=New&priority=Critical").await;
    assert_eq!(count(&body), 1);
    let (_, body) = search(admin.clone(), "kind=Change").await;
    assert_eq!(count(&body), 1);
    let (_, body) = search(tech_fr.clone(), "view=mine").await;
    assert_eq!(count(&body), 0, "tech-fr neither opened nor owns a ticket");
    let (status, _) = search(admin.clone(), "status=Bogus").await;
    assert_eq!(status, 400);
    let (status, _) = search(admin.clone(), "view=Bogus").await;
    assert_eq!(status, 400);

    // Anonymous callers get nothing.
    let resp = c
        .get(format!("{base}/api/v1/tickets?q=vpn"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn console_and_portal_adapt_to_the_role() {
    let (base, _state, _mock) = spawn(None).await;
    let c = client();

    // Landing page after a password login depends on the permissions.
    let login = |user: &'static str, pass: &'static str| {
        let c = c.clone();
        let base = base.clone();
        async move {
            c.post(format!("{base}/login"))
                .form(&[("username", user), ("password", pass)])
                .send()
                .await
                .unwrap()
        }
    };
    let resp = login("req-fr", "Req1234!").await;
    assert_eq!(location(&resp), "/portal");
    let resp = login("tech-fr", "Tech1234!").await;
    assert_eq!(location(&resp), "/tickets");
    let resp = login("admin", "Admin1234!").await;
    assert_eq!(location(&resp), "/tickets");

    let req_fr = password_cookie(&c, &base, "req-fr", "Req1234!").await;
    let tech_fr = password_cookie(&c, &base, "tech-fr", "Tech1234!").await;
    let tech_de = password_cookie(&c, &base, "tech-de", "Tech1234!").await;
    let admin = password_cookie(&c, &base, "admin", "Admin1234!").await;

    // The console is for technicians; requesters are sent to the portal.
    let resp = c
        .get(format!("{base}/tickets"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(location(&resp), "/portal");

    // Console: quick-view tabs, search toolbar, switcher to the portal.
    let page = c
        .get(format!("{base}/tickets?view=unassigned"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "pill-tabs",
        "My Tickets",
        "SLA At Risk",
        "ticket-filters",
        "/portal",
    ] {
        assert!(page.contains(needle), "console should contain {needle}");
    }
    assert!(page.contains("Paris VPN"));
    assert!(
        !page.contains("Berlin"),
        "no cross-entity rows in the console"
    );
    assert!(!page.contains("BGP"));

    // Non-JS fallback + JS endpoint: filtered rows fragment.
    let rows = c
        .get(format!("{base}/tickets/rows?q=vpn"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(rows.starts_with("<table><tbody>"));
    assert!(rows.contains("Paris VPN"));
    let rows = c
        .get(format!("{base}/tickets/rows?q=vpn"))
        .header("cookie", &tech_de)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!rows.contains("Paris VPN"));
    assert_eq!(
        c.get(format!("{base}/tickets/rows"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Portal: submit a request.
    let fr_entity: Value = {
        let list: Vec<Value> = c
            .get(format!("{base}/api/v1/entities"))
            .header("cookie", &req_fr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        list.into_iter()
            .find(|e| e["path"] == "/root/corp/fr/")
            .unwrap()
    };
    let portal = c
        .get(format!("{base}/portal"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(portal.contains("Report an incident"));
    assert!(portal.contains("My Tickets"));
    assert!(
        !portal.contains("Paris VPN"),
        "seeded tickets are not req-fr's own"
    );
    assert!(
        !portal.contains("Technician Console"),
        "no console link for requesters"
    );

    let resp = c
        .post(format!("{base}/portal"))
        .header("cookie", &req_fr)
        .form(&[
            ("entity_id", fr_entity["id"].as_str().unwrap()),
            ("kind", "Incident"),
            ("urgency", "High"),
            ("title", "Badge reader broken"),
            ("description", "Cannot enter the office"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let detail_url = location(&resp);
    assert!(detail_url.starts_with("/portal/tickets/"));
    let ticket_id = detail_url.rsplit('/').next().unwrap().to_string();

    // A technician adds a private note and a public reply.
    for (body, private) in [
        ("TOPSECRETNOTE rotate the badge keys", true),
        ("We are on it", false),
    ] {
        let resp = c
            .post(format!("{base}/api/v1/tickets/{ticket_id}/followups"))
            .header("cookie", &tech_fr)
            .json(&json!({ "body": body, "is_private": private }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
    }

    // Requester detail: public conversation only, SLA indicator, zero technician controls.
    for cookie in [&req_fr, &tech_fr] {
        let page = c
            .get(format!("{base}{detail_url}"))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(page.contains("Badge reader broken"));
        assert!(page.contains("We are on it"));
        assert!(
            !page.contains("TOPSECRETNOTE"),
            "private notes never reach the portal"
        );
        assert!(page.contains("sla-"));
        assert!(!page.contains("Transition Status"));
        assert!(!page.contains("is_private"));
    }

    // Live cards: only my own tickets.
    let cards = c
        .get(format!("{base}/portal/cards"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cards.contains("Badge reader broken"));
    assert!(!cards.contains("Paris VPN"));
    assert!(!cards.contains("TOPSECRETNOTE"));

    // Searching never surfaces the private note, even for the technician.
    let resp: Vec<Value> = c
        .get(format!("{base}/api/v1/tickets?q=TOPSECRETNOTE"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(resp.is_empty());

    // A requester cannot open somebody else's ticket through the portal ...
    let all: Vec<Value> = c
        .get(format!("{base}/api/v1/tickets?q=vpn"))
        .header("cookie", &admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let foreign = all[0]["id"].as_str().unwrap();
    let resp = c
        .get(format!("{base}/portal/tickets/{foreign}"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    // ... nor reply to it.
    let resp = c
        .post(format!("{base}/portal/tickets/{foreign}/reply"))
        .header("cookie", &req_fr)
        .form(&[("body", "hello")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // Technicians get a switcher to the portal and back.
    let portal = c
        .get(format!("{base}/portal"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(portal.contains("Technician Console"));
}

#[tokio::test]
async fn static_js_uses_dom_apis_only() {
    let (base, _state, _mock) = spawn(None).await;
    let js = client()
        .get(format!("{base}/static/js/app.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(js.contains("DOMParser"));
    assert!(js.contains("replaceChildren"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));
}
