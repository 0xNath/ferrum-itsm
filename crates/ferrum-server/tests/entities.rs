#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use ferrum_core::auth::hash_password;
use ferrum_core::{AppConfig, Entity, EntityPath, HashChain, Permission, Role};
use ferrum_db::{AuditRepo, Database, EntityRepo, UserRecord, UserRepo};
use ferrum_server::build_router;
use ferrum_server::seed::{BootstrapAdminInput, bootstrap_admin, generate_random_password};
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_clean_app() -> (axum::Router, AppState, String) {
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    let db = Database::connect(&cfg.database.url, 1).await.unwrap();
    let pw = generate_random_password();
    bootstrap_admin(
        &db,
        BootstrapAdminInput {
            username: "admin".into(),
            display_name: "System Administrator".into(),
            email: "admin@example.org".into(),
            password: pw.clone(),
        },
    )
    .await
    .unwrap();
    let state = AppState::new(cfg, db);
    let app = build_router(state.clone());
    (app, state, pw)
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

async fn create_scoped_user(
    db: &Database,
    username: &str,
    entity_id: Uuid,
    permissions: BTreeSet<Permission>,
    recursive: bool,
) -> String {
    let pw = generate_random_password();
    let uid = Uuid::new_v4();
    db.create_user(&UserRecord {
        id: uid,
        username: username.into(),
        display_name: username.into(),
        email: format!("{username}@example.org"),
        password_hash: hash_password(&pw).unwrap(),
        active: true,
        created_at: Utc::now(),
    })
    .await
    .unwrap();

    let role = Role {
        id: Uuid::new_v4(),
        name: format!("role-{username}-{}", Uuid::new_v4().simple()),
        permissions,
    };
    db.create_role(&role).await.unwrap();
    db.assign_role(uid, entity_id, role.id, recursive)
        .await
        .unwrap();
    pw
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn entity_rest_create_rename_validation_conflict_and_audit_chain() {
    let (app, state, admin_pw) = setup_clean_app().await;
    let admin_cookie = login_cookie(&app, "admin", &admin_pw).await;

    let root = state
        .db
        .get_entity_by_path("/root/")
        .await
        .unwrap()
        .expect("/root/ must exist after bootstrap");

    // 1. Valid child creation returns 201 Created and materialized path /root/acme/.
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/entities")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "parent_id": root.id,
                        "slug": "acme",
                        "name": "  Acme Corp  "
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = body_json(create_resp).await;
    assert_eq!(created["slug"], "acme");
    assert_eq!(created["name"], "Acme Corp");
    assert_eq!(created["path"], "/root/acme/");
    assert_eq!(created["parent_id"], root.id.to_string());
    let acme_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    // 2. Duplicate path returns 409 Conflict.
    let dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/entities")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "parent_id": root.id,
                        "slug": "acme",
                        "name": "Duplicate Acme"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // 3. Invalid slug & invalid/empty/oversized names return 400 Bad Request.
    for (slug, name) in [
        ("Bad_Slug", "Valid Name"),
        ("-leading", "Valid Name"),
        ("valid-slug", "   "),
        ("valid-slug", &"a".repeat(121)),
    ] {
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/entities")
                    .header(header::COOKIE, &admin_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "parent_id": root.id,
                            "slug": slug,
                            "name": name,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bad.status(),
            StatusCode::BAD_REQUEST,
            "slug={slug:?} name_len={} must fail with 400",
            name.len()
        );
    }

    // 4. PATCH rename updates display name while keeping slug and materialized path immutable.
    let rename_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/entities/{acme_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "Acme Holding" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_resp.status(), StatusCode::OK);
    let renamed = body_json(rename_resp).await;
    assert_eq!(renamed["name"], "Acme Holding");
    assert_eq!(renamed["slug"], "acme");
    assert_eq!(renamed["path"], "/root/acme/");

    // 5. GET /api/v1/entities reflects the created + renamed entity.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/entities")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list = body_json(list_resp).await;
    let items = list.as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|e| e["path"] == "/root/acme/" && e["name"] == "Acme Holding")
    );

    // 6. Both entity.created and entity.renamed are recorded and the SHA-256 audit chain verifies.
    let entries = state.db.list_audit_entries().await.unwrap();
    HashChain::verify(&entries).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.action == "entity.created" && e.entity_path == "/root/acme/")
    );
    assert!(
        entries
            .iter()
            .any(|e| e.action == "entity.renamed" && e.entity_path == "/root/acme/")
    );
}

#[tokio::test]
async fn entity_rbac_isolates_unprivileged_and_sub_entity_administrators() {
    let (app, state, admin_pw) = setup_clean_app().await;
    let _admin_cookie = login_cookie(&app, "admin", &admin_pw).await;

    let root = state
        .db
        .get_entity_by_path("/root/")
        .await
        .unwrap()
        .unwrap();
    let acme = Entity {
        id: Uuid::new_v4(),
        parent_id: Some(root.id),
        slug: "acme".into(),
        name: "Acme Corp".into(),
        path: EntityPath::parse("/root/acme/").unwrap(),
        created_at: Utc::now(),
    };
    state.db.create_entity(&acme).await.unwrap();

    // Requester without entity:admin must receive 403 everywhere.
    let req_pw = create_scoped_user(
        &state.db,
        "req_user",
        acme.id,
        BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
        false,
    )
    .await;
    let req_cookie = login_cookie(&app, "req_user", &req_pw).await;

    for (method, uri, body) in [
        (Method::GET, "/admin/entities", None),
        (
            Method::POST,
            "/api/v1/entities",
            Some(json!({ "parent_id": acme.id, "slug": "sub", "name": "Sub" }).to_string()),
        ),
        (
            Method::PATCH,
            "/api/v1/entities/00000000-0000-0000-0000-000000000000",
            Some(json!({ "name": "Nope" }).to_string()),
        ),
    ] {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, &req_cookie);
        let req = if let Some(json_body) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            builder.body(Body::from(json_body)).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // Sub-entity admin scoped recursively to /root/acme/ can manage /root/acme/ and children,
    // but cannot touch /root/ or see /root/ in /admin/entities.
    let sub_pw = create_scoped_user(
        &state.db,
        "acme_admin",
        acme.id,
        BTreeSet::from([Permission::EntityAdmin]),
        true,
    )
    .await;
    let sub_cookie = login_cookie(&app, "acme_admin", &sub_pw).await;

    // Cannot create under /root/ -> 403 Forbidden.
    let forbidden_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/entities")
                .header(header::COOKIE, &sub_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "parent_id": root.id, "slug": "other", "name": "Other" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_create.status(), StatusCode::FORBIDDEN);

    // Cannot rename /root/ -> 403 Forbidden.
    let forbidden_rename = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/entities/{}", root.id))
                .header(header::COOKIE, &sub_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "Root Hack" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_rename.status(), StatusCode::FORBIDDEN);

    // Can create child under /root/acme/ -> 201 Created.
    let allowed_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/entities")
                .header(header::COOKIE, &sub_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "parent_id": acme.id, "slug": "fr", "name": "Acme France" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_create.status(), StatusCode::CREATED);

    // /admin/entities SSR shows /root/acme/ and /root/acme/fr/, and excludes out-of-scope /root/.
    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/entities")
                .header(header::COOKIE, &sub_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_text(page).await;
    assert!(html.contains("/root/acme/"));
    assert!(html.contains("/root/acme/fr/"));
    assert!(!html.contains(&root.id.to_string()));
    assert!(!html.contains("<td class=\"mono\">/root/</td>"));
    assert!(!html.contains(&format!(">{}</", root.name)));
}

#[tokio::test]
async fn entity_ssr_ui_roundtrip_and_accurate_error_status() {
    let (app, state, admin_pw) = setup_clean_app().await;
    let admin_cookie = login_cookie(&app, "admin", &admin_pw).await;
    let root = state
        .db
        .get_entity_by_path("/root/")
        .await
        .unwrap()
        .unwrap();

    // Unauthenticated GET /admin/entities redirects to /login.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/entities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::SEE_OTHER);

    // SSR POST /admin/entities creates child entity and redirects.
    let create_form = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/entities")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "parent_id={}&slug=ops&name=Operations+Team",
                    root.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_form.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        create_form
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/admin/entities"
    );

    let ops = state
        .db
        .get_entity_by_path("/root/ops/")
        .await
        .unwrap()
        .expect("ops entity created via SSR form");
    assert_eq!(ops.name, "Operations Team");

    // SSR POST duplicate returns 409 Conflict HTML with error banner (not silent 200 or 500).
    let dup_form = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/entities")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "parent_id={}&slug=ops&name=Operations+Team",
                    root.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_form.status(), StatusCode::CONFLICT);
    let dup_html = body_text(dup_form).await;
    assert!(dup_html.contains("already exists"));

    // SSR POST /admin/entities/{id}/rename updates display name cleanly.
    let rename_form = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/entities/{}/rename", ops.id))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("name=Global+Operations"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_form.status(), StatusCode::SEE_OTHER);

    let updated = state.db.get_entity(ops.id).await.unwrap().unwrap();
    assert_eq!(updated.name, "Global Operations");
}
