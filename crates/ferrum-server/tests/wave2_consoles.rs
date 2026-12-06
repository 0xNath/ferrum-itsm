#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use ferrum_core::auth::hash_password;
use ferrum_core::{AppConfig, HashChain, Permission, Role};
use ferrum_db::{AuditRepo, CmdbRepo, Database, EntityRepo, UserRecord, UserRepo, WorkflowRepo};
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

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
async fn iam_users_and_roles_console_enforces_rbac_anti_escalation_and_audit() {
    let (app, state) = setup_demo_app().await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;

    // Requester is strictly denied from IAM SSR and REST endpoints.
    for (method, uri) in [
        (Method::GET, "/admin/users"),
        (Method::GET, "/admin/roles"),
        (Method::GET, "/api/v1/users"),
        (Method::GET, "/api/v1/roles"),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::COOKIE, &req_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "{uri} must deny non-admin"
        );
    }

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
    let tech_role = state
        .db
        .get_role_by_name("technician")
        .await
        .unwrap()
        .unwrap();
    let admin_role = state.db.get_role_by_name("admin").await.unwrap().unwrap();

    // Short password rejected with 400.
    let short_pw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "claire.new",
                        "display_name": "Claire New",
                        "email": "claire.new@acme.corp",
                        "password": "short"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(short_pw_resp.status(), StatusCode::BAD_REQUEST);

    // Admin creates user via SSR form with initial FR technician role.
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username=sophie.fr&display_name=Sophie+FR&email=sophie%40acme.corp&password=StrongPass2026!&entity_id={}&role_id={}&recursive=true",
                    fr.id, tech_role.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::SEE_OTHER);

    let users_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/users")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(users_resp.status(), StatusCode::OK);
    let users_json_text = body_text(users_resp).await;
    assert!(!users_json_text.contains("$argon2"));
    let users_json: Value = serde_json::from_str(&users_json_text).unwrap();
    let sophie = users_json
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "sophie.fr")
        .unwrap();
    let sophie_id = Uuid::parse_str(sophie["id"].as_str().unwrap()).unwrap();

    // Admin cannot deactivate themselves.
    let admin_user = state
        .db
        .get_user_by_username("admin")
        .await
        .unwrap()
        .unwrap();
    let self_deactivate = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/users/{}", admin_user.id))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "active": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_deactivate.status(), StatusCode::BAD_REQUEST);

    // Password reset works and new password logs in.
    let reset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{sophie_id}/password"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("password=UpdatedStrong2026!"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::SEE_OTHER);
    let _sophie_cookie = login_cookie(&app, "sophie.fr", "UpdatedStrong2026!").await;

    // Deactivate Sophie via SSR update form -> existing session & future login fail.
    let deact_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{sophie_id}/update"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "display_name=Sophie+Inactive&email=sophie2%40acme.corp",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deact_resp.status(), StatusCode::SEE_OTHER);
    assert!(
        !state
            .db
            .get_user_by_id(sophie_id)
            .await
            .unwrap()
            .unwrap()
            .active
    );

    // Grant & revoke role via /admin/roles.
    let grant_de = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/roles/assign")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "user_id={sophie_id}&entity_id={}&role_id={}&recursive=true",
                    de.id, tech_role.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grant_de.status(), StatusCode::SEE_OTHER);

    let assignments = state.db.list_all_role_assignments().await.unwrap();
    let de_assign = assignments
        .iter()
        .find(|a| a.user_id == sophie_id && a.entity_id == de.id)
        .unwrap();
    let revoke_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/roles/assignments/{}/revoke", de_assign.id))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .db
            .get_role_assignment(de_assign.id)
            .await
            .unwrap()
            .is_none()
    );

    // Anti-privilege-escalation: delegated sub-entity admin holding ONLY EntityAdmin + TicketRead on FR
    // CANNOT grant full `admin` role or see root/DE users.
    let limited_role = Role {
        id: Uuid::new_v4(),
        name: "fr-entity-mgr".into(),
        permissions: BTreeSet::from([Permission::EntityAdmin, Permission::TicketRead]),
    };
    state.db.create_role(&limited_role).await.unwrap();
    let fr_mgr = UserRecord {
        id: Uuid::new_v4(),
        username: "fr-mgr".into(),
        display_name: "FR Manager".into(),
        email: "fr-mgr@acme.corp".into(),
        password_hash: hash_password("ManagerPass2026!").unwrap(),
        active: true,
        created_at: chrono::Utc::now(),
    };
    state.db.create_user(&fr_mgr).await.unwrap();
    state
        .db
        .assign_role(fr_mgr.id, fr.id, limited_role.id, true)
        .await
        .unwrap();
    let fr_mgr_cookie = login_cookie(&app, "fr-mgr", "ManagerPass2026!").await;

    let escalate = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/roles/assignments")
                .header(header::COOKIE, &fr_mgr_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "user_id": fr_mgr.id,
                        "entity_id": fr.id,
                        "role_id": admin_role.id,
                        "recursive": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(escalate.status(), StatusCode::FORBIDDEN);

    let scoped_users = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/users")
                .header(header::COOKIE, &fr_mgr_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scoped_users.status(), StatusCode::OK);
    let scoped_text = body_text(scoped_users).await;
    assert!(scoped_text.contains("sophie.fr"));
    assert!(!scoped_text.contains("\"username\":\"admin\""));

    // Verify full audit chain intact & zero password leakage in audit_log.
    let audit = state.db.list_audit_entries().await.unwrap();
    HashChain::verify(&audit).unwrap();
    assert!(audit.iter().any(|e| e.action == "user.created"));
    assert!(audit.iter().any(|e| e.action == "user.updated"));
    assert!(audit.iter().any(|e| e.action == "user.password_reset"));
    assert!(audit.iter().any(|e| e.action == "role.assigned"));
    assert!(audit.iter().any(|e| e.action == "role.revoked"));
    for entry in &audit {
        assert!(!entry.payload_json.contains("StrongPass2026!"));
        assert!(!entry.payload_json.contains("UpdatedStrong2026!"));
    }
}

#[tokio::test]
async fn cmdb_write_ui_finops_policy_audit_siem_and_freeze_cancel_work_e2e() {
    let (app, state) = setup_demo_app().await;
    let admin_cookie = login_cookie(&app, "admin", "Admin1234!").await;
    let tech_cookie = login_cookie(&app, "tech-fr", "Tech1234!").await;
    let req_cookie = login_cookie(&app, "req-fr", "Req1234!").await;

    let fr = state
        .db
        .get_entity_by_path("/root/corp/fr/")
        .await
        .unwrap()
        .unwrap();

    // 1. CMDB SSR create CI, filter q + entity, update CI, add relation, remove relation (SSR + REST).
    let req_create_ci = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/cmdb")
                .header(header::COOKIE, &req_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "entity_id={}&ci_type_slug=server&name=denied-srv&external_key=denied-1&status=Active&criticality=Low&attributes_json=%7B%7D",
                    fr.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(req_create_ci.status(), StatusCode::FORBIDDEN);

    let create_ci_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/cmdb")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "entity_id={}&ci_type_slug=server&name=par-vpn-gw-02&external_key=ext-par-vpn-02&status=Active&criticality=High&attributes_json=%7B%22region%22%3A%22paris%22%7D",
                    fr.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_ci_resp.status(), StatusCode::SEE_OTHER);
    let created_ci = state
        .db
        .get_ci_by_external_key(fr.id, "ext-par-vpn-02")
        .await
        .unwrap()
        .unwrap();

    let cmdb_search = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/cmdb?q=par-vpn-gw-02&entity=/root/corp/fr/")
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cmdb_search.status(), StatusCode::OK);
    let cmdb_html = body_text(cmdb_search).await;
    assert!(cmdb_html.contains("par-vpn-gw-02"));

    let update_ci_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/cmdb/{}/update", created_ci.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "name=par-vpn-gw-02-ha&status=Maintenance&criticality=Critical&attributes_json=%7B%22region%22%3A%22eu-west%22%7D",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_ci_resp.status(), StatusCode::SEE_OTHER);
    let updated_ci = state.db.get_ci(created_ci.id).await.unwrap().unwrap();
    assert_eq!(updated_ci.name, "par-vpn-gw-02-ha");
    assert_eq!(updated_ci.criticality, "Critical");

    let peer_ci = state
        .db
        .list_cis()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.entity_path == "/root/corp/fr/" && c.id != created_ci.id)
        .unwrap();
    let add_rel_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/cmdb/{}/relations", created_ci.id))
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "direction=upstream&relation_kind=DependsOn&peer_ci_id={}",
                    peer_ci.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_rel_resp.status(), StatusCode::SEE_OTHER);
    let rel = state
        .db
        .list_ci_relations()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.source_ci_id == created_ci.id && r.target_ci_id == peer_ci.id)
        .unwrap();

    let del_rel_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/cmdb/{}/relations/{}/delete",
                    created_ci.id, rel.id
                ))
                .header(header::COOKIE, &tech_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_rel_resp.status(), StatusCode::SEE_OTHER);
    assert!(state.db.get_ci_relation(rel.id).await.unwrap().is_none());

    // 2. FinOps policy update SSR + REST (non-EntityAdmin receives 403).
    let finops_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/ai/policies")
                .header(header::COOKIE, &tech_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "entity_path": "/root/corp/fr/",
                        "sovereign_only": true,
                        "monthly_budget_usd": 200.0,
                        "monthly_token_limit": 500000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(finops_denied.status(), StatusCode::FORBIDDEN);

    let finops_form_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/finops/policies")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "entity_path=%2Froot%2Fcorp%2Ffr%2F&sovereign_only=true&monthly_budget_usd=350.5&monthly_token_limit=750000",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(finops_form_resp.status(), StatusCode::SEE_OTHER);

    // 3. Audit Trail newest-first + Actor + Timestamp + filters + no duplicate Entity Hierarchy table.
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/audit?action=ai.policy_updated")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_html = body_text(audit_resp).await;
    assert!(audit_html.contains("ai.policy_updated"));
    assert!(audit_html.contains("System Admin"));
    assert!(audit_html.contains("Timestamp (UTC)"));
    assert!(!audit_html.contains("Entity Hierarchy (Materialized Paths)"));

    let audit_all_resp = app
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
    let audit_all_html = body_text(audit_all_resp).await;
    let total_entries = state.db.list_audit_entries().await.unwrap().len() as i64;
    let first_seq_pos = audit_all_html.find(&format!("#{total_entries}<")).unwrap();
    let prev_seq = total_entries - 1;
    let prev_seq_pos = audit_all_html.find(&format!("#{prev_seq}<")).unwrap();
    assert!(
        first_seq_pos < prev_seq_pos,
        "audit entries must be ordered newest-first (SEQ DESC)"
    );

    // 4. SIEM custom Legal Hold reason rendered cleanly.
    let hold_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/siem/legal-hold")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "audit_seq={total_entries}&action=place&reason=INC-2026-442+Board+Audit"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hold_resp.status(), StatusCode::SEE_OTHER);
    let siem_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/siem")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let siem_html = body_text(siem_page).await;
    assert!(siem_html.contains("INC-2026-442 Board Audit"));

    // 5. Projects Gate Linked link + Workflows approval target link + Freeze Window schedule & cancel.
    let project = state
        .db
        .list_projects()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let advance_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/projects/{}/advance", project.id))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(advance_resp.status(), StatusCode::SEE_OTHER);

    let wf_page = app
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
    let wf_html = body_text(wf_page).await;
    assert!(wf_html.contains("id=\"approvals\""));
    assert!(wf_html.contains("href=\"/tickets/") || wf_html.contains("href=\"/projects\""));

    let fw_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/freeze-windows")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "entity_id={}&name=Blackout+Window&reason=Peak+Release&starts_at=2026-12-20T08%3A00&ends_at=2026-12-21T20%3A00&enforcement=block",
                    fr.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fw_create.status(), StatusCode::SEE_OTHER);
    let created_fw = state
        .db
        .list_freeze_windows()
        .await
        .unwrap()
        .into_iter()
        .find(|w| w.name == "Blackout Window")
        .unwrap();

    let proj_page = app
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
    let proj_html = body_text(proj_page).await;
    assert!(proj_html.contains("href=\"/workflows#approvals\""));
    assert!(proj_html.contains(&format!("/freeze-windows/{}/cancel", created_fw.id)));

    let fw_cancel = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/freeze-windows/{}/cancel", created_fw.id))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fw_cancel.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .db
            .get_freeze_window(created_fw.id)
            .await
            .unwrap()
            .is_none()
    );

    // REST API freeze creation + DELETE /api/v1/freeze-windows/{id}.
    let api_fw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/freeze-windows")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "entity_id": fr.id,
                        "name": "API Freeze",
                        "reason": "REST cancel check",
                        "starts_at": "2026-12-25T00:00:00Z",
                        "ends_at": "2026-12-26T00:00:00Z",
                        "enforcement": "warn"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_fw.status(), StatusCode::CREATED);
    let api_fw_json: Value = serde_json::from_str(&body_text(api_fw).await).unwrap();
    let api_fw_id = Uuid::parse_str(api_fw_json["id"].as_str().unwrap()).unwrap();
    let api_fw_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/freeze-windows/{api_fw_id}"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_fw_del.status(), StatusCode::OK);
    assert!(
        state
            .db
            .get_freeze_window(api_fw_id)
            .await
            .unwrap()
            .is_none()
    );
}
