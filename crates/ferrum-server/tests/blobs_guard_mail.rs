#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::Utc;
use ferrum_blobs::LocalFsBlobStore;
use ferrum_core::AppConfig;
use ferrum_core::config::{MailIngestConfig, SmtpMailConfig};
use ferrum_db::Database;
use ferrum_mail::{MockMailSender, sign_ingest_payload};
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use reqwest::multipart;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const INGEST_SECRET: &str = "test-mail-ingest-hmac-secret-32chars";

async fn spawn_server(policy: &str) -> (String, AppState, Arc<MockMailSender>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = AppConfig::default();
    cfg.database.url = "sqlite::memory:".into();
    cfg.storage.local_path = dir.path().to_string_lossy().into_owned();
    cfg.secret_guard.policy = policy.to_string();
    cfg.mail.smtp = Some(SmtpMailConfig {
        enabled: false,
        host: "smtp.example.test".into(),
        port: 587,
        username: None,
        password: None,
        from: "itsm@ferrum.test".into(),
        message_id_domain: "ferrum.test".into(),
        implicit_tls: false,
    });
    cfg.mail.ingest = Some(MailIngestConfig {
        enabled: true,
        secret: INGEST_SECRET.into(),
        default_entity_path: "/root/corp/fr/".into(),
        max_skew_secs: 300,
    });

    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    let mail_mock = Arc::new(MockMailSender::new());
    let state = AppState::new(cfg, db)
        .with_blob_store(Arc::new(LocalFsBlobStore::new(dir.path(), 1024 * 1024)))
        .with_mail_sender(mail_mock.clone());
    seed_demo(&state).await.unwrap();
    // Clear any emails sent during seeding (if any).
    mail_mock.clear().await;

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state, mail_mock, dir)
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
async fn attachments_secret_guard_and_cross_entity_rbac() {
    let (base, _state, _mail, _dir) = spawn_server("redact").await;
    let client = reqwest::Client::new();

    let tech_fr = login_cookie(&client, &base, "tech-fr", "Tech1234!").await;
    let req_fr = login_cookie(&client, &base, "req-fr", "Req1234!").await;
    let tech_de = login_cookie(&client, &base, "tech-de", "Tech1234!").await;

    // Fetch FR entity id and have req-fr open a ticket containing a Corsican 2A NIR.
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

    let key_2a = 97 - (2_760_319_123_456u64 % 97);
    let nir = format!("2 76 03 2A 123 456 {key_2a:02}");
    let created: Value = client
        .post(format!("{base}/api/v1/tickets"))
        .header("cookie", &req_fr)
        .json(&json!({
            "entity_id": fr_id,
            "kind": "Incident",
            "impact": "Medium",
            "urgency": "Medium",
            "title": "Billing access issue",
            "description": format!("My NIR is {nir}, please check.")
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket_id = created["id"].as_str().unwrap();
    let desc = created["description"].as_str().unwrap();
    assert!(desc.contains("[REDACTED:NIR]"), "desc was: {desc}");
    assert!(!desc.contains("2A 123 456"));

    // Tech uploads a public .log attachment containing an IBAN and a GitHub PAT.
    let log_body =
        "iban=FR76 3000 6000 0112 3456 7890 189\ntoken=ghp_1234567890abcdef1234567890abcdef1234\n";
    let form = multipart::Form::new().part(
        "file",
        multipart::Part::bytes(log_body.as_bytes().to_vec())
            .file_name("diag.log")
            .mime_str("text/plain")
            .unwrap(),
    );
    let up_resp = client
        .post(format!("{base}/tickets/{ticket_id}/attachments"))
        .header("cookie", &tech_fr)
        .header("accept", "application/json")
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), 201);
    let pub_att: Value = up_resp.json().await.unwrap();
    assert_eq!(pub_att["redacted_count"].as_i64(), Some(2));
    let pub_att_id = pub_att["id"].as_str().unwrap();

    // Requester (ticket owner) can download the public attachment, and secrets are redacted.
    let dl = client
        .get(format!("{base}/attachments/{pub_att_id}"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), 200);
    assert!(
        dl.headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("attachment; filename=\"diag.log\"")
    );
    assert_eq!(
        dl.headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let dl_text = dl.text().await.unwrap();
    assert!(dl_text.contains("[REDACTED:IBAN]"));
    assert!(dl_text.contains("[REDACTED:TOKEN]"));
    assert!(!dl_text.contains("FR76"));
    assert!(!dl_text.contains("ghp_"));

    // Cross-entity tech-de MUST NOT download FR attachment.
    let cross = client
        .get(format!("{base}/attachments/{pub_att_id}"))
        .header("cookie", &tech_de)
        .send()
        .await
        .unwrap();
    assert_eq!(cross.status(), 403);

    // Tech uploads a PRIVATE attachment.
    let priv_form = multipart::Form::new().text("is_private", "true").part(
        "file",
        multipart::Part::bytes(b"internal debug dump".to_vec())
            .file_name("internal.txt")
            .mime_str("text/plain")
            .unwrap(),
    );
    let priv_resp = client
        .post(format!("{base}/tickets/{ticket_id}/attachments"))
        .header("cookie", &tech_fr)
        .header("accept", "application/json")
        .multipart(priv_form)
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), 201);
    let priv_att: Value = priv_resp.json().await.unwrap();
    let priv_att_id = priv_att["id"].as_str().unwrap();

    // Tech-fr can download private attachment; req-fr gets 403!
    let ok_priv = client
        .get(format!("{base}/attachments/{priv_att_id}"))
        .header("cookie", &tech_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_priv.status(), 200);

    let denied_priv = client
        .get(format!("{base}/attachments/{priv_att_id}"))
        .header("cookie", &req_fr)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_priv.status(), 403);
}

#[tokio::test]
async fn secret_guard_block_policy_rejects_sensitive_content() {
    let (base, _state, _mail, _dir) = spawn_server("block").await;
    let client = reqwest::Client::new();
    let req_fr = login_cookie(&client, &base, "req-fr", "Req1234!").await;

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

    let resp = client
        .post(format!("{base}/api/v1/tickets"))
        .header("cookie", &req_fr)
        .json(&json!({
            "entity_id": fr_id,
            "kind": "Incident",
            "impact": "Low",
            "urgency": "Low",
            "title": "Card charge",
            "description": "Card 4532-0151-1283-0366 declined"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);
}

#[tokio::test]
async fn mail_ingest_threading_anti_loop_and_outbound_private_isolation() {
    let (base, _state, mail_mock, _dir) = spawn_server("redact").await;
    let client = reqwest::Client::new();
    let tech_fr = login_cookie(&client, &base, "tech-fr", "Tech1234!").await;

    let raw_new = b"From: Luc <luc@ferrum.local>\r\n\
                    To: support@ferrum.test\r\n\
                    Subject: Database access error\r\n\
                    Message-ID: <m1@ferrum.local>\r\n\
                    \r\n\
                    Failing URL: postgres://admin:TopSecret99@db.local:5432/app";

    // 1. Missing / bad signature -> 401
    let bad = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", Utc::now().timestamp().to_string())
        .header("x-ferrum-signature", "sha256=deadbeef")
        .body(raw_new.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    // 2. Valid HMAC-signed inbound email creates a ticket, redacts connection string,
    //    and sends an outbound confirmation email with deterministic Message-ID.
    let now = Utc::now().timestamp();
    let sig = sign_ingest_payload(INGEST_SECRET.as_bytes(), now, raw_new);
    let ok = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig)
        .body(raw_new.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 201);
    let created: Value = ok.json().await.unwrap();
    assert_eq!(created["status"], "ticket_created");
    assert_eq!(created["redacted_count"], 1);
    let ticket_id = created["ticket_id"].as_str().unwrap();
    let ticket_num = created["ticket_number"].as_i64().unwrap();

    let sent = mail_mock.sent().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "luc@ferrum.local");
    assert_eq!(
        sent[0].message_id,
        format!("<ticket-{ticket_id}@ferrum.test>")
    );
    assert!(sent[0].subject.contains(&format!("[#{ticket_num}]")));
    assert!(sent[0].body.contains("[REDACTED:CONNECTION_STRING]"));
    assert!(!sent[0].body.contains("TopSecret99"));
    mail_mock.clear().await;

    // 3. Inbound reply with In-Reply-To attaches a followup to the same ticket.
    let raw_reply = format!(
        "From: Luc <luc@ferrum.local>\r\n\
         Subject: Re: [#{ticket_num}] Database access error\r\n\
         In-Reply-To: <ticket-{ticket_id}@ferrum.test>\r\n\
         \r\n\
         Still failing after retry."
    );
    let sig_reply = sign_ingest_payload(INGEST_SECRET.as_bytes(), now, raw_reply.as_bytes());
    let rep = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig_reply)
        .body(raw_reply)
        .send()
        .await
        .unwrap();
    assert_eq!(rep.status(), 200);
    let rep_json: Value = rep.json().await.unwrap();
    assert_eq!(rep_json["status"], "followup_added");
    assert_eq!(rep_json["ticket_id"], ticket_id);

    // 4. Out-of-Office auto-reply is ignored (202 Accepted) with zero bounce loop.
    let raw_ooo = format!(
        "From: Luc <luc@ferrum.local>\r\n\
         Auto-Submitted: auto-replied\r\n\
         Subject: Automatic reply: [#{ticket_num}] Database access error\r\n\
         In-Reply-To: <ticket-{ticket_id}@ferrum.test>\r\n\
         \r\n\
         I am out of office until Monday."
    );
    let sig_ooo = sign_ingest_payload(INGEST_SECRET.as_bytes(), now, raw_ooo.as_bytes());
    let ooo = client
        .post(format!("{base}/api/v1/mail/ingest"))
        .header("x-ferrum-timestamp", now.to_string())
        .header("x-ferrum-signature", sig_ooo)
        .body(raw_ooo)
        .send()
        .await
        .unwrap();
    assert_eq!(ooo.status(), 202);
    let ooo_json: Value = ooo.json().await.unwrap();
    assert_eq!(ooo_json["status"], "ignored");
    assert!(mail_mock.sent().await.is_empty());

    // 5. Technician posts a PRIVATE followup -> ZERO email sent to requester!
    let priv_f = client
        .post(format!("{base}/api/v1/tickets/{ticket_id}/followups"))
        .header("cookie", &tech_fr)
        .json(&json!({ "body": "Internal root cause note", "is_private": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(priv_f.status(), 201);
    assert!(
        mail_mock.sent().await.is_empty(),
        "private followup must NEVER be emailed to requester"
    );

    // 6. Technician posts a PUBLIC followup -> email sent with In-Reply-To + References!
    let pub_f = client
        .post(format!("{base}/api/v1/tickets/{ticket_id}/followups"))
        .header("cookie", &tech_fr)
        .json(&json!({ "body": "We rotated the DB credentials.", "is_private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_f.status(), 201);
    let sent_after = mail_mock.sent().await;
    assert_eq!(sent_after.len(), 1);
    assert_eq!(
        sent_after[0].in_reply_to.as_deref(),
        Some(format!("<ticket-{ticket_id}@ferrum.test>").as_str())
    );
    assert_eq!(
        sent_after[0].references,
        vec![format!("<ticket-{ticket_id}@ferrum.test>")]
    );
}
