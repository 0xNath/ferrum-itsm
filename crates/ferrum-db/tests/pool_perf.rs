#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use ferrum_core::{Entity, EntityPath, HashChain};
use ferrum_db::{
    AuditRepo, EntityRepo, FollowupRecord, NewAuditEntry, SqliteStore, TicketRecord, TicketRepo,
    UserRecord, UserRepo,
};
use sqlx::Row;
use tokio::task::JoinSet;
use uuid::Uuid;

#[tokio::test]
async fn sqlite_file_connect_applies_wal_and_perf_pragmas() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("pragmas.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());

    let store = SqliteStore::connect(&url, 4)
        .await
        .expect("connect file-backed sqlite");

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(store.pool())
        .await
        .expect("query journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(store.pool())
        .await
        .expect("query foreign_keys");
    assert_eq!(foreign_keys, 1);

    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(store.pool())
        .await
        .expect("query busy_timeout");
    assert!(
        busy_timeout >= 5000,
        "expected busy_timeout >= 5000ms, got {busy_timeout}"
    );

    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(store.pool())
        .await
        .expect("query synchronous");
    assert_eq!(synchronous, 1, "expected synchronous = NORMAL (1)");

    let cache_size: i64 = sqlx::query_scalar("PRAGMA cache_size")
        .fetch_one(store.pool())
        .await
        .expect("query cache_size");
    assert_eq!(cache_size, -32000);

    let temp_store: i64 = sqlx::query_scalar("PRAGMA temp_store")
        .fetch_one(store.pool())
        .await
        .expect("query temp_store");
    assert_eq!(temp_store, 2, "expected temp_store = MEMORY (2)");
}

#[tokio::test]
async fn sqlite_concurrent_reads_and_writes_succeed_without_busy_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());

    let store = SqliteStore::connect(&url, 8)
        .await
        .expect("connect file-backed sqlite");

    let entity_path = EntityPath::root().child_path("perf").expect("entity path");
    let entity = Entity {
        id: Uuid::new_v4(),
        parent_id: None,
        slug: "perf".into(),
        name: "Perf Entity".into(),
        path: entity_path.clone(),
        created_at: Utc::now(),
    };
    store.create_entity(&entity).await.expect("create entity");

    let user = UserRecord {
        id: Uuid::new_v4(),
        username: "perf_user".into(),
        display_name: "Perf User".into(),
        email: "perf@example.test".into(),
        password_hash: "$argon2id$stub".into(),
        active: true,
        created_at: Utc::now(),
    };
    store.create_user(&user).await.expect("create user");

    let writer_tasks = 8usize;
    let writes_per_task = 8usize;
    let reader_tasks = 8usize;
    let reads_per_task = 15usize;

    let mut tasks = JoinSet::new();

    for w in 0..writer_tasks {
        let store = store.clone();
        let entity_id = entity.id;
        let entity_path_str = entity_path.as_str().to_string();
        let user_id = user.id;
        let user_name = user.display_name.clone();
        tasks.spawn(async move {
            for i in 0..writes_per_task {
                let now = Utc::now();
                let mut ticket = TicketRecord {
                    id: Uuid::new_v4(),
                    number: 0,
                    entity_id,
                    entity_path: entity_path_str.clone(),
                    kind: "Incident".into(),
                    status: "New".into(),
                    priority: "Medium".into(),
                    impact: "Medium".into(),
                    urgency: "Medium".into(),
                    title: format!("Concurrent ticket w{w}-i{i}"),
                    description: "Stress testing WAL + busy_timeout".into(),
                    requester_id: user_id,
                    assignee_id: None,
                    tto_due_at: now + Duration::hours(1),
                    ttr_due_at: now + Duration::hours(4),
                    pending_started_at: None,
                    pending_total_secs: 0,
                    created_at: now,
                    updated_at: now,
                    resolved_at: None,
                };
                store
                    .create_ticket(&mut ticket)
                    .await
                    .unwrap_or_else(|e| panic!("writer {w} iter {i} create_ticket failed: {e}"));

                let followup = FollowupRecord {
                    id: Uuid::new_v4(),
                    ticket_id: ticket.id,
                    author_id: user_id,
                    author_name: user_name.clone(),
                    body: format!("Followup w{w}-i{i}"),
                    is_private: false,
                    created_at: Utc::now(),
                };
                store
                    .add_followup(&followup)
                    .await
                    .unwrap_or_else(|e| panic!("writer {w} iter {i} add_followup failed: {e}"));

                store
                    .append_audit(NewAuditEntry {
                        actor_id: Some(user_id),
                        entity_path: entity_path_str.clone(),
                        action: "ticket.create".into(),
                        target_type: "ticket".into(),
                        target_id: ticket.id.to_string(),
                        payload_json: "{}".into(),
                        created_at: Utc::now(),
                    })
                    .await
                    .unwrap_or_else(|e| panic!("writer {w} iter {i} append_audit failed: {e}"));
            }
        });
    }

    for r in 0..reader_tasks {
        let store = store.clone();
        tasks.spawn(async move {
            for i in 0..reads_per_task {
                let _tickets = store
                    .list_tickets()
                    .await
                    .unwrap_or_else(|e| panic!("reader {r} iter {i} list_tickets failed: {e}"));
                let _audit = store
                    .list_audit_entries()
                    .await
                    .unwrap_or_else(|e| panic!("reader {r} iter {i} list_audit failed: {e}"));
            }
        });
    }

    while let Some(res) = tasks.join_next().await {
        res.expect("concurrent db task panicked");
    }

    let expected = writer_tasks * writes_per_task;
    let tickets = store.list_tickets().await.expect("list final tickets");
    assert_eq!(tickets.len(), expected);

    let numbers: BTreeSet<i64> = tickets.iter().map(|t| t.number).collect();
    assert_eq!(numbers.len(), expected, "ticket numbers must be unique");

    let audit = store
        .list_audit_entries()
        .await
        .expect("list final audit entries");
    assert_eq!(audit.len(), expected);
    HashChain::verify(&audit).expect("concurrent audit hash chain must verify");
}

#[tokio::test]
async fn sqlite_perf_indexes_exist_and_drive_query_plans() {
    let store = SqliteStore::connect_in_memory()
        .await
        .expect("connect in-memory sqlite");

    let rows: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'index'")
            .fetch_all(store.pool())
            .await
            .expect("query sqlite_master indexes");
    let indexes: BTreeSet<String> = rows.into_iter().collect();

    let expected_indexes = [
        "idx_tickets_requester_updated",
        "idx_tickets_assignee_status",
        "idx_tickets_status_ttr",
        "idx_tickets_priority_status",
        "idx_tickets_updated_at",
        "idx_followups_ticket_created",
        "idx_audit_target",
        "idx_audit_created_at",
        "idx_users_lower_email",
        "idx_attachments_ticket_created",
        "idx_ci_items_status_criticality",
        "idx_kb_articles_visibility_updated",
        "idx_vault_secrets_linked_ticket",
    ];
    for name in expected_indexes {
        assert!(
            indexes.contains(name),
            "expected index {name} to exist in sqlite_master"
        );
    }

    let requester_plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN
         SELECT * FROM tickets WHERE requester_id = ?1 ORDER BY updated_at DESC",
    )
    .bind(Uuid::new_v4().to_string())
    .fetch_all(store.pool())
    .await
    .expect("explain requester ticket query")
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").expect("plan detail"))
    .collect();
    let requester_plan_str = requester_plan.join(" | ");
    assert!(
        requester_plan_str.contains("SEARCH")
            && requester_plan_str.contains("USING INDEX idx_tickets_requester_updated"),
        "expected requester listing to use idx_tickets_requester_updated, got: {requester_plan_str}"
    );
    assert!(
        !requester_plan_str.contains("SCAN tickets")
            && !requester_plan_str.contains("USE TEMP B-TREE FOR ORDER BY"),
        "requester listing should avoid table scan and temp sort, got: {requester_plan_str}"
    );

    let followup_plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN
         SELECT id, ticket_id, author_id, author_name, body, is_private, created_at
         FROM ticket_followups WHERE ticket_id = ?1 ORDER BY created_at ASC",
    )
    .bind(Uuid::new_v4().to_string())
    .fetch_all(store.pool())
    .await
    .expect("explain followup timeline query")
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").expect("plan detail"))
    .collect();
    let followup_plan_str = followup_plan.join(" | ");
    assert!(
        followup_plan_str.contains("SEARCH")
            && followup_plan_str.contains("USING INDEX idx_followups_ticket_created"),
        "expected followup lookup to use idx_followups_ticket_created, got: {followup_plan_str}"
    );
    assert!(
        !followup_plan_str.contains("SCAN ticket_followups")
            && !followup_plan_str.contains("USE TEMP B-TREE FOR ORDER BY"),
        "followup lookup should avoid table scan and temp sort, got: {followup_plan_str}"
    );

    let audit_plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN
         SELECT * FROM audit_log WHERE target_type = ?1 AND target_id = ?2",
    )
    .bind("ticket")
    .bind(Uuid::new_v4().to_string())
    .fetch_all(store.pool())
    .await
    .expect("explain audit target query")
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").expect("plan detail"))
    .collect();
    let audit_plan_str = audit_plan.join(" | ");
    assert!(
        audit_plan_str.contains("SEARCH")
            && audit_plan_str.contains("USING INDEX idx_audit_target"),
        "expected audit target query to use idx_audit_target, got: {audit_plan_str}"
    );

    let email_plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN
         SELECT id, username, display_name, email, password_hash, active, created_at
         FROM users WHERE lower(email) = lower(?1)",
    )
    .bind("alice@example.test")
    .fetch_all(store.pool())
    .await
    .expect("explain email lookup query")
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").expect("plan detail"))
    .collect();
    let email_plan_str = email_plan.join(" | ");
    assert!(
        email_plan_str.contains("SEARCH")
            && email_plan_str.contains("USING INDEX idx_users_lower_email"),
        "expected email lookup to use idx_users_lower_email, got: {email_plan_str}"
    );
}
