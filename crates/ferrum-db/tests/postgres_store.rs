#![forbid(unsafe_code)]

use std::collections::BTreeSet;

mod common;

use chrono::{Duration, Utc};
use ferrum_core::{Entity, EntityPath, HashChain, Permission, Role};
use ferrum_db::{
    AuditRepo, Database, EntityRepo, FollowupRecord, NewAuditEntry, TicketRecord, TicketRepo,
    UserRecord, UserRepo,
};
use uuid::Uuid;

#[tokio::test]
async fn postgres_store_full_lifecycle() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping postgres_store_full_lifecycle: DATABASE_URL not set");
        return;
    };
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        eprintln!("skipping postgres_store_full_lifecycle: DATABASE_URL is not postgres");
        return;
    }

    let db = Database::connect(&url, 5).await.expect("connect postgres");
    assert_eq!(db.backend_name(), "postgres");
    db.ping().await.expect("ping postgres");

    let suffix = Uuid::new_v4().simple().to_string();
    let slug = format!("pg-{}", &suffix[..8]);
    let path = EntityPath::root().child_path(&slug).unwrap();
    let entity = Entity {
        id: Uuid::new_v4(),
        parent_id: None,
        slug: slug.clone(),
        name: format!("PG Test {slug}"),
        path: path.clone(),
        created_at: Utc::now(),
    };
    db.create_entity(&entity).await.expect("create entity");
    let loaded_entity = db
        .get_entity_by_path(path.as_str())
        .await
        .expect("get entity")
        .expect("entity exists");
    assert_eq!(loaded_entity.id, entity.id);

    let user = UserRecord {
        id: Uuid::new_v4(),
        username: format!("pguser_{}", &suffix[..8]),
        display_name: "PG User".into(),
        email: format!("pg_{}@example.test", &suffix[..8]),
        password_hash: "$argon2id$stub".into(),
        active: true,
        created_at: Utc::now(),
    };
    db.create_user(&user).await.expect("create user");

    let role = Role {
        id: Uuid::new_v4(),
        name: format!("pgrole_{}", &suffix[..8]),
        permissions: BTreeSet::from([
            Permission::TicketRead,
            Permission::TicketWrite,
            Permission::TicketReadPrivate,
        ]),
    };
    db.create_role(&role).await.expect("create role");
    db.assign_role(user.id, entity.id, role.id, true)
        .await
        .expect("assign role");
    let assignments = db
        .list_role_assignments(user.id)
        .await
        .expect("list assignments");
    assert_eq!(assignments.len(), 1);
    assert!(assignments[0].recursive);

    let now = Utc::now();
    let mut ticket = TicketRecord {
        id: Uuid::new_v4(),
        number: 0,
        entity_id: entity.id,
        entity_path: path.as_str().to_string(),
        kind: "Incident".into(),
        status: "New".into(),
        priority: "High".into(),
        impact: "High".into(),
        urgency: "Medium".into(),
        title: "Postgres integration test ticket".into(),
        description: "Verifying PostgreSQL 16 driver and migrations".into(),
        requester_id: user.id,
        assignee_id: None,
        tto_due_at: now + Duration::hours(1),
        ttr_due_at: now + Duration::hours(4),
        pending_started_at: None,
        pending_total_secs: 0,
        created_at: now,
        updated_at: now,
        resolved_at: None,
    };
    db.create_ticket(&mut ticket).await.expect("create ticket");
    assert!(ticket.number >= 1);

    let followup = FollowupRecord {
        id: Uuid::new_v4(),
        ticket_id: ticket.id,
        author_id: user.id,
        author_name: user.display_name.clone(),
        body: "Investigating Postgres storage".into(),
        is_private: true,
        created_at: Utc::now(),
    };
    db.add_followup(&followup).await.expect("add followup");
    let followups = db.list_followups(ticket.id).await.expect("list followups");
    assert_eq!(followups.len(), 1);
    assert!(followups[0].is_private);

    db.append_audit(NewAuditEntry {
        actor_id: Some(user.id),
        entity_path: path.as_str().to_string(),
        action: "ticket.create".into(),
        target_type: "ticket".into(),
        target_id: ticket.id.to_string(),
        payload_json: "{}".into(),
        created_at: Utc::now(),
    })
    .await
    .expect("append audit");

    let chain = db.list_audit_entries().await.expect("list audit");
    assert!(!chain.is_empty());
    HashChain::verify(&chain).expect("verify hash chain");
}

async fn pg_db(test: &str) -> Option<Database> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping {test}: DATABASE_URL not set");
        return None;
    };
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        eprintln!("skipping {test}: DATABASE_URL is not postgres");
        return None;
    }
    Some(Database::connect(&url, 5).await.expect("connect postgres"))
}

#[tokio::test]
async fn postgres_tsvector_search_is_acl_first_and_never_indexes_private_followups() {
    if let Some(db) = pg_db("postgres search").await {
        common::search_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_oidc_jit_upsert_and_role_resync() {
    if let Some(db) = pg_db("postgres oidc").await {
        common::oidc_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_attachments_and_mail_lookups() {
    if let Some(db) = pg_db("postgres attachments").await {
        common::attachments_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_cmdb_roundtrip() {
    if let Some(db) = pg_db("postgres cmdb").await {
        common::cmdb_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_workflows_roundtrip() {
    if let Some(db) = pg_db("postgres workflows").await {
        common::workflows_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_kb_ai_roundtrip() {
    if let Some(db) = pg_db("postgres kb_ai").await {
        common::kb_ai_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_vault_siem_roundtrip() {
    if let Some(db) = pg_db("postgres vault_siem").await {
        common::vault_siem_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_entity_rename_roundtrip() {
    if let Some(db) = pg_db("postgres entity_rename").await {
        common::entity_rename_scenario(&db).await;
    }
}

#[tokio::test]
async fn postgres_perf_indexes_and_explain_plan() {
    let Some(db) = pg_db("postgres explain").await else {
        return;
    };
    let Database::Postgres(pg) = &db else {
        unreachable!();
    };
    let pool = pg.pool();

    // Idempotent migrate check across all 9 migrations.
    pg.migrate()
        .await
        .expect("re-running migrate must be idempotent");
    let migration_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(pool)
        .await
        .expect("count _sqlx_migrations");
    assert!(
        migration_count >= 9,
        "expected >= 9 applied migrations, got {migration_count}"
    );

    // Verify key 0009_perf_indexes.sql indexes exist in pg_indexes.
    for idx_name in [
        "idx_tickets_requester_updated",
        "idx_tickets_assignee_status",
        "idx_followups_ticket_created",
        "idx_audit_target",
        "idx_users_lower_email",
    ] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1",
        )
        .bind(idx_name)
        .fetch_one(pool)
        .await
        .expect("query pg_indexes");
        assert_eq!(count, 1, "missing PostgreSQL index {idx_name}");
    }

    // Exercise EXPLAIN (ANALYZE, BUFFERS) on hot ticket & followup queries with index scan enabled.
    let mut tx = pool.begin().await.expect("begin explain tx");
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .expect("disable seqscan in tx");

    let dummy_uid = Uuid::new_v4();
    let ticket_plan: Vec<(String,)> = sqlx::query_as(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT id, title FROM tickets WHERE requester_id = $1 ORDER BY updated_at DESC LIMIT 25",
    )
    .bind(dummy_uid)
    .fetch_all(&mut *tx)
    .await
    .expect("explain requester tickets");
    let ticket_plan_text: String = ticket_plan
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        ticket_plan_text.contains("idx_tickets_requester_updated"),
        "expected idx_tickets_requester_updated in EXPLAIN plan:\n{ticket_plan_text}"
    );

    let followup_plan: Vec<(String,)> = sqlx::query_as(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT id, body FROM ticket_followups WHERE ticket_id = $1 ORDER BY created_at ASC",
    )
    .bind(dummy_uid)
    .fetch_all(&mut *tx)
    .await
    .expect("explain ticket followups");
    let followup_plan_text: String = followup_plan
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        followup_plan_text.contains("idx_followups_ticket_created")
            || followup_plan_text.contains("idx_followups_ticket"),
        "expected followup ticket index in EXPLAIN plan:\n{followup_plan_text}"
    );
    tx.rollback().await.expect("rollback explain tx");
}

#[tokio::test]
async fn postgres_iam_repo_roundtrip() {
    let Some(db) = pg_db("postgres_iam_repo_roundtrip").await else {
        return;
    };
    common::iam_repo_scenario(&db).await;
}
