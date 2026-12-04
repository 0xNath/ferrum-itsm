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
