#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use chrono::Utc;
use ferrum_core::auth::hash_password;
use ferrum_core::{AuthorizedContext, Entity, EntityPath, Permission, Role};
use ferrum_db::{EntityRepo, UserRecord, UserRepo};
use ferrum_tickets::{CreateTicketInput, Impact, TicketKind, Urgency};
use uuid::Uuid;

use crate::state::AppState;

/// Idempotently seeds a demo entity tree, roles, users, and sample tickets.
pub async fn seed_demo(state: &AppState) -> Result<(), Box<dyn std::error::Error>> {
    if state.db.get_entity_by_path("/root/").await?.is_some() {
        return Ok(());
    }

    let now = Utc::now();
    let root = Entity {
        id: Uuid::new_v4(),
        parent_id: None,
        slug: "root".into(),
        name: "Root".into(),
        path: EntityPath::root(),
        created_at: now,
    };
    let corp = Entity {
        id: Uuid::new_v4(),
        parent_id: Some(root.id),
        slug: "corp".into(),
        name: "Acme Corp".into(),
        path: root.path.child_path("corp")?,
        created_at: now,
    };
    let fr = Entity {
        id: Uuid::new_v4(),
        parent_id: Some(corp.id),
        slug: "fr".into(),
        name: "France".into(),
        path: corp.path.child_path("fr")?,
        created_at: now,
    };
    let de = Entity {
        id: Uuid::new_v4(),
        parent_id: Some(corp.id),
        slug: "de".into(),
        name: "Germany".into(),
        path: corp.path.child_path("de")?,
        created_at: now,
    };

    for e in [&root, &corp, &fr, &de] {
        state.db.create_entity(e).await?;
    }

    let admin_role = Role {
        id: Uuid::new_v4(),
        name: "admin".into(),
        permissions: Permission::all(),
    };
    let tech_role = Role {
        id: Uuid::new_v4(),
        name: "technician".into(),
        permissions: BTreeSet::from([
            Permission::TicketRead,
            Permission::TicketWrite,
            Permission::TicketAssign,
            Permission::TicketReadPrivate,
        ]),
    };
    let req_role = Role {
        id: Uuid::new_v4(),
        name: "requester".into(),
        permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
    };

    for r in [&admin_role, &tech_role, &req_role] {
        state.db.create_role(r).await?;
    }

    let admin = UserRecord {
        id: Uuid::new_v4(),
        username: "admin".into(),
        display_name: "System Admin".into(),
        email: "admin@ferrum.local".into(),
        password_hash: hash_password("Admin1234!")?,
        active: true,
        created_at: now,
    };
    let tech_fr = UserRecord {
        id: Uuid::new_v4(),
        username: "tech-fr".into(),
        display_name: "Claire (FR Tech)".into(),
        email: "claire@ferrum.local".into(),
        password_hash: hash_password("Tech1234!")?,
        active: true,
        created_at: now,
    };
    let req_fr = UserRecord {
        id: Uuid::new_v4(),
        username: "req-fr".into(),
        display_name: "Luc (FR Requester)".into(),
        email: "luc@ferrum.local".into(),
        password_hash: hash_password("Req1234!")?,
        active: true,
        created_at: now,
    };
    let tech_de = UserRecord {
        id: Uuid::new_v4(),
        username: "tech-de".into(),
        display_name: "Max (DE Tech)".into(),
        email: "max@ferrum.local".into(),
        password_hash: hash_password("Tech1234!")?,
        active: true,
        created_at: now,
    };

    for u in [&admin, &tech_fr, &req_fr, &tech_de] {
        state.db.create_user(u).await?;
    }

    state
        .db
        .assign_role(admin.id, root.id, admin_role.id, true)
        .await?;
    state
        .db
        .assign_role(tech_fr.id, fr.id, tech_role.id, true)
        .await?;
    state
        .db
        .assign_role(req_fr.id, fr.id, req_role.id, false)
        .await?;
    state
        .db
        .assign_role(tech_de.id, de.id, tech_role.id, true)
        .await?;

    let admin_assignments = state.db.list_role_assignments(admin.id).await?;
    let admin_ctx = AuthorizedContext::new(
        admin.id,
        &admin.username,
        &admin.display_name,
        admin_assignments,
    );

    let t1 = state
        .tickets
        .create_ticket(
            &admin_ctx,
            CreateTicketInput {
                entity_id: fr.id,
                kind: TicketKind::Incident,
                impact: Impact::High,
                urgency: Urgency::High,
                title: "Paris VPN gateway latency spike".into(),
                description: "Users in /root/corp/fr/ report 400ms RTT on WireGuard gateway."
                    .into(),
            },
        )
        .await?;

    state
        .tickets
        .add_followup(
            &admin_ctx,
            t1.id,
            "We are investigating the upstream ISP link.".into(),
            false,
        )
        .await?;
    state
        .tickets
        .add_followup(
            &admin_ctx,
            t1.id,
            "Internal: BGP flap detected on peering router par-edge-02.".into(),
            true,
        )
        .await?;

    state
        .tickets
        .create_ticket(
            &admin_ctx,
            CreateTicketInput {
                entity_id: de.id,
                kind: TicketKind::Change,
                impact: Impact::Medium,
                urgency: Urgency::Low,
                title: "Upgrade Berlin PostgreSQL replica to 16.x".into(),
                description: "Planned maintenance window Sunday 02:00 UTC.".into(),
            },
        )
        .await?;

    Ok(())
}
