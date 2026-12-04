#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use chrono::Utc;
use ferrum_cmdb::{AgentTelemetryPayload, CiStatus, CreateCiInput, Criticality, RelationKind};
use ferrum_core::auth::hash_password;
use ferrum_core::{AuthorizedContext, Entity, EntityPath, Permission, Role};
use ferrum_db::{EntityRepo, UserRecord, UserRepo};
use ferrum_tickets::{CreateTicketInput, Impact, TicketKind, Urgency};
use serde_json::json;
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
            Permission::CmdbRead,
            Permission::CmdbWrite,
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

    // Seed CMDB built-in CI types, realistic demo CIs, dependency graph, ticket link,
    // and 2 realistic open drift / Shadow IT findings for HITL review.
    state.cmdb.seed_builtin_types().await?;

    let prd_db = state
        .cmdb
        .create_ci(
            &admin_ctx,
            CreateCiInput {
                entity_id: fr.id,
                ci_type_slug: "server".into(),
                name: "prd-db-01".into(),
                external_key: "prd-db-01.fr.corp.local".into(),
                status: CiStatus::Active,
                criticality: Criticality::Critical,
                attributes: json!({
                    "os_name": "Debian",
                    "os_version": "12.9",
                    "cpu_cores": 16,
                    "memory_mb": 65536,
                    "ip_addresses": ["10.10.1.10"],
                    "listening_ports": ["5432", "9100"],
                    "storage_summary": "4 TB NVMe RAID-10",
                    "container_runtime": "podman 4.9",
                    "environment": "prod",
                    "virtualized": false
                }),
            },
        )
        .await?;

    let prd_app = state
        .cmdb
        .create_ci(
            &admin_ctx,
            CreateCiInput {
                entity_id: fr.id,
                ci_type_slug: "application".into(),
                name: "prd-app-01".into(),
                external_key: "prd-app-01.fr.corp.local".into(),
                status: CiStatus::Active,
                criticality: Criticality::High,
                attributes: json!({
                    "version": "4.12.0",
                    "runtime": "Rust / Axum",
                    "ports": ["8080", "8443"]
                }),
            },
        )
        .await?;

    let erp_billing = state
        .cmdb
        .create_ci(
            &admin_ctx,
            CreateCiInput {
                entity_id: fr.id,
                ci_type_slug: "business_service".into(),
                name: "ERP Billing".into(),
                external_key: "erp-billing".into(),
                status: CiStatus::Active,
                criticality: Criticality::Critical,
                attributes: json!({
                    "owner_team": "Finance Ops",
                    "sla_tier": "platinum",
                    "rto_minutes": 15,
                    "customer_facing": true
                }),
            },
        )
        .await?;

    let edge_fw = state
        .cmdb
        .create_ci(
            &admin_ctx,
            CreateCiInput {
                entity_id: fr.id,
                ci_type_slug: "network_device".into(),
                name: "edge-fw-01".into(),
                external_key: "edge-fw-01.fr.corp.local".into(),
                status: CiStatus::Active,
                criticality: Criticality::Critical,
                attributes: json!({
                    "vendor": "Palo Alto",
                    "model": "PA-3220",
                    "firmware": "11.1.4",
                    "mgmt_ip": "10.10.0.1",
                    "vlans": ["10", "20", "100"]
                }),
            },
        )
        .await?;

    state
        .cmdb
        .add_relation(&admin_ctx, prd_app.id, prd_db.id, RelationKind::DependsOn)
        .await?;
    state
        .cmdb
        .add_relation(
            &admin_ctx,
            erp_billing.id,
            prd_app.id,
            RelationKind::DependsOn,
        )
        .await?;
    state
        .cmdb
        .add_relation(
            &admin_ctx,
            edge_fw.id,
            erp_billing.id,
            RelationKind::Impacts,
        )
        .await?;

    // Link edge-fw-01 and prd-db-01 to the demo Paris VPN incident so /tickets/{id}
    // displays live linked CIs and Business-Service Impact badges.
    state
        .cmdb
        .link_ci_to_ticket(&admin_ctx, t1.id, edge_fw.id)
        .await?;
    state
        .cmdb
        .link_ci_to_ticket(&admin_ctx, t1.id, prd_db.id)
        .await?;

    // Realistic drift finding #1: AttributeDrift on prd-db-01 (RAM upgraded + PgBouncer port 6432)
    let drift_payload = AgentTelemetryPayload {
        agent_id: "glpi-agent-rs-par-01".into(),
        hostname: "prd-db-01".into(),
        fqdn: Some("prd-db-01.fr.corp.local".into()),
        serial: Some("SRV-FR-88412".into()),
        os_name: Some("Debian".into()),
        os_version: Some("12.9".into()),
        cpu_cores: Some(16),
        memory_mb: Some(131072),
        ip_addresses: vec!["10.10.1.10".into()],
        listening_ports: vec![5432, 6432, 9100],
        storage_summary: Some("4 TB NVMe RAID-10".into()),
        container_runtime: Some("podman 4.9".into()),
        cert_alerts: vec![],
        tags: vec!["postgres".into(), "tier-0".into()],
        observed_at: now,
    };
    state
        .cmdb
        .ingest_agent_telemetry("/root/corp/fr/", &drift_payload, &[])
        .await?;

    // Realistic drift finding #2: Shadow IT host discovered on the FR subnet
    let shadow_payload = AgentTelemetryPayload {
        agent_id: "glpi-agent-rs-par-02".into(),
        hostname: "rogue-gpu-01".into(),
        fqdn: Some("rogue-gpu-01.fr.corp.local".into()),
        serial: Some("GPU-UNMANAGED-09".into()),
        os_name: Some("Ubuntu".into()),
        os_version: Some("24.04".into()),
        cpu_cores: Some(32),
        memory_mb: Some(131072),
        ip_addresses: vec!["10.10.9.99".into()],
        listening_ports: vec![22, 8888],
        storage_summary: Some("2 TB NVMe".into()),
        container_runtime: Some("docker 27.3".into()),
        cert_alerts: vec![],
        tags: vec!["unmanaged".into(), "gpu".into()],
        observed_at: now,
    };
    state
        .cmdb
        .ingest_agent_telemetry("/root/corp/fr/", &shadow_payload, &[])
        .await?;

    Ok(())
}
