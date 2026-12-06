#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use ferrum_cmdb::{AgentTelemetryPayload, CiStatus, CreateCiInput, Criticality, RelationKind};
use ferrum_core::auth::hash_password;
use ferrum_core::{AuthorizedContext, Entity, EntityPath, Permission, Role};
use ferrum_db::{
    AiEntityPolicyRecord, AiRepo, AiUsageRecord, AuditRepo, Database, EntityRepo, UserRecord,
    UserRepo,
};
use ferrum_kb::{CreateKbArticleInput, KbVisibility};
use ferrum_tickets::{CreateTicketInput, Impact, TicketKind, Urgency};
use ferrum_vault::CreateSecretInput;
use ferrum_workflows::{
    CreateFormInput, CreateFreezeWindowInput, CreateProjectInput, FormQuestion, FreezeEnforcement,
    ProjectStage, QuestionKind, TargetKind,
};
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
            Permission::ChangeApprove,
            Permission::CmdbRead,
            Permission::CmdbWrite,
            Permission::WorkflowRead,
            Permission::KbRead,
            Permission::KbWrite,
            Permission::KbReadInternal,
            Permission::AiUse,
            Permission::VaultRead,
            Permission::VaultWrite,
            Permission::VaultApprove,
        ]),
    };
    let req_role = Role {
        id: Uuid::new_v4(),
        name: "requester".into(),
        permissions: BTreeSet::from([
            Permission::TicketRead,
            Permission::TicketWrite,
            Permission::WorkflowRead,
            Permission::KbRead,
            Permission::AiUse,
        ]),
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

    // Seed v0.4.0 Workflows: 4 validated templates, 2 dynamic forms, 1 active freeze window,
    // 1 demo Project in Architecture stage-gate, and 1 pending approval instance.
    let templates = state
        .workflows
        .seed_builtin_templates(root.id, root.path.clone())
        .await?;
    let purchase_wf = templates
        .iter()
        .find(|t| t.slug == "it_purchase_tiered")
        .map(|t| t.id);
    let change_wf = templates
        .iter()
        .find(|t| t.slug == "production_change_cab")
        .map(|t| t.id);

    state
        .workflows
        .create_form(
            &admin_ctx,
            CreateFormInput {
                slug: "hardware-request".into(),
                name: "Workstation & Hardware Request".into(),
                description: "Request laptops, monitors, or accessories. Orders > 1,000 EUR automatically route to CFO Quorum (2/2).".into(),
                entity_id: fr.id,
                target_kind: TargetKind::Form,
                workflow_definition_id: purchase_wf,
                questions: vec![
                    FormQuestion {
                        key: "item".into(),
                        label: "Equipment Model".into(),
                        kind: QuestionKind::Select,
                        required: true,
                        options: vec![
                            "ThinkPad X1 Carbon Gen 12".into(),
                            "MacBook Pro 16 M4".into(),
                            "Dell UltraSharp 32 4K".into(),
                            "USB-C Dock / Ethernet Adapter".into(),
                        ],
                        placeholder: None,
                    },
                    FormQuestion {
                        key: "amount".into(),
                        label: "Estimated Cost (EUR)".into(),
                        kind: QuestionKind::Number,
                        required: true,
                        options: vec![],
                        placeholder: Some("2400".into()),
                    },
                    FormQuestion {
                        key: "justification".into(),
                        label: "Business Justification".into(),
                        kind: QuestionKind::Text,
                        required: true,
                        options: vec![],
                        placeholder: Some("New engineer onboarding".into()),
                    },
                    FormQuestion {
                        key: "urgent".into(),
                        label: "Expedited Shipping Required".into(),
                        kind: QuestionKind::Boolean,
                        required: false,
                        options: vec![],
                        placeholder: None,
                    },
                ],
            },
        )
        .await?;

    state
        .workflows
        .create_form(
            &admin_ctx,
            CreateFormInput {
                slug: "prod-change-request".into(),
                name: "Production Change Request (CAB)".into(),
                description: "Submit a production infrastructure change with CMDB CI reference, rollback verification, and automatic freeze-window guard.".into(),
                entity_id: fr.id,
                target_kind: TargetKind::Change,
                workflow_definition_id: change_wf,
                questions: vec![
                    FormQuestion {
                        key: "title".into(),
                        label: "Change Summary".into(),
                        kind: QuestionKind::Text,
                        required: true,
                        options: vec![],
                        placeholder: Some("Upgrade PostgreSQL 16 minor release".into()),
                    },
                    FormQuestion {
                        key: "ci_ref".into(),
                        label: "Target CMDB CI".into(),
                        kind: QuestionKind::CiReference,
                        required: true,
                        options: vec![],
                        placeholder: Some("prd-db-01.fr.corp.local".into()),
                    },
                    FormQuestion {
                        key: "risk_score".into(),
                        label: "Estimated Risk Score (0-100)".into(),
                        kind: QuestionKind::Number,
                        required: true,
                        options: vec![],
                        placeholder: Some("75".into()),
                    },
                    FormQuestion {
                        key: "has_rollback".into(),
                        label: "Tested Rollback Plan Ready".into(),
                        kind: QuestionKind::Boolean,
                        required: true,
                        options: vec![],
                        placeholder: None,
                    },
                ],
            },
        )
        .await?;

    state
        .workflows
        .create_freeze_window(
            &admin_ctx,
            CreateFreezeWindowInput {
                entity_id: fr.id,
                name: "Q4 Financial Close Production Freeze".into(),
                reason: "Strict change freeze protecting ERP Billing & payment rails during quarterly close.".into(),
                starts_at: now - Duration::hours(2),
                ends_at: now + Duration::hours(72),
                enforcement: FreezeEnforcement::Block,
            },
        )
        .await?;

    state
        .workflows
        .create_project(
            &admin_ctx,
            CreateProjectInput {
                entity_id: fr.id,
                name: "Zero-Trust mTLS Core Upgrade".into(),
                description: "Roll out SPIFFE/SPIRE mutual TLS across Paris production clusters."
                    .into(),
                stage: ProjectStage::Architecture,
                budget: 48000.0,
            },
        )
        .await?;

    // Start 1 pending approval instance as req-fr so admin/tech-fr can review & decide in /workflows.
    if let Some(cab_id) = change_wf {
        let req_assignments = state.db.list_role_assignments(req_fr.id).await?;
        let req_ctx = AuthorizedContext::new(
            req_fr.id,
            &req_fr.username,
            &req_fr.display_name,
            req_assignments,
        );
        state
            .workflows
            .start_instance(
                &req_ctx,
                cab_id,
                fr.id,
                "Change",
                t1.id.to_string(),
                json!({
                    "change": { "risk_score": 82, "in_freeze": true },
                    "cmdb": { "impact_score": 94 }
                }),
            )
            .await?;
    }

    // Seed v0.5.0 Knowledge Base (2 Public + 2 Internal articles), Entity AI Policies
    // (Sovereign Lock on /root/corp/fr/), and sample FinOps usage records.
    state
        .kb
        .create_article(
            &admin_ctx,
            CreateKbArticleInput {
                entity_id: fr.id,
                slug: "wireguard-vpn-troubleshooting".into(),
                title: "WireGuard VPN Latency & Tunnel Troubleshooting".into(),
                body_md: "## Quick Self-Service Checks\n1. Verify UDP port 51820 is reachable from your local network.\n2. Toggle the WireGuard client interface off and back on to refresh session keys.\n3. Run `wg show` to confirm the latest handshake is under 2 minutes and MTU is set to 1420.".into(),
                tags: vec!["vpn".into(), "wireguard".into(), "network".into(), "paris".into()],
                visibility: KbVisibility::Public,
            },
        )
        .await?;

    state
        .kb
        .create_article(
            &admin_ctx,
            CreateKbArticleInput {
                entity_id: fr.id,
                slug: "oidc-mfa-password-reset".into(),
                title: "Password Reset & Hardware MFA Enrollment".into(),
                body_md: "## Self-Service Account Recovery\n1. Visit the corporate SSO portal and select **Reset Password**.\n2. Register a backup FIDO2 security key or TOTP authenticator app.\n3. Contact the IT Service Desk only if all MFA factors are lost.".into(),
                tags: vec!["sso".into(), "mfa".into(), "password".into(), "identity".into()],
                visibility: KbVisibility::Public,
            },
        )
        .await?;

    state
        .kb
        .create_article(
            &admin_ctx,
            CreateKbArticleInput {
                entity_id: fr.id,
                slug: "bgp-peering-edge-runbook".into(),
                title: "Internal Runbook: Paris Edge BGP Peering Flap Remediation".into(),
                body_md: "## Technician-Only Procedure\n1. Connect to `par-edge-02` via out-of-band management.\n2. Inspect `show bgp ipv4 unicast summary` for upstream ISP session resets.\n3. Shift WireGuard egress traffic to backup peer `par-edge-01` and log the incident in the CAB timeline.".into(),
                tags: vec!["bgp".into(), "runbook".into(), "vpn".into(), "edge".into()],
                visibility: KbVisibility::Internal,
            },
        )
        .await?;

    state
        .kb
        .create_article(
            &admin_ctx,
            CreateKbArticleInput {
                entity_id: de.id,
                slug: "postgres-16-replica-failover".into(),
                title: "Internal Runbook: PostgreSQL 16 Streaming Replica Upgrade & Failover".into(),
                body_md: "## DBA Procedure\n1. Verify replication lag (`pg_stat_replication`) is under 10 MB.\n2. Drain read-only traffic before promoting the Berlin standby node.\n3. Confirm SHA-256 audit hash-chain continuity via `/api/v1/audit/verify` after switchover.".into(),
                tags: vec!["postgres".into(), "database".into(), "failover".into(), "berlin".into()],
                visibility: KbVisibility::Internal,
            },
        )
        .await?;

    state
        .db
        .upsert_ai_policy(&AiEntityPolicyRecord {
            entity_path: fr.path.as_str().to_string(),
            sovereign_only: true,
            monthly_budget_usd: 50.0,
            monthly_token_limit: 500_000,
            updated_at: now,
        })
        .await?;
    state
        .db
        .upsert_ai_policy(&AiEntityPolicyRecord {
            entity_path: de.path.as_str().to_string(),
            sovereign_only: false,
            monthly_budget_usd: 100.0,
            monthly_token_limit: 1_000_000,
            updated_at: now,
        })
        .await?;

    let sample_usage = [
        AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: fr.path.as_str().to_string(),
            user_id: tech_fr.id,
            action: "summarize_ticket".into(),
            provider: "ollama".into(),
            model: "llama3.2:3b".into(),
            prompt_tokens: 420,
            completion_tokens: 185,
            estimated_cost_usd: 0.0,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 1,
            latency_ms: 42,
            created_at: now - Duration::hours(3),
        },
        AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: fr.path.as_str().to_string(),
            user_id: tech_fr.id,
            action: "draft_reply".into(),
            provider: "ollama".into(),
            model: "llama3.2:3b".into(),
            prompt_tokens: 0,
            completion_tokens: 0,
            estimated_cost_usd: 0.0,
            cache_hit: true,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 2,
            created_at: now - Duration::hours(2),
        },
        AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: fr.path.as_str().to_string(),
            user_id: admin.id,
            action: "generate_workflow_dag".into(),
            provider: "local_deterministic".into(),
            model: "llama3.2:3b".into(),
            prompt_tokens: 160,
            completion_tokens: 210,
            estimated_cost_usd: 0.0,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 11,
            created_at: now - Duration::hours(1),
        },
        AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: de.path.as_str().to_string(),
            user_id: tech_de.id,
            action: "auto_triage".into(),
            provider: "cloud_openai_compat".into(),
            model: "gpt-4o-mini".into(),
            prompt_tokens: 1840,
            completion_tokens: 640,
            estimated_cost_usd: 18.42,
            cache_hit: false,
            sovereign_local: false,
            redacted_secrets: 2,
            latency_ms: 318,
            created_at: now - Duration::minutes(35),
        },
        AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: de.path.as_str().to_string(),
            user_id: tech_de.id,
            action: "generate_kb_draft".into(),
            provider: "cloud_openai_compat".into(),
            model: "gpt-4o-mini".into(),
            prompt_tokens: 2450,
            completion_tokens: 1120,
            estimated_cost_usd: 24.80,
            cache_hit: false,
            sovereign_local: false,
            redacted_secrets: 1,
            latency_ms: 410,
            created_at: now - Duration::minutes(12),
        },
    ];
    for rec in &sample_usage {
        state.db.record_ai_usage(rec).await?;
    }

    // Seed v0.6 Ephemeral Vault entries (1 active ephemeral + 1 pending 2-person break-glass)
    // and 1 active SIEM Legal Hold.
    if state.modules.is_enabled(ferrum_core::ModuleId::Vault) {
        let _ = state
            .vault
            .create_secret(
                &admin_ctx,
                CreateSecretInput {
                    entity_path: fr.path.as_str().to_string(),
                    label: "Staging PostgreSQL Read-Only Token".into(),
                    plaintext: "ferrum_demo_ephemeral_pg_ro_token_v060".into(),
                    linked_ticket_id: None,
                    linked_ci_id: None,
                    require_second_approver: false,
                    ttl_secs: Some(48 * 3600),
                    rotation_due_at: Some(now + Duration::days(30)),
                },
            )
            .await?;

        let tech_fr_ctx = AuthorizedContext::new(
            tech_fr.id,
            tech_fr.username.clone(),
            tech_fr.display_name.clone(),
            state.db.list_role_assignments(tech_fr.id).await?,
        );
        let _ = state
            .vault
            .create_secret(
                &tech_fr_ctx,
                CreateSecretInput {
                    entity_path: fr.path.as_str().to_string(),
                    label: "Production Core Firewall Break-Glass Key".into(),
                    plaintext: "ferrum_demo_breakglass_fw_key_v060".into(),
                    linked_ticket_id: None,
                    linked_ci_id: None,
                    require_second_approver: true,
                    ttl_secs: Some(24 * 3600),
                    rotation_due_at: Some(now + Duration::days(14)),
                },
            )
            .await?;
    }

    if state.modules.is_enabled(ferrum_core::ModuleId::Siem) {
        let audit_entries = state.db.list_audit_entries().await?;
        if let Some(target_audit) = audit_entries.last() {
            let _ = state
                .siem
                .place_legal_hold(
                    &admin_ctx,
                    target_audit.seq,
                    "NIS2 Art. 21.2(b) SEV1 Compliance Investigation Hold",
                )
                .await?;
        }
    }

    Ok(())
}

/// Parameters for bootstrapping an initial production administrator account without demo data.
#[derive(Debug, Clone)]
pub struct BootstrapAdminInput {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
}

/// Outcome of [`bootstrap_admin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAdminResult {
    pub root_created: bool,
    pub user_created: bool,
    pub username: String,
}

const MIN_ADMIN_PASSWORD_LEN: usize = 12;
const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";

/// Generates a 24-character random password backed by OS CSPRNG (`Uuid::new_v4`).
pub fn generate_random_password() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
        .iter()
        .take(24)
        .map(|b| PASSWORD_ALPHABET[(*b as usize) % PASSWORD_ALPHABET.len()] as char)
        .collect()
}

fn default_roles() -> [Role; 3] {
    [
        Role {
            id: Uuid::new_v4(),
            name: "admin".into(),
            permissions: Permission::all(),
        },
        Role {
            id: Uuid::new_v4(),
            name: "technician".into(),
            permissions: BTreeSet::from([
                Permission::TicketRead,
                Permission::TicketWrite,
                Permission::TicketAssign,
                Permission::TicketReadPrivate,
                Permission::ChangeApprove,
                Permission::CmdbRead,
                Permission::CmdbWrite,
                Permission::WorkflowRead,
                Permission::KbRead,
                Permission::KbWrite,
                Permission::KbReadInternal,
                Permission::AiUse,
                Permission::VaultRead,
                Permission::VaultWrite,
                Permission::VaultApprove,
            ]),
        },
        Role {
            id: Uuid::new_v4(),
            name: "requester".into(),
            permissions: BTreeSet::from([
                Permission::TicketRead,
                Permission::TicketWrite,
                Permission::WorkflowRead,
                Permission::KbRead,
                Permission::AiUse,
            ]),
        },
    ]
}

/// Idempotently creates `/root/`, the three standard roles (`admin`, `technician`, `requester`),
/// and an initial administrator assigned `admin` recursively on `/root/` — with no demo data.
pub async fn bootstrap_admin(
    db: &Database,
    input: BootstrapAdminInput,
) -> Result<BootstrapAdminResult, Box<dyn std::error::Error>> {
    let username = input.username.trim().to_string();
    let display_name = input.display_name.trim().to_string();
    let email = input.email.trim().to_string();
    if username.is_empty() {
        return Err("admin username must not be empty".into());
    }
    if email.is_empty() {
        return Err("admin email must not be empty".into());
    }
    if input.password.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return Err(
            format!("admin password must be at least {MIN_ADMIN_PASSWORD_LEN} characters").into(),
        );
    }

    let now = Utc::now();
    let (root, root_created) = match db.get_entity_by_path("/root/").await? {
        Some(existing) => (existing, false),
        None => {
            let root = Entity {
                id: Uuid::new_v4(),
                parent_id: None,
                slug: "root".into(),
                name: "Root".into(),
                path: EntityPath::root(),
                created_at: now,
            };
            db.create_entity(&root).await?;
            (root, true)
        }
    };

    let mut admin_role_id = None;
    for role in default_roles() {
        let existing = db.get_role_by_name(&role.name).await?;
        let id = match existing {
            Some(r) => r.id,
            None => {
                db.create_role(&role).await?;
                role.id
            }
        };
        if role.name == "admin" {
            admin_role_id = Some(id);
        }
    }
    let admin_role_id = admin_role_id.ok_or("admin role missing")?;

    let (user_id, user_created) = match db.get_user_by_username(&username).await? {
        Some(existing) => (existing.id, false),
        None => {
            let user = UserRecord {
                id: Uuid::new_v4(),
                username: username.clone(),
                display_name: if display_name.is_empty() {
                    username.clone()
                } else {
                    display_name
                },
                email,
                password_hash: hash_password(&input.password)?,
                active: true,
                created_at: now,
            };
            db.create_user(&user).await?;
            (user.id, true)
        }
    };

    let already_assigned = db
        .list_role_assignments(user_id)
        .await?
        .iter()
        .any(|a| a.entity_id == root.id && a.role_id == admin_role_id && a.recursive);
    if !already_assigned {
        db.assign_role(user_id, root.id, admin_role_id, true)
            .await?;
    }

    Ok(BootstrapAdminResult {
        root_created,
        user_created,
        username,
    })
}
