#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Backend-agnostic scenarios shared by the SQLite and PostgreSQL integration tests so
//! both engines are held to exactly the same search and SSO-provisioning contract.

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use ferrum_core::{Entity, EntityPath, Permission, Role};
use ferrum_db::{
    AiEntityPolicyRecord, AiRepo, AiUsageRecord, AttachmentRecord, AttachmentRepo, CiItemRecord,
    CiRelationRecord, CiTypeRecord, CmdbRepo, Database, DriftFindingRecord, EntityRepo,
    EntityScope, FollowupRecord, FormDefinitionRecord, FreezeWindowRecord, KbArticleRecord, KbRepo,
    KbRevisionRecord, KbSearchFilter, OidcAssignmentInput, OidcUserUpsert, ProjectRecord,
    QuickView, TicketRecord, TicketRepo, TicketSearchFilter, UserRecord, UserRepo,
    WorkflowApprovalRecord, WorkflowDefinitionRecord, WorkflowInstanceRecord, WorkflowRepo,
};
use uuid::Uuid;

fn scope(path: &EntityPath, recursive: bool) -> EntityScope {
    EntityScope {
        path: path.as_str().to_string(),
        recursive,
    }
}

async fn entity(db: &Database, parent: Option<&Entity>, slug: &str) -> Entity {
    let path = match parent {
        Some(p) => p.path.child_path(slug).unwrap(),
        None => EntityPath::root().child_path(slug).unwrap(),
    };
    let e = Entity {
        id: Uuid::new_v4(),
        parent_id: parent.map(|p| p.id),
        slug: slug.to_string(),
        name: slug.to_string(),
        path,
        created_at: Utc::now(),
    };
    db.create_entity(&e).await.unwrap();
    e
}

async fn user(db: &Database, name: &str) -> UserRecord {
    let u = UserRecord {
        id: Uuid::new_v4(),
        username: name.to_string(),
        display_name: name.to_string(),
        email: format!("{name}@example.test"),
        password_hash: "$argon2id$stub".into(),
        active: true,
        created_at: Utc::now(),
    };
    db.create_user(&u).await.unwrap();
    u
}

#[allow(clippy::too_many_arguments)]
async fn ticket(
    db: &Database,
    entity: &Entity,
    requester: &UserRecord,
    title: &str,
    kind: &str,
    status: &str,
    priority: &str,
    assignee: Option<&UserRecord>,
) -> TicketRecord {
    let now = Utc::now();
    let mut t = TicketRecord {
        id: Uuid::new_v4(),
        number: 0,
        entity_id: entity.id,
        entity_path: entity.path.as_str().to_string(),
        kind: kind.into(),
        status: status.into(),
        priority: priority.into(),
        impact: "Medium".into(),
        urgency: "Medium".into(),
        title: title.into(),
        description: "plain description".into(),
        requester_id: requester.id,
        assignee_id: assignee.map(|a| a.id),
        tto_due_at: now + Duration::hours(2),
        ttr_due_at: now + Duration::hours(8),
        pending_started_at: None,
        pending_total_secs: 0,
        created_at: now,
        updated_at: now,
        resolved_at: None,
    };
    db.create_ticket(&mut t).await.unwrap();
    t
}

async fn followup(db: &Database, t: &TicketRecord, author: &UserRecord, body: &str, private: bool) {
    db.add_followup(&FollowupRecord {
        id: Uuid::new_v4(),
        ticket_id: t.id,
        author_id: author.id,
        author_name: author.display_name.clone(),
        body: body.into(),
        is_private: private,
        created_at: Utc::now(),
    })
    .await
    .unwrap();
}

fn ids(rows: &[TicketRecord]) -> BTreeSet<Uuid> {
    rows.iter().map(|r| r.id).collect()
}

pub async fn search_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let kw = format!("zzk{}", &sfx[..10]);
    let secret = format!("zzsecret{}", &sfx[10..20]);
    let pubword = format!("zzpub{}", &sfx[20..30]);

    let corp = entity(db, None, &format!("c{}", &sfx[..12])).await;
    let fr = entity(db, Some(&corp), "fr").await;
    let de = entity(db, Some(&corp), "de").await;
    let alice = user(db, &format!("alice-{}", &sfx[..8])).await;
    let tech = user(db, &format!("tech-{}", &sfx[..8])).await;

    let t_fr = ticket(
        db,
        &fr,
        &alice,
        &format!("Printer jam {kw}"),
        "Incident",
        "New",
        "High",
        None,
    )
    .await;
    let t_de = ticket(
        db,
        &de,
        &alice,
        &format!("Printer jam {kw} Berlin"),
        "Request",
        "Assigned",
        "Low",
        Some(&tech),
    )
    .await;
    let t_other = ticket(
        db,
        &fr,
        &tech,
        "Unrelated laptop",
        "Incident",
        "Resolved",
        "Medium",
        None,
    )
    .await;
    followup(
        db,
        &t_other,
        &tech,
        &format!("public hint {pubword}"),
        false,
    )
    .await;
    followup(
        db,
        &t_fr,
        &tech,
        &format!("internal root cause {secret}"),
        true,
    )
    .await;

    let base = |scopes: Vec<EntityScope>| TicketSearchFilter {
        scopes,
        viewer_id: Some(alice.id),
        ..Default::default()
    };

    // Cross-entity isolation: FR scope never returns DE tickets.
    let mut f = base(vec![scope(&fr.path, true)]);
    f.q = Some(kw.clone());
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_fr.id].into());

    let mut f = base(vec![scope(&de.path, false)]);
    f.q = Some(kw.clone());
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_de.id].into());

    // Recursive parent scope sees both; non-recursive parent scope sees neither.
    let mut f = base(vec![scope(&corp.path, true)]);
    f.q = Some(kw.clone());
    assert_eq!(
        ids(&db.search_tickets(&f).await.unwrap()),
        [t_fr.id, t_de.id].into()
    );
    let mut f = base(vec![scope(&corp.path, false)]);
    f.q = Some(kw.clone());
    assert!(db.search_tickets(&f).await.unwrap().is_empty());

    // Deny by default: no scopes, no results.
    let mut f = base(vec![]);
    f.q = Some(kw.clone());
    assert!(db.search_tickets(&f).await.unwrap().is_empty());

    // Private followups are not indexed at all; public ones are.
    let all = vec![scope(&corp.path, true)];
    let mut f = base(all.clone());
    f.q = Some(secret.clone());
    assert!(db.search_tickets(&f).await.unwrap().is_empty());
    f.q = Some(pubword.clone());
    assert_eq!(
        ids(&db.search_tickets(&f).await.unwrap()),
        [t_other.id].into()
    );

    // Prefix and multi-token (AND) matching, and hostile input is inert.
    f.q = Some(kw[..8].to_string());
    assert_eq!(db.search_tickets(&f).await.unwrap().len(), 2);
    f.q = Some(format!("PRINTER {kw} berlin"));
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_de.id].into());
    f.q = Some(format!("{kw}\" OR * ) --"));
    db.search_tickets(&f).await.unwrap();
    f.q = Some("!!!".into());
    assert!(db.search_tickets(&f).await.unwrap().is_empty());

    // Structured filters.
    let mut f = base(all.clone());
    f.q = Some(kw.clone());
    f.status = Some("Assigned".into());
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_de.id].into());
    f.status = None;
    f.priority = Some("High".into());
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_fr.id].into());
    f.priority = None;
    f.kind = Some("Request".into());
    assert_eq!(ids(&db.search_tickets(&f).await.unwrap()), [t_de.id].into());

    // Quick views.
    let mut f = base(all.clone());
    f.quick_view = QuickView::Unassigned;
    assert_eq!(
        ids(&db.search_tickets(&f).await.unwrap()),
        [t_fr.id].into(),
        "unassigned view excludes assigned and resolved tickets"
    );
    f.quick_view = QuickView::Mine;
    f.viewer_id = Some(tech.id);
    assert_eq!(
        ids(&db.search_tickets(&f).await.unwrap()),
        [t_de.id, t_other.id].into(),
        "mine = requested by or assigned to the viewer"
    );
    f.viewer_id = None;
    assert!(db.search_tickets(&f).await.unwrap().is_empty());
    f.quick_view = QuickView::SlaRisk;
    assert!(!ids(&db.search_tickets(&f).await.unwrap()).contains(&t_other.id));

    // Portal "my tickets".
    let mut f = base(all.clone());
    f.requester_id = Some(alice.id);
    assert_eq!(
        ids(&db.search_tickets(&f).await.unwrap()),
        [t_fr.id, t_de.id].into()
    );
    f.limit = Some(1);
    assert_eq!(db.search_tickets(&f).await.unwrap().len(), 1);

    // The index follows updates of the ticket title.
    let mut updated = t_fr.clone();
    updated.status = "InProgress".into();
    db.update_ticket(&updated).await.unwrap();
    let mut f = base(all);
    f.q = Some(kw);
    assert_eq!(db.search_tickets(&f).await.unwrap().len(), 2);
}

pub async fn oidc_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let corp = entity(db, None, &format!("o{}", &sfx[..12])).await;
    let fr = entity(db, Some(&corp), "fr").await;
    let de = entity(db, Some(&corp), "de").await;
    let req_role = Role {
        id: Uuid::new_v4(),
        name: format!("req-{}", &sfx[..8]),
        permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
    };
    let tech_role = Role {
        id: Uuid::new_v4(),
        name: format!("tech-{}", &sfx[..8]),
        permissions: Permission::all(),
    };
    db.create_role(&req_role).await.unwrap();
    db.create_role(&tech_role).await.unwrap();

    let issuer = format!("https://idp-{}.example.test", &sfx[..8]);
    let grant = |e: &Entity, role: &Role, recursive| OidcAssignmentInput {
        entity_path: e.path.as_str().to_string(),
        role_name: role.name.clone(),
        recursive,
    };
    let mut input = OidcUserUpsert {
        provider: issuer.clone(),
        subject: "sub-1".into(),
        username_hint: format!("Jane.Doe-{}", &sfx[..6]),
        display_name: "Jane Doe".into(),
        email: "jane@example.test".into(),
        assignments: vec![grant(&fr, &req_role, false)],
    };

    // First login: JIT creation + initial grants.
    let first = db.upsert_oidc_user(&input).await.unwrap();
    assert!(first.created);
    assert!(first.assignments_changed);
    assert!(first.skipped.is_empty());
    assert_eq!(first.user.username, input.username_hint.to_lowercase());
    assert_eq!(first.user.password_hash, "!sso");
    let a = db.list_role_assignments(first.user.id).await.unwrap();
    assert_eq!(a.len(), 1);
    assert!(!a[0].recursive);
    assert!(a[0].permissions.contains(&Permission::TicketWrite));
    assert!(!a[0].permissions.contains(&Permission::TicketAssign));

    // Second login with identical claims: same user, nothing to change.
    let again = db.upsert_oidc_user(&input).await.unwrap();
    assert!(!again.created);
    assert!(!again.assignments_changed);
    assert_eq!(again.user.id, first.user.id);

    // A locally granted role must survive SSO re-sync.
    db.assign_role(first.user.id, de.id, req_role.id, false)
        .await
        .unwrap();

    // Promotion in the IdP: role is re-synced, profile refreshed.
    input.display_name = "Jane Q. Doe".into();
    input.assignments = vec![grant(&fr, &tech_role, true)];
    let promoted = db.upsert_oidc_user(&input).await.unwrap();
    assert!(!promoted.created);
    assert!(promoted.assignments_changed);
    assert_eq!(promoted.user.display_name, "Jane Q. Doe");
    let a = db.list_role_assignments(first.user.id).await.unwrap();
    assert_eq!(a.len(), 2, "one SSO-managed + one local assignment");
    assert!(a.iter().any(|x| x.entity_id == fr.id
        && x.recursive
        && x.permissions.contains(&Permission::TicketAssign)));
    assert!(a.iter().any(|x| x.entity_id == de.id && !x.recursive));

    // Demotion / removal revokes SSO-managed grants only.
    input.assignments = vec![];
    let revoked = db.upsert_oidc_user(&input).await.unwrap();
    assert!(revoked.assignments_changed);
    let a = db.list_role_assignments(first.user.id).await.unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].entity_id, de.id);

    // Unknown entity / role are reported, not fatal.
    input.assignments = vec![
        OidcAssignmentInput {
            entity_path: "/root/does-not-exist/".into(),
            role_name: req_role.name.clone(),
            recursive: false,
        },
        OidcAssignmentInput {
            entity_path: fr.path.as_str().to_string(),
            role_name: "no-such-role".into(),
            recursive: false,
        },
    ];
    let partial = db.upsert_oidc_user(&input).await.unwrap();
    assert_eq!(partial.skipped.len(), 2);
    assert!(partial.applied.is_empty());

    // A different subject with the same username hint gets a distinct username and
    // never hijacks the first account.
    let other = db
        .upsert_oidc_user(&OidcUserUpsert {
            subject: "sub-2".into(),
            assignments: vec![grant(&fr, &req_role, false)],
            ..input.clone()
        })
        .await
        .unwrap();
    assert!(other.created);
    assert_ne!(other.user.id, first.user.id);
    assert_ne!(other.user.username, first.user.username);
}

pub async fn attachments_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let e = entity(db, None, &format!("att{}", &sfx[..10])).await;
    let u = user(db, &format!("attuser-{}", &sfx[..8])).await;
    let t = ticket(
        db,
        &e,
        &u,
        "Attachment test",
        "Incident",
        "New",
        "Medium",
        None,
    )
    .await;

    // Lookup by number and email (used by mail threading).
    let by_num = db.get_ticket_by_number(t.number).await.unwrap().unwrap();
    assert_eq!(by_num.id, t.id);
    let by_email = db
        .get_user_by_email(&u.email.to_uppercase())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_email.id, u.id);

    let att1 = AttachmentRecord {
        id: Uuid::new_v4(),
        ticket_id: t.id,
        entity_id: e.id,
        uploaded_by: u.id,
        filename: "report.log".into(),
        content_type: "text/plain".into(),
        size_bytes: 128,
        sha256: "a".repeat(64),
        is_private: false,
        redacted_count: 2,
        created_at: Utc::now(),
    };
    let att2 = AttachmentRecord {
        id: Uuid::new_v4(),
        ticket_id: t.id,
        entity_id: e.id,
        uploaded_by: u.id,
        filename: "internal-dump.txt".into(),
        content_type: "text/plain".into(),
        size_bytes: 256,
        sha256: "b".repeat(64),
        is_private: true,
        redacted_count: 0,
        created_at: Utc::now(),
    };

    db.create_attachment(&att1).await.unwrap();
    db.create_attachment(&att2).await.unwrap();

    let got = db.get_attachment(att1.id).await.unwrap().unwrap();
    assert_eq!(got.filename, "report.log");
    assert_eq!(got.redacted_count, 2);
    assert!(!got.is_private);

    let list = db.list_attachments_for_ticket(t.id).await.unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().any(|a| a.id == att2.id && a.is_private));
}

pub async fn cmdb_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let e = entity(db, None, &format!("cm{}", &sfx[..10])).await;
    let u = user(db, &format!("cmdb_{}", &sfx[..8])).await;
    let t = ticket(
        db,
        &e,
        &u,
        "CMDB linked incident",
        "Database server unreachable",
        "New",
        "High",
        None,
    )
    .await;
    let now = Utc::now();

    let server_slug = format!("srv_{}", &sfx[..6]);
    let svc_slug = format!("svc_{}", &sfx[..6]);
    db.upsert_ci_type(&CiTypeRecord {
        slug: server_slug.clone(),
        name: "Server".into(),
        icon: "server".into(),
        attribute_schema_json: r#"[{"name":"os","kind":"String","required":true}]"#.into(),
        created_at: now,
    })
    .await
    .unwrap();
    db.upsert_ci_type(&CiTypeRecord {
        slug: svc_slug.clone(),
        name: "Business Service".into(),
        icon: "briefcase".into(),
        attribute_schema_json: "[]".into(),
        created_at: now,
    })
    .await
    .unwrap();

    assert!(db.get_ci_type(&server_slug).await.unwrap().is_some());
    assert!(db.list_ci_types().await.unwrap().len() >= 2);

    let srv = CiItemRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        ci_type_slug: server_slug.clone(),
        name: "prd-db-01".into(),
        external_key: format!("prd-db-01-{}.local", &sfx[..6]),
        status: "Active".into(),
        criticality: "Critical".into(),
        attributes_json: r#"{"os":"Debian 12"}"#.into(),
        last_seen_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    let svc = CiItemRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        ci_type_slug: svc_slug.clone(),
        name: "ERP Billing".into(),
        external_key: format!("erp-billing-{}", &sfx[..6]),
        status: "Active".into(),
        criticality: "Critical".into(),
        attributes_json: "{}".into(),
        last_seen_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    db.create_ci(&srv).await.unwrap();
    db.create_ci(&svc).await.unwrap();

    let fetched = db
        .get_ci_by_external_key(e.id, &srv.external_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.id, srv.id);

    let mut updated = fetched.clone();
    updated.status = "Maintenance".into();
    updated.updated_at = Utc::now();
    db.update_ci(&updated).await.unwrap();
    assert_eq!(
        db.get_ci(srv.id).await.unwrap().unwrap().status,
        "Maintenance"
    );

    let rel = CiRelationRecord {
        id: Uuid::new_v4(),
        source_ci_id: svc.id,
        target_ci_id: srv.id,
        relation_kind: "DependsOn".into(),
        created_at: now,
    };
    db.create_ci_relation(&rel).await.unwrap();
    // Duplicate relation is idempotent
    db.create_ci_relation(&rel).await.unwrap();
    assert_eq!(
        db.get_ci_relation(rel.id).await.unwrap().unwrap().id,
        rel.id
    );
    assert!(
        db.list_ci_relations()
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == rel.id)
    );
    let tmp_rel = CiRelationRecord {
        id: Uuid::new_v4(),
        source_ci_id: srv.id,
        target_ci_id: svc.id,
        relation_kind: "RunsOn".into(),
        created_at: now,
    };
    db.create_ci_relation(&tmp_rel).await.unwrap();
    assert!(db.delete_ci_relation(tmp_rel.id).await.unwrap());
    assert!(!db.delete_ci_relation(tmp_rel.id).await.unwrap());
    assert!(db.get_ci_relation(tmp_rel.id).await.unwrap().is_none());

    db.link_ticket_ci(t.id, srv.id, now).await.unwrap();
    db.link_ticket_ci(t.id, srv.id, now).await.unwrap();
    let linked_cis = db.list_cis_for_ticket(t.id).await.unwrap();
    assert_eq!(linked_cis.len(), 1);
    assert_eq!(linked_cis[0].id, srv.id);
    let linked_tickets = db.list_ticket_ids_for_ci(srv.id).await.unwrap();
    assert_eq!(linked_tickets, vec![t.id]);
    assert!(db.unlink_ticket_ci(t.id, srv.id).await.unwrap());
    assert!(!db.unlink_ticket_ci(t.id, srv.id).await.unwrap());
    assert!(db.list_cis_for_ticket(t.id).await.unwrap().is_empty());
    db.link_ticket_ci(t.id, srv.id, now).await.unwrap();

    let finding = DriftFindingRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        ci_id: Some(srv.id),
        external_key: srv.external_key.clone(),
        ci_name: srv.name.clone(),
        ci_type_slug: server_slug,
        source: "glpi-agent-rs".into(),
        drift_kind: "AttributeDrift".into(),
        proposed_action: "UpdateAttributes".into(),
        diff_json: r#"{"os":{"cmdb":"Debian 12","observed":"Debian 13"}}"#.into(),
        status: "open".into(),
        detected_at: now,
        resolved_at: None,
        resolved_by: None,
    };
    db.create_drift_finding(&finding).await.unwrap();
    let open = db.list_drift_findings(Some("open")).await.unwrap();
    assert!(open.iter().any(|f| f.id == finding.id));

    let mut resolved = db.get_drift_finding(finding.id).await.unwrap().unwrap();
    resolved.status = "approved".into();
    resolved.resolved_at = Some(Utc::now());
    resolved.resolved_by = Some(u.id);
    db.update_drift_finding(&resolved).await.unwrap();
    let reloaded = db.get_drift_finding(finding.id).await.unwrap().unwrap();
    assert_eq!(reloaded.status, "approved");
    assert_eq!(reloaded.resolved_by, Some(u.id));
}

pub async fn workflows_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let e = entity(db, None, &format!("wf{}", &sfx[..10])).await;
    let u = user(db, &format!("wfuser_{}", &sfx[..8])).await;
    let now = Utc::now();

    let def = WorkflowDefinitionRecord {
        id: Uuid::new_v4(),
        slug: format!("wf-slug-{}", &sfx[..8]),
        name: "CAB Approval Workflow".into(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        target_kind: "Change".into(),
        version: 1,
        nodes_json: "[]".into(),
        edges_json: "[]".into(),
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    db.upsert_workflow_definition(&def).await.unwrap();
    let got_def = db
        .get_workflow_definition_by_slug(&def.slug)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_def.id, def.id);
    assert!(got_def.enabled);
    assert!(
        db.list_workflow_definitions()
            .await
            .unwrap()
            .iter()
            .any(|d| d.id == def.id)
    );

    let inst = WorkflowInstanceRecord {
        id: Uuid::new_v4(),
        definition_id: def.id,
        definition_slug: def.slug.clone(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        target_type: "Change".into(),
        target_id: Uuid::new_v4().to_string(),
        status: "WaitingApproval".into(),
        current_node_id: "appr_1".into(),
        context_json: r#"{"change":{"risk_score":80}}"#.into(),
        trace_json: "{}".into(),
        requester_id: u.id,
        created_at: now,
        updated_at: now,
    };
    db.create_workflow_instance(&inst).await.unwrap();
    let mut loaded_inst = db.get_workflow_instance(inst.id).await.unwrap().unwrap();
    assert_eq!(loaded_inst.status, "WaitingApproval");
    loaded_inst.status = "Approved".into();
    loaded_inst.updated_at = Utc::now();
    db.update_workflow_instance(&loaded_inst).await.unwrap();
    assert_eq!(
        db.get_workflow_instance(inst.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        "Approved"
    );

    let appr = WorkflowApprovalRecord {
        id: Uuid::new_v4(),
        instance_id: inst.id,
        node_id: "appr_1".into(),
        approver_role: "cab".into(),
        quorum_required: 2,
        total_approvers: 3,
        allow_self_approval: false,
        status: "Pending".into(),
        decisions_json: "[]".into(),
        escalate_to_role: Some("admin".into()),
        due_at: Some(now + Duration::hours(24)),
        decided_at: None,
        created_at: now,
    };
    db.create_workflow_approval(&appr).await.unwrap();
    assert!(
        db.list_workflow_approvals(Some("Pending"))
            .await
            .unwrap()
            .iter()
            .any(|a| a.id == appr.id)
    );
    let mut updated_appr = db.get_workflow_approval(appr.id).await.unwrap().unwrap();
    updated_appr.status = "Approved".into();
    updated_appr.decided_at = Some(Utc::now());
    db.update_workflow_approval(&updated_appr).await.unwrap();
    assert_eq!(
        db.list_approvals_for_instance(inst.id).await.unwrap()[0].status,
        "Approved"
    );

    let form = FormDefinitionRecord {
        id: Uuid::new_v4(),
        slug: format!("form-{}", &sfx[..8]),
        name: "Hardware Request".into(),
        description: "Order a laptop".into(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        target_kind: "Form".into(),
        workflow_definition_id: Some(def.id),
        questions_json: "[]".into(),
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    db.upsert_form_definition(&form).await.unwrap();
    assert_eq!(
        db.get_form_definition_by_slug(&form.slug)
            .await
            .unwrap()
            .unwrap()
            .id,
        form.id
    );

    let fw = FreezeWindowRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        name: "Year-End Freeze".into(),
        reason: "Financial close".into(),
        starts_at: now - Duration::hours(1),
        ends_at: now + Duration::hours(24),
        enforcement: "block".into(),
        created_at: now,
    };
    db.create_freeze_window(&fw).await.unwrap();
    assert_eq!(
        db.get_freeze_window(fw.id).await.unwrap().unwrap().id,
        fw.id
    );
    assert!(
        db.list_freeze_windows()
            .await
            .unwrap()
            .iter()
            .any(|w| w.id == fw.id)
    );
    let tmp_fw = FreezeWindowRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        name: "Temp Freeze".into(),
        reason: "Temporary test".into(),
        starts_at: now,
        ends_at: now + Duration::hours(2),
        enforcement: "warn".into(),
        created_at: now,
    };
    db.create_freeze_window(&tmp_fw).await.unwrap();
    assert!(db.delete_freeze_window(tmp_fw.id).await.unwrap());
    assert!(!db.delete_freeze_window(tmp_fw.id).await.unwrap());
    assert!(db.get_freeze_window(tmp_fw.id).await.unwrap().is_none());

    let proj = ProjectRecord {
        id: Uuid::new_v4(),
        entity_id: e.id,
        entity_path: e.path.as_str().to_string(),
        name: "Zero-Trust Migration".into(),
        description: "Move to mTLS".into(),
        stage: "Architecture".into(),
        budget: 45000.0,
        owner_id: u.id,
        linked_workflow_instance_id: Some(inst.id),
        created_at: now,
        updated_at: now,
    };
    db.create_project(&proj).await.unwrap();
    let mut loaded_proj = db.get_project(proj.id).await.unwrap().unwrap();
    loaded_proj.stage = "Security".into();
    loaded_proj.updated_at = Utc::now();
    db.update_project(&loaded_proj).await.unwrap();
    assert_eq!(
        db.get_project(proj.id).await.unwrap().unwrap().stage,
        "Security"
    );
}

pub async fn kb_ai_scenario(db: &Database) {
    let sfx = Uuid::new_v4().simple().to_string();
    let fr = entity(db, None, &format!("kbfr{}", &sfx[..8])).await;
    let de = entity(db, None, &format!("kbde{}", &sfx[..8])).await;
    let u = user(db, &format!("kbuser_{}", &sfx[..8])).await;
    let now = Utc::now();

    let pub_art = KbArticleRecord {
        id: Uuid::new_v4(),
        entity_id: fr.id,
        entity_path: fr.path.as_str().to_string(),
        slug: format!("vpn-guide-{}", &sfx[..8]),
        title: format!("WireGuard VPN Troubleshooting {}", &sfx[..6]),
        body_md: "Restart the WireGuard tunnel and verify UDP 51820 firewall rules.".into(),
        tags_json: r#"["vpn","network"]"#.into(),
        visibility: "Public".into(),
        version: 1,
        embedding_json: "[0.5, 0.5]".into(),
        author_id: u.id,
        created_at: now,
        updated_at: now,
    };
    let int_art = KbArticleRecord {
        id: Uuid::new_v4(),
        entity_id: fr.id,
        entity_path: fr.path.as_str().to_string(),
        slug: format!("bgp-runbook-{}", &sfx[..8]),
        title: format!(
            "Internal BGP Peering WireGuard Secret Runbook {}",
            &sfx[..6]
        ),
        body_md: "Internal-only peering router commands for WireGuard backbone.".into(),
        tags_json: r#"["bgp","internal"]"#.into(),
        visibility: "Internal".into(),
        version: 1,
        embedding_json: "[0.5, 0.5]".into(),
        author_id: u.id,
        created_at: now,
        updated_at: now,
    };
    let de_art = KbArticleRecord {
        id: Uuid::new_v4(),
        entity_id: de.id,
        entity_path: de.path.as_str().to_string(),
        slug: format!("de-vpn-{}", &sfx[..8]),
        title: format!("Berlin WireGuard Guide {}", &sfx[..6]),
        body_md: "Germany WireGuard endpoints.".into(),
        tags_json: r#"["vpn"]"#.into(),
        visibility: "Public".into(),
        version: 1,
        embedding_json: "[0.5, 0.5]".into(),
        author_id: u.id,
        created_at: now,
        updated_at: now,
    };

    db.create_kb_article(&pub_art).await.unwrap();
    db.create_kb_article(&int_art).await.unwrap();
    db.create_kb_article(&de_art).await.unwrap();

    let rev = KbRevisionRecord {
        id: Uuid::new_v4(),
        article_id: pub_art.id,
        version: 1,
        title: pub_art.title.clone(),
        body_md: pub_art.body_md.clone(),
        tags_json: pub_art.tags_json.clone(),
        visibility: pub_art.visibility.clone(),
        author_id: u.id,
        created_at: now,
    };
    db.create_kb_revision(&rev).await.unwrap();
    assert_eq!(db.list_kb_revisions(pub_art.id).await.unwrap().len(), 1);

    // Requester in FR (Public only) MUST NOT see Internal FR or Public DE articles via FTS.
    let req_hits = db
        .search_kb_articles(&KbSearchFilter {
            q: Some(format!("WireGuard {}", &sfx[..6])),
            public_scopes: vec![scope(&fr.path, true)],
            internal_scopes: vec![],
            limit: Some(10),
        })
        .await
        .unwrap();
    assert_eq!(req_hits.len(), 1);
    assert_eq!(req_hits[0].id, pub_art.id);

    // Technician in FR (Public + Internal) sees both FR articles, still NOT DE.
    let tech_hits = db
        .search_kb_articles(&KbSearchFilter {
            q: Some(format!("WireGuard {}", &sfx[..6])),
            public_scopes: vec![scope(&fr.path, true)],
            internal_scopes: vec![scope(&fr.path, true)],
            limit: Some(10),
        })
        .await
        .unwrap();
    assert_eq!(tech_hits.len(), 2);
    assert!(tech_hits.iter().all(|a| a.entity_id == fr.id));

    // AI entity policy + FinOps usage ledger roundtrip
    let policy = AiEntityPolicyRecord {
        entity_path: fr.path.as_str().to_string(),
        sovereign_only: true,
        monthly_budget_usd: 42.5,
        monthly_token_limit: 500_000,
        updated_at: now,
    };
    db.upsert_ai_policy(&policy).await.unwrap();
    let loaded_pol = db.get_ai_policy(fr.path.as_str()).await.unwrap().unwrap();
    assert!(loaded_pol.sovereign_only);
    assert!((loaded_pol.monthly_budget_usd - 42.5).abs() < 1e-6);

    let usage = AiUsageRecord {
        id: Uuid::new_v4(),
        entity_path: fr.path.as_str().to_string(),
        user_id: u.id,
        action: "summarize_ticket".into(),
        provider: "local_deterministic".into(),
        model: "llama3.2:3b".into(),
        prompt_tokens: 120,
        completion_tokens: 80,
        estimated_cost_usd: 0.0,
        cache_hit: false,
        sovereign_local: true,
        redacted_secrets: 1,
        latency_ms: 14,
        created_at: now,
    };
    db.record_ai_usage(&usage).await.unwrap();
    let listed = db
        .list_ai_usage(Some(now - Duration::minutes(1)))
        .await
        .unwrap();
    assert!(
        listed
            .iter()
            .any(|r| r.id == usage.id && r.redacted_secrets == 1)
    );
}

#[allow(dead_code)]
pub async fn vault_siem_scenario(db: &Database) {
    use ferrum_db::{AuditRepo, SiemLegalHoldRecord, SiemRepo, VaultRepo, VaultSecretRecord};

    let s = Uuid::new_v4().simple().to_string();
    let tag = &s[..8];
    let now = Utc::now();

    let entity = Entity {
        id: Uuid::new_v4(),
        parent_id: None,
        slug: format!("vs-{tag}"),
        name: format!("VaultSiem {tag}"),
        path: EntityPath::root().child_path(&format!("vs-{tag}")).unwrap(),
        created_at: now,
    };
    db.create_entity(&entity).await.unwrap();

    let creator = UserRecord {
        id: Uuid::new_v4(),
        username: format!("vs_creator_{tag}"),
        display_name: "Vault Creator".into(),
        email: format!("vs_creator_{tag}@example.test"),
        password_hash: "$argon2id$stub".into(),
        active: true,
        created_at: now,
    };
    let approver = UserRecord {
        id: Uuid::new_v4(),
        username: format!("vs_approver_{tag}"),
        display_name: "Vault Approver".into(),
        email: format!("vs_approver_{tag}@example.test"),
        password_hash: "$argon2id$stub".into(),
        active: true,
        created_at: now,
    };
    db.create_user(&creator).await.unwrap();
    db.create_user(&approver).await.unwrap();

    let sec = VaultSecretRecord {
        id: Uuid::new_v4(),
        entity_id: entity.id,
        entity_path: entity.path.as_str().to_string(),
        label: "Break-glass root SSH key".into(),
        linked_ticket_id: None,
        linked_ci_id: None,
        owner_id: creator.id,
        ciphertext: Some(vec![1, 2, 3, 4, 5]),
        nonce: Some(vec![9; 24]),
        require_second_approver: true,
        approved_by: None,
        approved_at: None,
        burned_by: None,
        burned_at: None,
        expires_at: now + Duration::hours(4),
        rotation_due_at: Some(now + Duration::days(30)),
        created_at: now,
    };
    db.create_vault_secret(&sec).await.unwrap();

    let scopes = vec![EntityScope {
        path: entity.path.as_str().to_string(),
        recursive: true,
    }];
    let list = db.list_vault_secrets(&scopes).await.unwrap();
    assert!(list.iter().any(|r| r.id == sec.id));

    // Self-approval MUST fail
    assert!(
        !db.approve_vault_secret(sec.id, creator.id, now)
            .await
            .unwrap()
    );
    // Distinct approver succeeds
    assert!(
        db.approve_vault_secret(sec.id, approver.id, now)
            .await
            .unwrap()
    );
    // Double-approval fails
    assert!(
        !db.approve_vault_secret(sec.id, approver.id, now)
            .await
            .unwrap()
    );

    // Atomic burn returns ciphertext+nonce once, then None forever, wiping bytes in DB
    let burned = db
        .burn_vault_secret(sec.id, approver.id, now)
        .await
        .unwrap();
    assert_eq!(burned, Some((vec![1, 2, 3, 4, 5], vec![9; 24])));
    assert_eq!(
        db.burn_vault_secret(sec.id, approver.id, now)
            .await
            .unwrap(),
        None
    );

    let after = db.get_vault_secret(sec.id).await.unwrap().unwrap();
    assert!(after.ciphertext.is_none());
    assert!(after.nonce.is_none());
    assert!(after.burned_at.is_some());

    // SIEM legal hold roundtrip
    let audit = db
        .append_audit(ferrum_db::NewAuditEntry {
            actor_id: Some(creator.id),
            entity_path: entity.path.as_str().to_string(),
            action: "vault.burned".into(),
            target_type: "vault_secret".into(),
            target_id: sec.id.to_string(),
            payload_json: "{}".into(),
            created_at: now,
        })
        .await
        .unwrap();

    let hold = SiemLegalHoldRecord {
        audit_seq: audit.seq,
        entity_path: entity.path.as_str().to_string(),
        reason: "NIS2 incident investigation".into(),
        placed_by: approver.id,
        created_at: now,
    };
    db.place_legal_hold(&hold).await.unwrap();
    let loaded_hold = db.get_legal_hold(audit.seq).await.unwrap().unwrap();
    assert_eq!(loaded_hold.reason, "NIS2 incident investigation");
    assert!(
        db.list_legal_holds(&scopes)
            .await
            .unwrap()
            .iter()
            .any(|h| h.audit_seq == audit.seq)
    );
    assert!(db.remove_legal_hold(audit.seq).await.unwrap());
    assert!(db.get_legal_hold(audit.seq).await.unwrap().is_none());
}

pub async fn entity_rename_scenario(db: &Database) {
    let suffix = Uuid::new_v4().simple().to_string();
    let slug = format!("org-{suffix}");
    let created = entity(db, None, &slug).await;
    assert_eq!(created.name, slug);

    assert!(
        db.update_entity_name(created.id, "Renamed Org Display Name")
            .await
            .unwrap()
    );
    let loaded = db.get_entity(created.id).await.unwrap().unwrap();
    assert_eq!(loaded.name, "Renamed Org Display Name");
    assert_eq!(loaded.slug, slug);
    assert_eq!(loaded.path, created.path);

    // Updating a non-existent entity ID returns false cleanly.
    assert!(
        !db.update_entity_name(Uuid::new_v4(), "Ghost Org")
            .await
            .unwrap()
    );
}

pub async fn iam_repo_scenario(db: &Database) {
    let suffix = Uuid::new_v4().simple().to_string();
    let e = entity(db, None, &format!("iam{}", &suffix[..8])).await;
    let u = user(db, &format!("iamuser_{}", &suffix[..8])).await;
    let role = Role {
        id: Uuid::new_v4(),
        name: format!("iamrole_{}", &suffix[..8]),
        permissions: BTreeSet::from([Permission::TicketRead, Permission::KbRead]),
    };
    db.create_role(&role).await.unwrap();

    assert_eq!(
        db.get_role_by_id(role.id).await.unwrap().unwrap().name,
        role.name
    );
    assert!(
        db.list_roles()
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == role.id)
    );

    assert!(
        db.update_user_profile(u.id, "Updated Display", "updated@example.test", false)
            .await
            .unwrap()
    );
    assert!(db.update_user_password(u.id, "newhash_stub").await.unwrap());
    let reloaded = db.get_user_by_id(u.id).await.unwrap().unwrap();
    assert_eq!(reloaded.display_name, "Updated Display");
    assert_eq!(reloaded.email, "updated@example.test");
    assert!(!reloaded.active);
    assert_eq!(reloaded.password_hash, "newhash_stub");

    db.assign_role(u.id, e.id, role.id, true).await.unwrap();
    let all = db.list_all_role_assignments().await.unwrap();
    let assignment = all
        .into_iter()
        .find(|a| a.user_id == u.id && a.entity_id == e.id && a.role_id == role.id)
        .unwrap();
    assert!(assignment.recursive);
    assert_eq!(assignment.role_name, role.name);
    assert_eq!(
        db.get_role_assignment(assignment.id)
            .await
            .unwrap()
            .unwrap()
            .id,
        assignment.id
    );
    assert!(db.delete_role_assignment(assignment.id).await.unwrap());
    assert!(!db.delete_role_assignment(assignment.id).await.unwrap());
    assert!(
        db.get_role_assignment(assignment.id)
            .await
            .unwrap()
            .is_none()
    );
}
