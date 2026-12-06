#![forbid(unsafe_code)]

//! Deterministic DAG Dry-Run Simulator & Live Workflow Execution Engine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use ferrum_core::{AuthorizedContext, AuthzError, DomainEvent, EntityPath, EventBus, Permission};
use ferrum_db::{
    AuditRepo, DbError, EntityRepo, FormDefinitionRecord, FreezeWindowRecord, NewAuditEntry,
    ProjectRecord, WorkflowApprovalRecord, WorkflowDefinitionRecord, WorkflowInstanceRecord,
    WorkflowRepo,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::change_guard::{FreezeEnforcement, FreezeWindow};
use crate::dag::{
    DagValidationError, EndOutcome, NodeKind, TargetKind, WorkflowDefinition, WorkflowEdge,
    WorkflowNode, builtin_templates, validate_dag,
};
use crate::expr::{EvalTrace, ExprError, evaluate_condition};
use crate::forms::{FormDefinition, FormError, FormQuestion, validate_submission};
use crate::projects::{Project, ProjectStage};

#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error("authorization error: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("DAG validation error: {0}")]
    Dag(#[from] DagValidationError),
    #[error("expression error: {0}")]
    Expr(#[from] ExprError),
    #[error("form validation error: {0}")]
    Form(#[from] FormError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid operation: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalDecisionKind {
    Approve,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub approver_id: Uuid,
    pub approver_name: String,
    pub decision: ApprovalDecisionKind,
    pub comment: String,
    pub decided_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuorumTally {
    pub node_id: String,
    pub approvals: u32,
    pub rejections: u32,
    pub quorum_required: u32,
    pub total_approvers: u32,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationTrace {
    pub visited_nodes: Vec<String>,
    pub evaluated_conditions: Vec<EvalTrace>,
    pub edges_taken: Vec<String>,
    pub quorum_tallies: Vec<QuorumTally>,
    pub hitl_gates_hit: Vec<String>,
    pub final_outcome: String,
}

/// Deterministic dry-run DAG simulator for the interactive visual designer.
///
/// `simulated_decisions` maps an Approval node's `id` to `"approve"` (default) or `"reject"`.
pub fn simulate_dag(
    def: &WorkflowDefinition,
    context: &Value,
    simulated_decisions: &BTreeMap<String, String>,
) -> Result<SimulationTrace, WorkflowError> {
    validate_dag(def)?;

    let nodes_by_id: BTreeMap<&str, &WorkflowNode> =
        def.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut out_edges: BTreeMap<&str, Vec<&WorkflowEdge>> = BTreeMap::new();
    for e in &def.edges {
        out_edges.entry(e.from.as_str()).or_default().push(e);
    }

    let start = def
        .nodes
        .iter()
        .find(|n| matches!(n.kind, NodeKind::Start))
        .ok_or_else(|| WorkflowError::Dag(DagValidationError::InvalidStartCount(0)))?;

    let mut visited_nodes: Vec<String> = Vec::new();
    let mut visited_set: BTreeSet<String> = BTreeSet::new();
    let mut evaluated_conditions: Vec<EvalTrace> = Vec::new();
    let mut edges_taken: Vec<String> = Vec::new();
    let mut quorum_tallies: Vec<QuorumTally> = Vec::new();
    let mut hitl_gates_hit: Vec<String> = Vec::new();
    let mut final_outcome = "InProgress".to_string();

    // Track incoming completed count for ParallelJoin nodes
    let mut join_hits: BTreeMap<String, u32> = BTreeMap::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    queue.push_back(start.id.as_str());

    while let Some(node_id) = queue.pop_front() {
        let node = nodes_by_id[node_id];

        if let NodeKind::ParallelJoin { quorum } = &node.kind {
            let count = join_hits.entry(node.id.clone()).or_insert(0);
            *count += 1;
            if *count < *quorum {
                continue;
            }
        }

        if !visited_set.insert(node.id.clone()) {
            continue;
        }
        visited_nodes.push(node.id.clone());

        let edges = out_edges.get(node_id).cloned().unwrap_or_default();

        match &node.kind {
            NodeKind::Start | NodeKind::ParallelSplit => {
                for edge in edges {
                    edges_taken.push(edge.id.clone());
                    queue.push_back(edge.to.as_str());
                }
            }
            NodeKind::FreezeCheck => {
                let in_freeze = crate::expr::resolve_path(context, "change.in_freeze")
                    .as_bool()
                    .unwrap_or(false);
                let branch = if in_freeze { "blocked" } else { "clear" };
                let matched: Vec<&WorkflowEdge> = edges
                    .iter()
                    .copied()
                    .filter(|e| {
                        e.condition_branch
                            .as_deref()
                            .is_none_or(|b| b.eq_ignore_ascii_case(branch))
                    })
                    .collect();
                for edge in matched {
                    edges_taken.push(edge.id.clone());
                    queue.push_back(edge.to.as_str());
                }
            }
            NodeKind::Condition { expr } => {
                let trace = evaluate_condition(expr, context)?;
                let expected = if trace.result { "true" } else { "false" };
                evaluated_conditions.push(trace);
                for edge in edges {
                    if edge
                        .condition_branch
                        .as_deref()
                        .is_some_and(|b| b.eq_ignore_ascii_case(expected))
                    {
                        edges_taken.push(edge.id.clone());
                        queue.push_back(edge.to.as_str());
                    }
                }
            }
            NodeKind::Approval {
                quorum_required,
                total_approvers,
                ..
            } => {
                let decision = simulated_decisions
                    .get(&node.id)
                    .map(String::as_str)
                    .unwrap_or("approve");
                let approved = !decision.eq_ignore_ascii_case("reject");
                let branch = if approved { "approved" } else { "rejected" };
                quorum_tallies.push(QuorumTally {
                    node_id: node.id.clone(),
                    approvals: if approved { *quorum_required } else { 0 },
                    rejections: if approved { 0 } else { 1 },
                    quorum_required: *quorum_required,
                    total_approvers: *total_approvers,
                    outcome: branch.to_string(),
                });
                for edge in edges {
                    if edge
                        .condition_branch
                        .as_deref()
                        .is_none_or(|b| b.eq_ignore_ascii_case(branch))
                    {
                        edges_taken.push(edge.id.clone());
                        queue.push_back(edge.to.as_str());
                    }
                }
            }
            NodeKind::ParallelJoin { quorum } => {
                let reached = join_hits.get(&node.id).copied().unwrap_or(0);
                let branch = if reached >= *quorum {
                    "approved"
                } else {
                    "rejected"
                };
                for edge in edges {
                    if edge
                        .condition_branch
                        .as_deref()
                        .is_none_or(|b| b.eq_ignore_ascii_case(branch))
                    {
                        edges_taken.push(edge.id.clone());
                        queue.push_back(edge.to.as_str());
                    }
                }
            }
            NodeKind::WebhookAction {
                action_name,
                require_hitl,
                ..
            } => {
                if *require_hitl {
                    hitl_gates_hit.push(format!("{}:{}", node.id, action_name));
                }
                for edge in edges {
                    edges_taken.push(edge.id.clone());
                    queue.push_back(edge.to.as_str());
                }
            }
            NodeKind::End { outcome } => {
                final_outcome = outcome.as_str().to_string();
                if matches!(outcome, EndOutcome::Rejected) {
                    // Rejection short-circuits remaining branches in simulation.
                    break;
                }
            }
        }
    }

    Ok(SimulationTrace {
        visited_nodes,
        evaluated_conditions,
        edges_taken,
        quorum_tallies,
        hitl_gates_hit,
        final_outcome,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowInstance {
    pub id: Uuid,
    pub definition_id: Uuid,
    pub definition_slug: String,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub target_type: String,
    pub target_id: String,
    pub status: String,
    pub current_node_id: String,
    pub context: Value,
    pub trace: SimulationTrace,
    pub requester_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalStep {
    pub id: Uuid,
    pub instance_id: Uuid,
    pub node_id: String,
    pub approver_role: String,
    pub quorum_required: u32,
    pub total_approvers: u32,
    pub allow_self_approval: bool,
    pub status: String,
    pub decisions: Vec<ApprovalDecision>,
    pub escalate_to_role: Option<String>,
    pub due_at: Option<DateTime<Utc>>,
    pub decided_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWorkflowInput {
    pub slug: String,
    pub name: String,
    pub entity_id: Uuid,
    pub target_kind: TargetKind,
    pub nodes: Vec<WorkflowNode>,
    pub edges: Vec<WorkflowEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFormInput {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub entity_id: Uuid,
    pub target_kind: TargetKind,
    pub workflow_definition_id: Option<Uuid>,
    pub questions: Vec<FormQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFreezeWindowInput {
    pub entity_id: Uuid,
    pub name: String,
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub enforcement: FreezeEnforcement,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateProjectInput {
    pub entity_id: Uuid,
    pub name: String,
    pub description: String,
    pub stage: ProjectStage,
    pub budget: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormSubmissionOutcome {
    pub form_slug: String,
    pub normalized_answers: Map<String, Value>,
    pub workflow_instance: Option<WorkflowInstance>,
}

#[derive(Clone)]
pub struct WorkflowService<R, B> {
    repo: Arc<R>,
    bus: Arc<B>,
}

impl<R, B> WorkflowService<R, B>
where
    R: WorkflowRepo + EntityRepo + AuditRepo + Send + Sync + 'static,
    B: EventBus + Send + Sync + 'static,
{
    pub fn new(repo: Arc<R>, bus: Arc<B>) -> Self {
        Self { repo, bus }
    }

    pub async fn seed_builtin_templates(
        &self,
        entity_id: Uuid,
        entity_path: EntityPath,
    ) -> Result<Vec<WorkflowDefinition>, WorkflowError> {
        let templates = builtin_templates(entity_id, entity_path);
        let mut persisted = Vec::with_capacity(templates.len());
        for tpl in templates {
            if let Some(existing) = self.repo.get_workflow_definition_by_slug(&tpl.slug).await? {
                persisted.push(record_to_def(existing)?);
            } else {
                validate_dag(&tpl)?;
                self.repo
                    .upsert_workflow_definition(&def_to_record(&tpl)?)
                    .await?;
                persisted.push(tpl);
            }
        }
        Ok(persisted)
    }

    pub async fn create_workflow(
        &self,
        ctx: &AuthorizedContext,
        input: CreateWorkflowInput,
    ) -> Result<WorkflowDefinition, WorkflowError> {
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("entity {}", input.entity_id)))?;
        ctx.require(Permission::WorkflowManage, &entity.path)?;

        let now = Utc::now();
        let def = WorkflowDefinition {
            id: Uuid::new_v4(),
            slug: input.slug.trim().to_string(),
            name: input.name.trim().to_string(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            target_kind: input.target_kind,
            version: 1,
            nodes: input.nodes,
            edges: input.edges,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        validate_dag(&def)?;
        self.repo
            .upsert_workflow_definition(&def_to_record(&def)?)
            .await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "workflow.definition_created".into(),
                target_type: "workflow_definition".into(),
                target_id: def.id.to_string(),
                payload_json: json!({ "slug": def.slug, "name": def.name }).to_string(),
                created_at: now,
            })
            .await?;

        Ok(def)
    }

    pub async fn list_workflows(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<WorkflowDefinition>, WorkflowError> {
        let all = self.repo.list_workflow_definitions().await?;
        let mut out = Vec::new();
        for rec in all {
            let def = record_to_def(rec)?;
            if ctx.can(Permission::WorkflowRead, &def.entity_path)
                || ctx.can(Permission::WorkflowManage, &def.entity_path)
            {
                out.push(def);
            }
        }
        Ok(out)
    }

    pub async fn get_workflow(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
    ) -> Result<WorkflowDefinition, WorkflowError> {
        let rec = self
            .repo
            .get_workflow_definition(id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("workflow {id}")))?;
        let def = record_to_def(rec)?;
        if !ctx.can(Permission::WorkflowRead, &def.entity_path)
            && !ctx.can(Permission::WorkflowManage, &def.entity_path)
        {
            return Err(AuthzError::Forbidden {
                permission: Permission::WorkflowRead,
                entity_path: def.entity_path.as_str().to_string(),
            }
            .into());
        }
        Ok(def)
    }

    pub async fn simulate_workflow(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
        context: &Value,
        simulated_decisions: &BTreeMap<String, String>,
    ) -> Result<SimulationTrace, WorkflowError> {
        let def = self.get_workflow(ctx, id).await?;
        simulate_dag(&def, context, simulated_decisions)
    }

    pub async fn start_instance(
        &self,
        ctx: &AuthorizedContext,
        definition_id: Uuid,
        entity_id: Uuid,
        target_type: impl Into<String>,
        target_id: impl Into<String>,
        mut context: Value,
    ) -> Result<WorkflowInstance, WorkflowError> {
        let entity = self
            .repo
            .get_entity(entity_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("entity {entity_id}")))?;
        if !ctx.can(Permission::WorkflowManage, &entity.path)
            && !ctx.can(Permission::TicketWrite, &entity.path)
        {
            return Err(AuthzError::Forbidden {
                permission: Permission::WorkflowManage,
                entity_path: entity.path.as_str().to_string(),
            }
            .into());
        }

        let def_rec = self
            .repo
            .get_workflow_definition(definition_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("workflow {definition_id}")))?;
        let def = record_to_def(def_rec)?;
        if !def.entity_path.is_ancestor_of(&entity.path) {
            return Err(AuthzError::Forbidden {
                permission: Permission::WorkflowRead,
                entity_path: def.entity_path.as_str().to_string(),
            }
            .into());
        }
        validate_dag(&def)?;

        // Enrich context with live freeze-window status if not explicitly provided.
        let now = Utc::now();
        let active_freezes = self.active_freezes_for_path(&entity.path, now).await?;
        if let Some(obj) = context.as_object_mut() {
            let change_entry = obj.entry("change").or_insert_with(|| json!({}));
            if let Some(change_obj) = change_entry.as_object_mut() {
                change_obj
                    .entry("in_freeze")
                    .or_insert_with(|| Value::Bool(!active_freezes.is_empty()));
            }
        }

        // Advance from Start until we hit Approval node(s) or End.
        let (status, current_node_id, trace, pending_approvals) =
            advance_until_pause(&def, &context, now)?;

        let inst_id = Uuid::new_v4();
        let target_type_s = target_type.into();
        let target_id_s = target_id.into();

        let inst = WorkflowInstance {
            id: inst_id,
            definition_id: def.id,
            definition_slug: def.slug.clone(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            target_type: target_type_s.clone(),
            target_id: target_id_s.clone(),
            status,
            current_node_id,
            context: context.clone(),
            trace,
            requester_id: ctx.user_id,
            created_at: now,
            updated_at: now,
        };

        self.repo
            .create_workflow_instance(&inst_to_record(&inst)?)
            .await?;

        for mut appr in pending_approvals {
            appr.instance_id = inst_id;
            self.repo
                .create_workflow_approval(&appr_to_record(&appr)?)
                .await?;
        }

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "workflow.started".into(),
                target_type: "workflow_instance".into(),
                target_id: inst.id.to_string(),
                payload_json: json!({
                    "workflow_slug": def.slug,
                    "target_type": target_type_s,
                    "target_id": target_id_s,
                    "status": inst.status
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::WorkflowStarted {
                instance_id: inst.id,
                workflow_slug: def.slug,
                entity_path: entity.path.as_str().to_string(),
                target_type: target_type_s,
                target_id: target_id_s,
                occurred_at: now,
            })
            .await;

        Ok(inst)
    }

    pub async fn list_instances(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<WorkflowInstance>, WorkflowError> {
        let all = self.repo.list_workflow_instances().await?;
        let mut out = Vec::new();
        for rec in all {
            let inst = record_to_inst(rec)?;
            if ctx.can(Permission::WorkflowRead, &inst.entity_path)
                || ctx.can(Permission::WorkflowManage, &inst.entity_path)
                || ctx.can(Permission::ChangeApprove, &inst.entity_path)
            {
                out.push(inst);
            }
        }
        Ok(out)
    }

    pub async fn list_pending_approvals(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<(ApprovalStep, WorkflowInstance)>, WorkflowError> {
        let pending = self.repo.list_workflow_approvals(Some("Pending")).await?;
        let mut out = Vec::new();
        for rec in pending {
            let appr = record_to_appr(rec)?;
            if let Some(inst_rec) = self.repo.get_workflow_instance(appr.instance_id).await? {
                let inst = record_to_inst(inst_rec)?;
                if ctx.can(Permission::ChangeApprove, &inst.entity_path)
                    || ctx.can(Permission::WorkflowManage, &inst.entity_path)
                    || ctx.can(Permission::WorkflowRead, &inst.entity_path)
                {
                    out.push((appr, inst));
                }
            }
        }
        Ok(out)
    }

    pub async fn decide_approval(
        &self,
        ctx: &AuthorizedContext,
        approval_id: Uuid,
        decision: ApprovalDecisionKind,
        comment: String,
    ) -> Result<(ApprovalStep, WorkflowInstance), WorkflowError> {
        let appr_rec = self
            .repo
            .get_workflow_approval(approval_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("approval {approval_id}")))?;
        let mut appr = record_to_appr(appr_rec)?;

        let inst_rec = self
            .repo
            .get_workflow_instance(appr.instance_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("instance {}", appr.instance_id)))?;
        let mut inst = record_to_inst(inst_rec)?;

        if !ctx.can(Permission::ChangeApprove, &inst.entity_path)
            && !ctx.can(Permission::WorkflowManage, &inst.entity_path)
        {
            return Err(AuthzError::Forbidden {
                permission: Permission::ChangeApprove,
                entity_path: inst.entity_path.as_str().to_string(),
            }
            .into());
        }

        if appr.status != "Pending" {
            return Err(WorkflowError::Invalid(format!(
                "approval is already '{}'",
                appr.status
            )));
        }

        if !appr.allow_self_approval && inst.requester_id == ctx.user_id {
            return Err(WorkflowError::Invalid(
                "anti-self-approval policy: requester cannot approve their own workflow".into(),
            ));
        }

        if appr.decisions.iter().any(|d| d.approver_id == ctx.user_id) {
            return Err(WorkflowError::Invalid(
                "actor has already submitted a decision on this approval step".into(),
            ));
        }

        let now = Utc::now();
        appr.decisions.push(ApprovalDecision {
            approver_id: ctx.user_id,
            approver_name: ctx.display_name.clone(),
            decision,
            comment: comment.clone(),
            decided_at: now,
        });

        let approvals_count = appr
            .decisions
            .iter()
            .filter(|d| d.decision == ApprovalDecisionKind::Approve)
            .count() as u32;
        let rejections_count = appr
            .decisions
            .iter()
            .filter(|d| d.decision == ApprovalDecisionKind::Reject)
            .count() as u32;

        let audit_action;
        if rejections_count > 0
            || (appr.total_approvers.saturating_sub(rejections_count) < appr.quorum_required)
        {
            appr.status = "Rejected".into();
            appr.decided_at = Some(now);
            inst.status = "Rejected".into();
            inst.updated_at = now;
            audit_action = "workflow.rejected";
        } else if approvals_count >= appr.quorum_required {
            appr.status = "Approved".into();
            appr.decided_at = Some(now);
            audit_action = "workflow.approved";

            // Check if all approvals for this instance are resolved.
            let siblings = self.repo.list_approvals_for_instance(inst.id).await?;
            let any_other_pending = siblings
                .iter()
                .any(|s| s.id != appr.id && s.status == "Pending");
            if !any_other_pending {
                inst.status = "Approved".into();
            }
            inst.updated_at = now;
        } else {
            audit_action = "workflow.approved";
            inst.updated_at = now;
        }

        self.repo
            .update_workflow_approval(&appr_to_record(&appr)?)
            .await?;
        self.repo
            .update_workflow_instance(&inst_to_record(&inst)?)
            .await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: inst.entity_path.as_str().to_string(),
                action: audit_action.into(),
                target_type: "workflow_approval".into(),
                target_id: appr.id.to_string(),
                payload_json: json!({
                    "instance_id": inst.id,
                    "node_id": appr.node_id,
                    "decision": decision,
                    "comment": comment,
                    "approvals": approvals_count,
                    "quorum_required": appr.quorum_required,
                    "step_status": appr.status,
                    "instance_status": inst.status
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        if decision == ApprovalDecisionKind::Reject {
            self.bus
                .publish(DomainEvent::WorkflowRejected {
                    instance_id: inst.id,
                    approval_id: appr.id,
                    approver_id: ctx.user_id,
                    entity_path: inst.entity_path.as_str().to_string(),
                    occurred_at: now,
                })
                .await;
        } else {
            self.bus
                .publish(DomainEvent::WorkflowApproved {
                    instance_id: inst.id,
                    approval_id: appr.id,
                    approver_id: ctx.user_id,
                    entity_path: inst.entity_path.as_str().to_string(),
                    occurred_at: now,
                })
                .await;
        }

        Ok((appr, inst))
    }

    /// Scans overdue pending approvals and escalates them to `escalate_to_role`,
    /// recording `workflow.escalated` in the SHA-256 audit log and EventBus.
    pub async fn process_sla_escalations(
        &self,
        now: DateTime<Utc>,
    ) -> Result<usize, WorkflowError> {
        let pending = self.repo.list_workflow_approvals(Some("Pending")).await?;
        let mut escalated = 0usize;
        for rec in pending {
            let mut appr = record_to_appr(rec)?;
            let Some(due) = appr.due_at else { continue };
            if now <= due {
                continue;
            }
            let Some(target_role) = appr.escalate_to_role.clone() else {
                continue;
            };
            appr.status = "Escalated".into();
            appr.decided_at = Some(now);
            self.repo
                .update_workflow_approval(&appr_to_record(&appr)?)
                .await?;

            if let Some(inst_rec) = self.repo.get_workflow_instance(appr.instance_id).await? {
                let mut inst = record_to_inst(inst_rec)?;
                inst.status = "Escalated".into();
                inst.updated_at = now;
                self.repo
                    .update_workflow_instance(&inst_to_record(&inst)?)
                    .await?;

                self.repo
                    .append_audit(NewAuditEntry {
                        actor_id: None,
                        entity_path: inst.entity_path.as_str().to_string(),
                        action: "workflow.escalated".into(),
                        target_type: "workflow_approval".into(),
                        target_id: appr.id.to_string(),
                        payload_json: json!({
                            "instance_id": inst.id,
                            "escalate_to_role": target_role
                        })
                        .to_string(),
                        created_at: now,
                    })
                    .await?;

                self.bus
                    .publish(DomainEvent::WorkflowEscalated {
                        instance_id: inst.id,
                        approval_id: appr.id,
                        escalate_to_role: target_role,
                        entity_path: inst.entity_path.as_str().to_string(),
                        occurred_at: now,
                    })
                    .await;
            }
            escalated += 1;
        }
        Ok(escalated)
    }

    // --- Dynamic Forms ---

    pub async fn create_form(
        &self,
        ctx: &AuthorizedContext,
        input: CreateFormInput,
    ) -> Result<FormDefinition, WorkflowError> {
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("entity {}", input.entity_id)))?;
        ctx.require(Permission::WorkflowManage, &entity.path)?;

        let now = Utc::now();
        let form = FormDefinition {
            id: Uuid::new_v4(),
            slug: input.slug.trim().to_string(),
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            target_kind: input.target_kind,
            workflow_definition_id: input.workflow_definition_id,
            questions: input.questions,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.repo
            .upsert_form_definition(&form_to_record(&form)?)
            .await?;
        Ok(form)
    }

    pub async fn list_forms(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<FormDefinition>, WorkflowError> {
        let all = self.repo.list_form_definitions().await?;
        let mut out = Vec::new();
        for rec in all {
            let form = record_to_form(rec)?;
            if ctx.can(Permission::TicketWrite, &form.entity_path)
                || ctx.can(Permission::WorkflowRead, &form.entity_path)
                || ctx.can(Permission::WorkflowManage, &form.entity_path)
            {
                out.push(form);
            }
        }
        Ok(out)
    }

    pub async fn get_form_by_slug(
        &self,
        ctx: &AuthorizedContext,
        slug: &str,
    ) -> Result<FormDefinition, WorkflowError> {
        let rec = self
            .repo
            .get_form_definition_by_slug(slug)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("form '{slug}'")))?;
        let form = record_to_form(rec)?;
        if !ctx.can(Permission::TicketWrite, &form.entity_path)
            && !ctx.can(Permission::WorkflowRead, &form.entity_path)
            && !ctx.can(Permission::WorkflowManage, &form.entity_path)
        {
            return Err(AuthzError::Forbidden {
                permission: Permission::TicketWrite,
                entity_path: form.entity_path.as_str().to_string(),
            }
            .into());
        }
        Ok(form)
    }

    pub async fn submit_form(
        &self,
        ctx: &AuthorizedContext,
        slug: &str,
        answers: &Map<String, Value>,
        linked_target_id: String,
    ) -> Result<FormSubmissionOutcome, WorkflowError> {
        let form = self.get_form_by_slug(ctx, slug).await?;
        let normalized = validate_submission(&form, answers)?;

        let mut context = json!({
            "form": Value::Object(normalized.clone()),
            "requester": { "id": ctx.user_id, "username": ctx.username }
        });
        if let Some(risk) = normalized.get("risk_score") {
            context["change"] = json!({ "risk_score": risk });
        }

        let workflow_instance = if let Some(wf_id) = form.workflow_definition_id {
            Some(
                self.start_instance(
                    ctx,
                    wf_id,
                    form.entity_id,
                    form.target_kind.as_str(),
                    linked_target_id,
                    context,
                )
                .await?,
            )
        } else {
            None
        };

        self.bus
            .publish(DomainEvent::FormSubmitted {
                form_slug: form.slug.clone(),
                ticket_id: None,
                workflow_instance_id: workflow_instance.as_ref().map(|i| i.id),
                entity_path: form.entity_path.as_str().to_string(),
                occurred_at: Utc::now(),
            })
            .await;

        Ok(FormSubmissionOutcome {
            form_slug: form.slug,
            normalized_answers: normalized,
            workflow_instance,
        })
    }

    // --- Freeze Windows ---

    pub async fn create_freeze_window(
        &self,
        ctx: &AuthorizedContext,
        input: CreateFreezeWindowInput,
    ) -> Result<FreezeWindow, WorkflowError> {
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("entity {}", input.entity_id)))?;
        ctx.require(Permission::WorkflowManage, &entity.path)?;
        if input.name.trim().is_empty() {
            return Err(WorkflowError::Invalid(
                "freeze window name must not be empty".into(),
            ));
        }
        if input.ends_at <= input.starts_at {
            return Err(WorkflowError::Invalid(
                "freeze window ends_at must be after starts_at".into(),
            ));
        }

        let now = Utc::now();
        let fw = FreezeWindow {
            id: Uuid::new_v4(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            name: input.name.trim().to_string(),
            reason: input.reason.trim().to_string(),
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            enforcement: input.enforcement,
            created_at: now,
        };
        self.repo.create_freeze_window(&fw_to_record(&fw)).await?;
        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "workflow.freeze_window_created".into(),
                target_type: "freeze_window".into(),
                target_id: fw.id.to_string(),
                payload_json: json!({
                    "name": fw.name,
                    "enforcement": fw.enforcement.as_str(),
                    "starts_at": fw.starts_at.to_rfc3339(),
                    "ends_at": fw.ends_at.to_rfc3339(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;
        Ok(fw)
    }

    pub async fn cancel_freeze_window(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
    ) -> Result<(), WorkflowError> {
        if !ctx.can_anywhere(Permission::WorkflowManage) {
            return Err(WorkflowError::Authz(AuthzError::Forbidden {
                permission: Permission::WorkflowManage,
                entity_path: "/root/".into(),
            }));
        }
        let rec = self
            .repo
            .get_freeze_window(id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("freeze window {id}")))?;
        let entity_path = EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?;
        ctx.require(Permission::WorkflowManage, &entity_path)?;

        if self.repo.delete_freeze_window(id).await? {
            let now = Utc::now();
            self.repo
                .append_audit(NewAuditEntry {
                    actor_id: Some(ctx.user_id),
                    entity_path: rec.entity_path.clone(),
                    action: "workflow.freeze_window_cancelled".into(),
                    target_type: "freeze_window".into(),
                    target_id: id.to_string(),
                    payload_json: json!({ "name": rec.name }).to_string(),
                    created_at: now,
                })
                .await?;
        }
        Ok(())
    }

    pub async fn list_freeze_windows(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<FreezeWindow>, WorkflowError> {
        let all = self.repo.list_freeze_windows().await?;
        let mut out = Vec::new();
        for rec in all {
            let fw = record_to_fw(rec)?;
            if ctx.can(Permission::WorkflowRead, &fw.entity_path)
                || ctx.can(Permission::WorkflowManage, &fw.entity_path)
                || ctx.can(Permission::ChangeApprove, &fw.entity_path)
                || ctx.can(Permission::TicketRead, &fw.entity_path)
            {
                out.push(fw);
            }
        }
        Ok(out)
    }

    pub async fn active_freezes_for_path(
        &self,
        target: &EntityPath,
        at: DateTime<Utc>,
    ) -> Result<Vec<FreezeWindow>, WorkflowError> {
        let all = self.repo.list_freeze_windows().await?;
        let mut out = Vec::new();
        for rec in all {
            let fw = record_to_fw(rec)?;
            if fw.covers(target, at) {
                out.push(fw);
            }
        }
        Ok(out)
    }

    // --- Projects ---

    pub async fn create_project(
        &self,
        ctx: &AuthorizedContext,
        input: CreateProjectInput,
    ) -> Result<Project, WorkflowError> {
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("entity {}", input.entity_id)))?;
        ctx.require(Permission::ProjectManage, &entity.path)?;

        let now = Utc::now();
        let proj = Project {
            id: Uuid::new_v4(),
            entity_id: entity.id,
            entity_path: entity.path.clone(),
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            stage: input.stage,
            budget: input.budget.max(0.0),
            owner_id: ctx.user_id,
            linked_workflow_instance_id: None,
            created_at: now,
            updated_at: now,
        };
        self.repo.create_project(&proj_to_record(&proj)).await?;
        Ok(proj)
    }

    pub async fn list_projects(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<Project>, WorkflowError> {
        let all = self.repo.list_projects().await?;
        let mut out = Vec::new();
        for rec in all {
            let proj = record_to_proj(rec)?;
            if ctx.can(Permission::ProjectManage, &proj.entity_path)
                || ctx.can(Permission::WorkflowRead, &proj.entity_path)
                || ctx.can(Permission::WorkflowManage, &proj.entity_path)
            {
                out.push(proj);
            }
        }
        Ok(out)
    }

    pub async fn request_project_stage_gate(
        &self,
        ctx: &AuthorizedContext,
        project_id: Uuid,
    ) -> Result<(Project, Option<WorkflowInstance>), WorkflowError> {
        let rec = self
            .repo
            .get_project(project_id)
            .await?
            .ok_or_else(|| WorkflowError::NotFound(format!("project {project_id}")))?;
        let mut proj = record_to_proj(rec)?;
        ctx.require(Permission::ProjectManage, &proj.entity_path)?;

        let next_stage = proj
            .stage
            .next()
            .ok_or_else(|| WorkflowError::Invalid("project is already Closed".into()))?;

        // Launch project_stage_gate workflow if defined; otherwise advance directly.
        let maybe_def = self
            .repo
            .get_workflow_definition_by_slug("project_stage_gate")
            .await?;

        let inst = if let Some(def_rec) = maybe_def {
            let ctx_json = json!({
                "project": {
                    "id": proj.id,
                    "name": proj.name,
                    "stage": proj.stage.as_str(),
                    "target_stage": next_stage.as_str(),
                    "budget": proj.budget
                }
            });
            let started = self
                .start_instance(
                    ctx,
                    def_rec.id,
                    proj.entity_id,
                    "Project",
                    proj.id.to_string(),
                    ctx_json,
                )
                .await?;
            proj.linked_workflow_instance_id = Some(started.id);
            Some(started)
        } else {
            proj.stage = next_stage;
            None
        };

        proj.updated_at = Utc::now();
        self.repo.update_project(&proj_to_record(&proj)).await?;

        self.bus
            .publish(DomainEvent::ProjectStageAdvanced {
                project_id: proj.id,
                stage: proj.stage.as_str().to_string(),
                entity_path: proj.entity_path.as_str().to_string(),
                occurred_at: proj.updated_at,
            })
            .await;

        Ok((proj, inst))
    }
}

/// Walks the DAG from `Start` evaluating Conditions / FreezeCheck / ParallelSplit
/// until reaching Approval node(s) (creating pending `ApprovalStep`s) or an `End` node.
fn advance_until_pause(
    def: &WorkflowDefinition,
    context: &Value,
    now: DateTime<Utc>,
) -> Result<(String, String, SimulationTrace, Vec<ApprovalStep>), WorkflowError> {
    let nodes_by_id: BTreeMap<&str, &WorkflowNode> =
        def.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut out_edges: BTreeMap<&str, Vec<&WorkflowEdge>> = BTreeMap::new();
    for e in &def.edges {
        out_edges.entry(e.from.as_str()).or_default().push(e);
    }

    let start = def
        .nodes
        .iter()
        .find(|n| matches!(n.kind, NodeKind::Start))
        .ok_or_else(|| WorkflowError::Dag(DagValidationError::InvalidStartCount(0)))?;

    let mut visited_nodes = Vec::new();
    let mut visited_set = BTreeSet::new();
    let mut evaluated_conditions = Vec::new();
    let mut edges_taken = Vec::new();
    let mut hitl_gates_hit = Vec::new();
    let mut pending_approvals = Vec::new();
    let mut status = "Running".to_string();
    let mut current_node_id = start.id.clone();

    let mut queue = VecDeque::new();
    queue.push_back(start.id.as_str());

    while let Some(node_id) = queue.pop_front() {
        if !visited_set.insert(node_id.to_string()) {
            continue;
        }
        let node = nodes_by_id[node_id];
        visited_nodes.push(node.id.clone());
        current_node_id = node.id.clone();
        let edges = out_edges.get(node_id).cloned().unwrap_or_default();

        match &node.kind {
            NodeKind::Start | NodeKind::ParallelSplit => {
                for edge in edges {
                    edges_taken.push(edge.id.clone());
                    queue.push_back(edge.to.as_str());
                }
            }
            NodeKind::FreezeCheck => {
                let in_freeze = crate::expr::resolve_path(context, "change.in_freeze")
                    .as_bool()
                    .unwrap_or(false);
                let branch = if in_freeze { "blocked" } else { "clear" };
                for edge in edges {
                    if edge
                        .condition_branch
                        .as_deref()
                        .is_none_or(|b| b.eq_ignore_ascii_case(branch))
                    {
                        edges_taken.push(edge.id.clone());
                        queue.push_back(edge.to.as_str());
                    }
                }
            }
            NodeKind::Condition { expr } => {
                let trace = evaluate_condition(expr, context)?;
                let expected = if trace.result { "true" } else { "false" };
                evaluated_conditions.push(trace);
                for edge in edges {
                    if edge
                        .condition_branch
                        .as_deref()
                        .is_some_and(|b| b.eq_ignore_ascii_case(expected))
                    {
                        edges_taken.push(edge.id.clone());
                        queue.push_back(edge.to.as_str());
                    }
                }
            }
            NodeKind::Approval {
                approver_role,
                quorum_required,
                total_approvers,
                timeout_hours,
                escalate_to_role,
                allow_self_approval,
            } => {
                status = "WaitingApproval".into();
                pending_approvals.push(ApprovalStep {
                    id: Uuid::new_v4(),
                    instance_id: Uuid::nil(),
                    node_id: node.id.clone(),
                    approver_role: approver_role.clone(),
                    quorum_required: *quorum_required,
                    total_approvers: *total_approvers,
                    allow_self_approval: *allow_self_approval,
                    status: "Pending".into(),
                    decisions: Vec::new(),
                    escalate_to_role: escalate_to_role.clone(),
                    due_at: Some(now + Duration::hours(i64::from(*timeout_hours))),
                    decided_at: None,
                    created_at: now,
                });
            }
            NodeKind::WebhookAction { action_name, .. } => {
                // Explicit HITL gate: never auto-fire mutating webhooks without human approval.
                hitl_gates_hit.push(format!("{}:{}", node.id, action_name));
                status = "WaitingHitl".into();
                pending_approvals.push(ApprovalStep {
                    id: Uuid::new_v4(),
                    instance_id: Uuid::nil(),
                    node_id: node.id.clone(),
                    approver_role: "operator_hitl".into(),
                    quorum_required: 1,
                    total_approvers: 1,
                    allow_self_approval: false,
                    status: "Pending".into(),
                    decisions: Vec::new(),
                    escalate_to_role: Some("admin".into()),
                    due_at: Some(now + Duration::hours(24)),
                    decided_at: None,
                    created_at: now,
                });
            }
            NodeKind::ParallelJoin { .. } => {
                status = "WaitingApproval".into();
            }
            NodeKind::End { outcome } => {
                if pending_approvals.is_empty() {
                    status = outcome.as_str().to_string();
                }
            }
        }
    }

    let trace = SimulationTrace {
        visited_nodes,
        evaluated_conditions,
        edges_taken,
        quorum_tallies: Vec::new(),
        hitl_gates_hit,
        final_outcome: status.clone(),
    };

    Ok((status, current_node_id, trace, pending_approvals))
}

// --- Record conversion helpers ---

fn def_to_record(def: &WorkflowDefinition) -> Result<WorkflowDefinitionRecord, WorkflowError> {
    Ok(WorkflowDefinitionRecord {
        id: def.id,
        slug: def.slug.clone(),
        name: def.name.clone(),
        entity_id: def.entity_id,
        entity_path: def.entity_path.as_str().to_string(),
        target_kind: def.target_kind.as_str().to_string(),
        version: def.version,
        nodes_json: serde_json::to_string(&def.nodes)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        edges_json: serde_json::to_string(&def.edges)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        enabled: def.enabled,
        created_at: def.created_at,
        updated_at: def.updated_at,
    })
}

fn record_to_def(rec: WorkflowDefinitionRecord) -> Result<WorkflowDefinition, WorkflowError> {
    Ok(WorkflowDefinition {
        id: rec.id,
        slug: rec.slug,
        name: rec.name,
        entity_id: rec.entity_id,
        entity_path: EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        target_kind: TargetKind::parse(&rec.target_kind).unwrap_or(TargetKind::Ticket),
        version: rec.version,
        nodes: serde_json::from_str(&rec.nodes_json)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        edges: serde_json::from_str(&rec.edges_json)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        enabled: rec.enabled,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    })
}

fn inst_to_record(inst: &WorkflowInstance) -> Result<WorkflowInstanceRecord, WorkflowError> {
    Ok(WorkflowInstanceRecord {
        id: inst.id,
        definition_id: inst.definition_id,
        definition_slug: inst.definition_slug.clone(),
        entity_id: inst.entity_id,
        entity_path: inst.entity_path.as_str().to_string(),
        target_type: inst.target_type.clone(),
        target_id: inst.target_id.clone(),
        status: inst.status.clone(),
        current_node_id: inst.current_node_id.clone(),
        context_json: serde_json::to_string(&inst.context)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        trace_json: serde_json::to_string(&inst.trace)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        requester_id: inst.requester_id,
        created_at: inst.created_at,
        updated_at: inst.updated_at,
    })
}

fn record_to_inst(rec: WorkflowInstanceRecord) -> Result<WorkflowInstance, WorkflowError> {
    Ok(WorkflowInstance {
        id: rec.id,
        definition_id: rec.definition_id,
        definition_slug: rec.definition_slug,
        entity_id: rec.entity_id,
        entity_path: EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        target_type: rec.target_type,
        target_id: rec.target_id,
        status: rec.status,
        current_node_id: rec.current_node_id,
        context: serde_json::from_str(&rec.context_json)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        trace: serde_json::from_str(&rec.trace_json).unwrap_or(SimulationTrace {
            visited_nodes: vec![],
            evaluated_conditions: vec![],
            edges_taken: vec![],
            quorum_tallies: vec![],
            hitl_gates_hit: vec![],
            final_outcome: "Unknown".into(),
        }),
        requester_id: rec.requester_id,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    })
}

fn appr_to_record(appr: &ApprovalStep) -> Result<WorkflowApprovalRecord, WorkflowError> {
    Ok(WorkflowApprovalRecord {
        id: appr.id,
        instance_id: appr.instance_id,
        node_id: appr.node_id.clone(),
        approver_role: appr.approver_role.clone(),
        quorum_required: appr.quorum_required as i32,
        total_approvers: appr.total_approvers as i32,
        allow_self_approval: appr.allow_self_approval,
        status: appr.status.clone(),
        decisions_json: serde_json::to_string(&appr.decisions)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        escalate_to_role: appr.escalate_to_role.clone(),
        due_at: appr.due_at,
        decided_at: appr.decided_at,
        created_at: appr.created_at,
    })
}

fn record_to_appr(rec: WorkflowApprovalRecord) -> Result<ApprovalStep, WorkflowError> {
    Ok(ApprovalStep {
        id: rec.id,
        instance_id: rec.instance_id,
        node_id: rec.node_id,
        approver_role: rec.approver_role,
        quorum_required: rec.quorum_required.max(1) as u32,
        total_approvers: rec.total_approvers.max(1) as u32,
        allow_self_approval: rec.allow_self_approval,
        status: rec.status,
        decisions: serde_json::from_str(&rec.decisions_json).unwrap_or_default(),
        escalate_to_role: rec.escalate_to_role,
        due_at: rec.due_at,
        decided_at: rec.decided_at,
        created_at: rec.created_at,
    })
}

fn form_to_record(form: &FormDefinition) -> Result<FormDefinitionRecord, WorkflowError> {
    Ok(FormDefinitionRecord {
        id: form.id,
        slug: form.slug.clone(),
        name: form.name.clone(),
        description: form.description.clone(),
        entity_id: form.entity_id,
        entity_path: form.entity_path.as_str().to_string(),
        target_kind: form.target_kind.as_str().to_string(),
        workflow_definition_id: form.workflow_definition_id,
        questions_json: serde_json::to_string(&form.questions)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        enabled: form.enabled,
        created_at: form.created_at,
        updated_at: form.updated_at,
    })
}

fn record_to_form(rec: FormDefinitionRecord) -> Result<FormDefinition, WorkflowError> {
    Ok(FormDefinition {
        id: rec.id,
        slug: rec.slug,
        name: rec.name,
        description: rec.description,
        entity_id: rec.entity_id,
        entity_path: EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        target_kind: TargetKind::parse(&rec.target_kind).unwrap_or(TargetKind::Form),
        workflow_definition_id: rec.workflow_definition_id,
        questions: serde_json::from_str(&rec.questions_json).unwrap_or_default(),
        enabled: rec.enabled,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    })
}

fn fw_to_record(fw: &FreezeWindow) -> FreezeWindowRecord {
    FreezeWindowRecord {
        id: fw.id,
        entity_id: fw.entity_id,
        entity_path: fw.entity_path.as_str().to_string(),
        name: fw.name.clone(),
        reason: fw.reason.clone(),
        starts_at: fw.starts_at,
        ends_at: fw.ends_at,
        enforcement: fw.enforcement.as_str().to_string(),
        created_at: fw.created_at,
    }
}

fn record_to_fw(rec: FreezeWindowRecord) -> Result<FreezeWindow, WorkflowError> {
    Ok(FreezeWindow {
        id: rec.id,
        entity_id: rec.entity_id,
        entity_path: EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        name: rec.name,
        reason: rec.reason,
        starts_at: rec.starts_at,
        ends_at: rec.ends_at,
        enforcement: FreezeEnforcement::parse(&rec.enforcement).unwrap_or(FreezeEnforcement::Warn),
        created_at: rec.created_at,
    })
}

fn proj_to_record(proj: &Project) -> ProjectRecord {
    ProjectRecord {
        id: proj.id,
        entity_id: proj.entity_id,
        entity_path: proj.entity_path.as_str().to_string(),
        name: proj.name.clone(),
        description: proj.description.clone(),
        stage: proj.stage.as_str().to_string(),
        budget: proj.budget,
        owner_id: proj.owner_id,
        linked_workflow_instance_id: proj.linked_workflow_instance_id,
        created_at: proj.created_at,
        updated_at: proj.updated_at,
    }
}

fn record_to_proj(rec: ProjectRecord) -> Result<Project, WorkflowError> {
    Ok(Project {
        id: rec.id,
        entity_id: rec.entity_id,
        entity_path: EntityPath::parse(&rec.entity_path)
            .map_err(|e| WorkflowError::Invalid(e.to_string()))?,
        name: rec.name,
        description: rec.description,
        stage: ProjectStage::parse(&rec.stage).unwrap_or(ProjectStage::Proposal),
        budget: rec.budget,
        owner_id: rec.owner_id,
        linked_workflow_instance_id: rec.linked_workflow_instance_id,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_core::{Entity, InMemoryBus, RoleAssignment};
    use ferrum_db::{Database, UserRecord, UserRepo};

    #[test]
    fn simulates_production_change_cab_parallel_quorum_and_hitl() {
        let templates = builtin_templates(Uuid::new_v4(), EntityPath::root());
        let cab = templates
            .iter()
            .find(|t| t.slug == "production_change_cab")
            .unwrap();

        let high_risk = json!({
            "change": { "risk_score": 82, "in_freeze": true }
        });
        let trace = simulate_dag(cab, &high_risk, &BTreeMap::new()).unwrap();
        assert_eq!(trace.final_outcome, "Approved");
        assert!(trace.visited_nodes.contains(&"split_cab".to_string()));
        assert!(trace.visited_nodes.contains(&"cab_approval".to_string()));
        assert!(trace.visited_nodes.contains(&"sec_approval".to_string()));
        assert!(trace.visited_nodes.contains(&"join_cab".to_string()));
        assert_eq!(trace.hitl_gates_hit, vec!["n8n_deploy:trigger_n8n_deploy"]);

        // Rejecting SecOps short-circuits to Rejected
        let mut decisions = BTreeMap::new();
        decisions.insert("sec_approval".to_string(), "reject".to_string());
        let rejected = simulate_dag(cab, &high_risk, &decisions).unwrap();
        assert_eq!(rejected.final_outcome, "Rejected");
    }

    #[tokio::test]
    async fn enforces_anti_self_approval_quorum_and_audit_chain() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(64));
        let svc = WorkflowService::new(db.clone(), bus);

        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();

        let requester = UserRecord {
            id: Uuid::new_v4(),
            username: "req".into(),
            display_name: "Requester".into(),
            email: "req@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let approver1 = UserRecord {
            id: Uuid::new_v4(),
            username: "appr1".into(),
            display_name: "Approver 1".into(),
            email: "a1@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let approver2 = UserRecord {
            id: Uuid::new_v4(),
            username: "appr2".into(),
            display_name: "Approver 2".into(),
            email: "a2@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        for u in [&requester, &approver1, &approver2] {
            db.create_user(u).await.unwrap();
        }

        let mk_ctx = |u: &UserRecord| {
            AuthorizedContext::new(
                u.id,
                &u.username,
                &u.display_name,
                vec![RoleAssignment {
                    user_id: u.id,
                    entity_id: root.id,
                    entity_path: root.path.clone(),
                    recursive: true,
                    role_id: Uuid::new_v4(),
                    permissions: Permission::all(),
                }],
            )
        };
        let req_ctx = mk_ctx(&requester);
        let a1_ctx = mk_ctx(&approver1);
        let a2_ctx = mk_ctx(&approver2);

        let tpls = svc
            .seed_builtin_templates(root.id, root.path.clone())
            .await
            .unwrap();
        let purchase = tpls
            .iter()
            .find(|t| t.slug == "it_purchase_tiered")
            .unwrap();

        let inst = svc
            .start_instance(
                &req_ctx,
                purchase.id,
                root.id,
                "Form",
                "sub-1",
                json!({ "form": { "amount": 2500.0 } }),
            )
            .await
            .unwrap();
        assert_eq!(inst.status, "WaitingApproval");

        let pending = svc.list_pending_approvals(&a1_ctx).await.unwrap();
        assert_eq!(pending.len(), 1);
        let appr_id = pending[0].0.id;
        assert_eq!(pending[0].0.quorum_required, 2);

        // Requester cannot self-approve
        assert!(
            svc.decide_approval(
                &req_ctx,
                appr_id,
                ApprovalDecisionKind::Approve,
                "ok".into()
            )
            .await
            .is_err()
        );

        // First approver votes -> still Pending (1/2)
        let (step1, inst1) = svc
            .decide_approval(
                &a1_ctx,
                appr_id,
                ApprovalDecisionKind::Approve,
                "LGTM".into(),
            )
            .await
            .unwrap();
        assert_eq!(step1.status, "Pending");
        assert_eq!(inst1.status, "WaitingApproval");

        // Second approver votes -> quorum 2/2 met -> Approved!
        let (step2, inst2) = svc
            .decide_approval(
                &a2_ctx,
                appr_id,
                ApprovalDecisionKind::Approve,
                "Approved".into(),
            )
            .await
            .unwrap();
        assert_eq!(step2.status, "Approved");
        assert_eq!(inst2.status, "Approved");

        let audit = db.list_audit_entries().await.unwrap();
        ferrum_core::HashChain::verify(&audit).unwrap();
        assert!(audit.iter().any(|e| e.action == "workflow.started"));
        assert!(audit.iter().any(|e| e.action == "workflow.approved"));
    }

    #[tokio::test]
    async fn start_instance_blocks_cross_entity_workflow_definition() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(32));
        let svc = WorkflowService::new(db.clone(), bus);
        let now = Utc::now();

        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "fr".into(),
            name: "France".into(),
            path: root.path.child_path("fr").unwrap(),
            created_at: now,
        };
        let de = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "de".into(),
            name: "Germany".into(),
            path: root.path.child_path("de").unwrap(),
            created_at: now,
        };
        for e in [&root, &fr, &de] {
            db.create_entity(e).await.unwrap();
        }

        let fr_admin = UserRecord {
            id: Uuid::new_v4(),
            username: "fr-admin".into(),
            display_name: "FR Admin".into(),
            email: "fr-admin@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let de_tech = UserRecord {
            id: Uuid::new_v4(),
            username: "de-tech".into(),
            display_name: "DE Tech".into(),
            email: "de-tech@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&fr_admin).await.unwrap();
        db.create_user(&de_tech).await.unwrap();

        let fr_ctx = AuthorizedContext::new(
            fr_admin.id,
            "fr-admin",
            "FR Admin",
            vec![RoleAssignment {
                user_id: fr_admin.id,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::WorkflowManage,
                    Permission::WorkflowRead,
                    Permission::TicketWrite,
                ]),
            }],
        );
        let de_ctx = AuthorizedContext::new(
            de_tech.id,
            "de-tech",
            "DE Tech",
            vec![RoleAssignment {
                user_id: de_tech.id,
                entity_id: de.id,
                entity_path: de.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::WorkflowManage,
                    Permission::WorkflowRead,
                    Permission::TicketWrite,
                ]),
            }],
        );

        let fr_wf = svc
            .create_workflow(
                &fr_ctx,
                CreateWorkflowInput {
                    slug: "fr-confidential-approval".into(),
                    name: "FR Confidential Approval".into(),
                    entity_id: fr.id,
                    target_kind: TargetKind::Ticket,
                    nodes: vec![
                        WorkflowNode {
                            id: "start".into(),
                            label: "Start".into(),
                            kind: NodeKind::Start,
                            x: 0,
                            y: 0,
                        },
                        WorkflowNode {
                            id: "end".into(),
                            label: "Done".into(),
                            kind: NodeKind::End {
                                outcome: EndOutcome::Approved,
                            },
                            x: 100,
                            y: 0,
                        },
                    ],
                    edges: vec![WorkflowEdge {
                        id: "e1".into(),
                        from: "start".into(),
                        to: "end".into(),
                        condition_branch: None,
                        label: None,
                    }],
                },
            )
            .await
            .unwrap();

        // Cross-entity DE tech MUST NOT start an FR-scoped workflow using DE's entity_id.
        let err = svc
            .start_instance(&de_ctx, fr_wf.id, de.id, "Ticket", "t-1", json!({}))
            .await;
        assert!(
            matches!(err, Err(WorkflowError::Authz(_))),
            "expected Authz error when starting foreign entity workflow, got: {err:?}"
        );

        // Built-in /root/ template MUST still work for child entity /root/de/.
        let tpls = svc
            .seed_builtin_templates(root.id, root.path.clone())
            .await
            .unwrap();
        let root_tpl = tpls
            .iter()
            .find(|t| t.slug == "it_purchase_tiered")
            .unwrap();
        assert!(
            svc.start_instance(
                &de_ctx,
                root_tpl.id,
                de.id,
                "Form",
                "f-1",
                json!({ "form": { "amount": 500.0 } }),
            )
            .await
            .is_ok()
        );
    }
}
