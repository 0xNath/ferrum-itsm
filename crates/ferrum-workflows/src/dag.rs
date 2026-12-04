#![forbid(unsafe_code)]

//! Typed DAG workflow model, Kahn's topological cycle validator, reachability &
//! expression syntax validator, and 4 built-in validated workflow templates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Utc};
use ferrum_core::EntityPath;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::expr::parse_expr;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DagValidationError {
    #[error("workflow must contain at least one node")]
    EmptyGraph,
    #[error("duplicate node id '{0}'")]
    DuplicateNodeId(String),
    #[error("workflow must have exactly one Start node (found {0})")]
    InvalidStartCount(usize),
    #[error("workflow must have at least one End node")]
    MissingEndNode,
    #[error("edge '{edge_id}' references unknown node '{node_id}'")]
    UnknownEdgeEndpoint { edge_id: String, node_id: String },
    #[error("workflow graph contains a cycle involving node(s): {0}")]
    CycleDetected(String),
    #[error("unreachable node(s) from Start: {0}")]
    UnreachableNodes(String),
    #[error("condition node '{node_id}' has invalid expression: {reason}")]
    InvalidConditionExpr { node_id: String, reason: String },
    #[error("approval node '{node_id}' has invalid quorum ({quorum}/{total})")]
    InvalidQuorum {
        node_id: String,
        quorum: u32,
        total: u32,
    },
    #[error("webhook action node '{node_id}' must enforce require_hitl = true")]
    WebhookMissingHitl { node_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    Ticket,
    Change,
    Project,
    Form,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ticket => "Ticket",
            Self::Change => "Change",
            Self::Project => "Project",
            Self::Form => "Form",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ticket" => Some(Self::Ticket),
            "change" => Some(Self::Change),
            "project" => Some(Self::Project),
            "form" => Some(Self::Form),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndOutcome {
    Approved,
    Rejected,
    Escalated,
}

impl EndOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Escalated => "Escalated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum NodeKind {
    Start,
    Condition {
        expr: String,
    },
    Approval {
        approver_role: String,
        quorum_required: u32,
        total_approvers: u32,
        timeout_hours: u32,
        #[serde(default)]
        escalate_to_role: Option<String>,
        #[serde(default)]
        allow_self_approval: bool,
    },
    ParallelSplit,
    ParallelJoin {
        quorum: u32,
    },
    FreezeCheck,
    WebhookAction {
        target_url: String,
        action_name: String,
        #[serde(default = "default_true")]
        require_hitl: bool,
    },
    End {
        outcome: EndOutcome,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    #[serde(default)]
    pub x: i32,
    #[serde(default)]
    pub y: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    /// Optional branch selector: `"true"`, `"false"`, `"approved"`, `"rejected"`,
    /// `"blocked"`, `"clear"`.
    #[serde(default)]
    pub condition_branch: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowDefinition {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub target_kind: TargetKind,
    pub version: i32,
    pub nodes: Vec<WorkflowNode>,
    pub edges: Vec<WorkflowEdge>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Validates a `WorkflowDefinition`:
/// - Non-empty, unique node IDs
/// - Exactly one `Start` node and at least one `End` node
/// - Every edge endpoint exists
/// - Acyclic via Kahn's topological sort
/// - Every node is reachable from `Start`
/// - Every `Condition` expression parses cleanly with the zero-`eval` parser
/// - Every `Approval` has `1 <= quorum_required <= total_approvers`
/// - Every `WebhookAction` enforces `require_hitl == true`
pub fn validate_dag(def: &WorkflowDefinition) -> Result<Vec<String>, DagValidationError> {
    if def.nodes.is_empty() {
        return Err(DagValidationError::EmptyGraph);
    }

    let mut nodes_by_id: BTreeMap<&str, &WorkflowNode> = BTreeMap::new();
    let mut start_id: Option<&str> = None;
    let mut start_count = 0usize;
    let mut end_count = 0usize;

    for node in &def.nodes {
        if nodes_by_id.insert(node.id.as_str(), node).is_some() {
            return Err(DagValidationError::DuplicateNodeId(node.id.clone()));
        }
        match &node.kind {
            NodeKind::Start => {
                start_count += 1;
                start_id = Some(node.id.as_str());
            }
            NodeKind::End { .. } => {
                end_count += 1;
            }
            NodeKind::Condition { expr } => {
                parse_expr(expr).map_err(|e| DagValidationError::InvalidConditionExpr {
                    node_id: node.id.clone(),
                    reason: e.to_string(),
                })?;
            }
            NodeKind::Approval {
                quorum_required,
                total_approvers,
                ..
            } => {
                if *quorum_required == 0 || *quorum_required > *total_approvers {
                    return Err(DagValidationError::InvalidQuorum {
                        node_id: node.id.clone(),
                        quorum: *quorum_required,
                        total: *total_approvers,
                    });
                }
            }
            NodeKind::WebhookAction { require_hitl, .. } => {
                if !*require_hitl {
                    return Err(DagValidationError::WebhookMissingHitl {
                        node_id: node.id.clone(),
                    });
                }
            }
            NodeKind::ParallelSplit | NodeKind::ParallelJoin { .. } | NodeKind::FreezeCheck => {}
        }
    }

    if start_count != 1 {
        return Err(DagValidationError::InvalidStartCount(start_count));
    }
    if end_count == 0 {
        return Err(DagValidationError::MissingEndNode);
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    for id in nodes_by_id.keys() {
        adj.insert(*id, Vec::new());
        in_degree.insert(*id, 0);
    }

    for edge in &def.edges {
        if !nodes_by_id.contains_key(edge.from.as_str()) {
            return Err(DagValidationError::UnknownEdgeEndpoint {
                edge_id: edge.id.clone(),
                node_id: edge.from.clone(),
            });
        }
        if !nodes_by_id.contains_key(edge.to.as_str()) {
            return Err(DagValidationError::UnknownEdgeEndpoint {
                edge_id: edge.id.clone(),
                node_id: edge.to.clone(),
            });
        }
        adj.get_mut(edge.from.as_str())
            .unwrap()
            .push(edge.to.as_str());
        *in_degree.get_mut(edge.to.as_str()).unwrap() += 1;
    }

    // Kahn's topological sort for cycle detection.
    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut topo_order: Vec<String> = Vec::with_capacity(def.nodes.len());

    while let Some(u) = queue.pop_front() {
        topo_order.push(u.to_string());
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                let deg = in_degree.get_mut(v).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(v);
                }
            }
        }
    }

    if topo_order.len() != def.nodes.len() {
        let cycle_nodes: Vec<&str> = in_degree
            .into_iter()
            .filter(|(_, deg)| *deg > 0)
            .map(|(id, _)| id)
            .collect();
        return Err(DagValidationError::CycleDetected(cycle_nodes.join(", ")));
    }

    // Reachability BFS from Start.
    let start = start_id.unwrap();
    let mut reachable: BTreeSet<&str> = BTreeSet::new();
    let mut bfs = VecDeque::new();
    reachable.insert(start);
    bfs.push_back(start);
    while let Some(u) = bfs.pop_front() {
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                if reachable.insert(v) {
                    bfs.push_back(v);
                }
            }
        }
    }

    if reachable.len() != def.nodes.len() {
        let unreachable: Vec<&str> = nodes_by_id
            .keys()
            .copied()
            .filter(|id| !reachable.contains(id))
            .collect();
        return Err(DagValidationError::UnreachableNodes(unreachable.join(", ")));
    }

    Ok(topo_order)
}

/// Returns the 4 built-in validated workflow templates.
pub fn builtin_templates(entity_id: Uuid, entity_path: EntityPath) -> Vec<WorkflowDefinition> {
    let now = Utc::now();

    let it_purchase = WorkflowDefinition {
        id: Uuid::new_v4(),
        slug: "it_purchase_tiered".into(),
        name: "Tiered IT Purchase Approval".into(),
        entity_id,
        entity_path: entity_path.clone(),
        target_kind: TargetKind::Form,
        version: 1,
        enabled: true,
        created_at: now,
        updated_at: now,
        nodes: vec![
            WorkflowNode {
                id: "start".into(),
                label: "Form Submitted".into(),
                kind: NodeKind::Start,
                x: 40,
                y: 160,
            },
            WorkflowNode {
                id: "check_amount".into(),
                label: "Amount > 1000 EUR?".into(),
                kind: NodeKind::Condition {
                    expr: "form.amount > 1000".into(),
                },
                x: 240,
                y: 160,
            },
            WorkflowNode {
                id: "mgr_approval".into(),
                label: "IT Manager Approval".into(),
                kind: NodeKind::Approval {
                    approver_role: "manager".into(),
                    quorum_required: 1,
                    total_approvers: 1,
                    timeout_hours: 24,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 470,
                y: 70,
            },
            WorkflowNode {
                id: "cfo_approval".into(),
                label: "Finance / CFO Quorum (2/2)".into(),
                kind: NodeKind::Approval {
                    approver_role: "finance".into(),
                    quorum_required: 2,
                    total_approvers: 2,
                    timeout_hours: 48,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 470,
                y: 245,
            },
            WorkflowNode {
                id: "end_approved".into(),
                label: "Approved & Fulfill".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Approved,
                },
                x: 740,
                y: 110,
            },
            WorkflowNode {
                id: "end_rejected".into(),
                label: "Rejected".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Rejected,
                },
                x: 740,
                y: 245,
            },
        ],
        edges: vec![
            WorkflowEdge {
                id: "e1".into(),
                from: "start".into(),
                to: "check_amount".into(),
                condition_branch: None,
                label: None,
            },
            WorkflowEdge {
                id: "e2".into(),
                from: "check_amount".into(),
                to: "cfo_approval".into(),
                condition_branch: Some("true".into()),
                label: Some("> 1000".into()),
            },
            WorkflowEdge {
                id: "e3".into(),
                from: "check_amount".into(),
                to: "mgr_approval".into(),
                condition_branch: Some("false".into()),
                label: Some("<= 1000".into()),
            },
            WorkflowEdge {
                id: "e4".into(),
                from: "mgr_approval".into(),
                to: "end_approved".into(),
                condition_branch: Some("approved".into()),
                label: Some("Approved".into()),
            },
            WorkflowEdge {
                id: "e5".into(),
                from: "mgr_approval".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Rejected".into()),
            },
            WorkflowEdge {
                id: "e6".into(),
                from: "cfo_approval".into(),
                to: "end_approved".into(),
                condition_branch: Some("approved".into()),
                label: Some("Approved".into()),
            },
            WorkflowEdge {
                id: "e7".into(),
                from: "cfo_approval".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Rejected".into()),
            },
        ],
    };

    let prod_change_cab = WorkflowDefinition {
        id: Uuid::new_v4(),
        slug: "production_change_cab".into(),
        name: "Production Change CAB & Freeze Guard".into(),
        entity_id,
        entity_path: entity_path.clone(),
        target_kind: TargetKind::Change,
        version: 1,
        enabled: true,
        created_at: now,
        updated_at: now,
        nodes: vec![
            WorkflowNode {
                id: "start".into(),
                label: "Change Submitted".into(),
                kind: NodeKind::Start,
                x: 30,
                y: 165,
            },
            WorkflowNode {
                id: "freeze_check".into(),
                label: "Freeze & CMDB Risk".into(),
                kind: NodeKind::FreezeCheck,
                x: 195,
                y: 165,
            },
            WorkflowNode {
                id: "high_risk".into(),
                label: "Risk >= 60 or Freeze?".into(),
                kind: NodeKind::Condition {
                    expr: "change.risk_score >= 60 || change.in_freeze == true".into(),
                },
                x: 375,
                y: 165,
            },
            WorkflowNode {
                id: "split_cab".into(),
                label: "Parallel CAB Split".into(),
                kind: NodeKind::ParallelSplit,
                x: 560,
                y: 90,
            },
            WorkflowNode {
                id: "cab_approval".into(),
                label: "CAB Board (2/3)".into(),
                kind: NodeKind::Approval {
                    approver_role: "cab".into(),
                    quorum_required: 2,
                    total_approvers: 3,
                    timeout_hours: 24,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 730,
                y: 35,
            },
            WorkflowNode {
                id: "sec_approval".into(),
                label: "SecOps Review (1/1)".into(),
                kind: NodeKind::Approval {
                    approver_role: "security".into(),
                    quorum_required: 1,
                    total_approvers: 1,
                    timeout_hours: 12,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 730,
                y: 145,
            },
            WorkflowNode {
                id: "join_cab".into(),
                label: "Join Quorum (2)".into(),
                kind: NodeKind::ParallelJoin { quorum: 2 },
                x: 915,
                y: 90,
            },
            WorkflowNode {
                id: "n8n_deploy".into(),
                label: "n8n Deploy (HITL)".into(),
                kind: NodeKind::WebhookAction {
                    target_url: "https://n8n.example.org/webhook/prod-deploy".into(),
                    action_name: "trigger_n8n_deploy".into(),
                    require_hitl: true,
                },
                x: 1085,
                y: 165,
            },
            WorkflowNode {
                id: "end_approved".into(),
                label: "Change Approved".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Approved,
                },
                x: 1265,
                y: 125,
            },
            WorkflowNode {
                id: "end_rejected".into(),
                label: "Change Rejected".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Rejected,
                },
                x: 1265,
                y: 245,
            },
        ],
        edges: vec![
            WorkflowEdge {
                id: "c1".into(),
                from: "start".into(),
                to: "freeze_check".into(),
                condition_branch: None,
                label: None,
            },
            WorkflowEdge {
                id: "c2".into(),
                from: "freeze_check".into(),
                to: "high_risk".into(),
                condition_branch: None,
                label: None,
            },
            WorkflowEdge {
                id: "c3".into(),
                from: "high_risk".into(),
                to: "split_cab".into(),
                condition_branch: Some("true".into()),
                label: Some("High Risk".into()),
            },
            WorkflowEdge {
                id: "c4".into(),
                from: "high_risk".into(),
                to: "n8n_deploy".into(),
                condition_branch: Some("false".into()),
                label: Some("Standard".into()),
            },
            WorkflowEdge {
                id: "c5".into(),
                from: "split_cab".into(),
                to: "cab_approval".into(),
                condition_branch: None,
                label: Some("CAB".into()),
            },
            WorkflowEdge {
                id: "c6".into(),
                from: "split_cab".into(),
                to: "sec_approval".into(),
                condition_branch: None,
                label: Some("SecOps".into()),
            },
            WorkflowEdge {
                id: "c7".into(),
                from: "cab_approval".into(),
                to: "join_cab".into(),
                condition_branch: Some("approved".into()),
                label: Some("OK".into()),
            },
            WorkflowEdge {
                id: "c8".into(),
                from: "sec_approval".into(),
                to: "join_cab".into(),
                condition_branch: Some("approved".into()),
                label: Some("OK".into()),
            },
            WorkflowEdge {
                id: "c9".into(),
                from: "cab_approval".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Reject".into()),
            },
            WorkflowEdge {
                id: "c10".into(),
                from: "sec_approval".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Reject".into()),
            },
            WorkflowEdge {
                id: "c11".into(),
                from: "join_cab".into(),
                to: "n8n_deploy".into(),
                condition_branch: Some("approved".into()),
                label: Some("Quorum Met".into()),
            },
            WorkflowEdge {
                id: "c12".into(),
                from: "n8n_deploy".into(),
                to: "end_approved".into(),
                condition_branch: None,
                label: Some("HITL OK".into()),
            },
        ],
    };

    let project_stage_gate = WorkflowDefinition {
        id: Uuid::new_v4(),
        slug: "project_stage_gate".into(),
        name: "Project Stage-Gate Governance".into(),
        entity_id,
        entity_path: entity_path.clone(),
        target_kind: TargetKind::Project,
        version: 1,
        enabled: true,
        created_at: now,
        updated_at: now,
        nodes: vec![
            WorkflowNode {
                id: "start".into(),
                label: "Stage Gate Request".into(),
                kind: NodeKind::Start,
                x: 40,
                y: 160,
            },
            WorkflowNode {
                id: "budget_check".into(),
                label: "Budget >= 25k EUR?".into(),
                kind: NodeKind::Condition {
                    expr: "project.budget >= 25000".into(),
                },
                x: 245,
                y: 160,
            },
            WorkflowNode {
                id: "arch_gate".into(),
                label: "Architecture Board (2/2)".into(),
                kind: NodeKind::Approval {
                    approver_role: "architect".into(),
                    quorum_required: 2,
                    total_approvers: 2,
                    timeout_hours: 72,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 480,
                y: 80,
            },
            WorkflowNode {
                id: "lead_gate".into(),
                label: "Tech Lead Review (1/1)".into(),
                kind: NodeKind::Approval {
                    approver_role: "tech_lead".into(),
                    quorum_required: 1,
                    total_approvers: 1,
                    timeout_hours: 24,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 480,
                y: 240,
            },
            WorkflowNode {
                id: "end_approved".into(),
                label: "Stage Promoted".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Approved,
                },
                x: 740,
                y: 110,
            },
            WorkflowNode {
                id: "end_rejected".into(),
                label: "Gate Blocked".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Rejected,
                },
                x: 740,
                y: 240,
            },
        ],
        edges: vec![
            WorkflowEdge {
                id: "p1".into(),
                from: "start".into(),
                to: "budget_check".into(),
                condition_branch: None,
                label: None,
            },
            WorkflowEdge {
                id: "p2".into(),
                from: "budget_check".into(),
                to: "arch_gate".into(),
                condition_branch: Some("true".into()),
                label: Some(">= 25k".into()),
            },
            WorkflowEdge {
                id: "p3".into(),
                from: "budget_check".into(),
                to: "lead_gate".into(),
                condition_branch: Some("false".into()),
                label: Some("< 25k".into()),
            },
            WorkflowEdge {
                id: "p4".into(),
                from: "arch_gate".into(),
                to: "end_approved".into(),
                condition_branch: Some("approved".into()),
                label: Some("Approved".into()),
            },
            WorkflowEdge {
                id: "p5".into(),
                from: "arch_gate".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Rejected".into()),
            },
            WorkflowEdge {
                id: "p6".into(),
                from: "lead_gate".into(),
                to: "end_approved".into(),
                condition_branch: Some("approved".into()),
                label: Some("Approved".into()),
            },
            WorkflowEdge {
                id: "p7".into(),
                from: "lead_gate".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Rejected".into()),
            },
        ],
    };

    let privileged_access = WorkflowDefinition {
        id: Uuid::new_v4(),
        slug: "privileged_access_form".into(),
        name: "Privileged Access (PAM) Approval".into(),
        entity_id,
        entity_path,
        target_kind: TargetKind::Form,
        version: 1,
        enabled: true,
        created_at: now,
        updated_at: now,
        nodes: vec![
            WorkflowNode {
                id: "start".into(),
                label: "PAM Form Submitted".into(),
                kind: NodeKind::Start,
                x: 40,
                y: 160,
            },
            WorkflowNode {
                id: "sec_quorum".into(),
                label: "Security Officers (2/2)".into(),
                kind: NodeKind::Approval {
                    approver_role: "security_officer".into(),
                    quorum_required: 2,
                    total_approvers: 2,
                    timeout_hours: 8,
                    escalate_to_role: Some("admin".into()),
                    allow_self_approval: false,
                },
                x: 280,
                y: 160,
            },
            WorkflowNode {
                id: "n8n_pam".into(),
                label: "n8n Grant PAM (HITL)".into(),
                kind: NodeKind::WebhookAction {
                    target_url: "https://n8n.example.org/webhook/grant-pam".into(),
                    action_name: "n8n_grant_pam".into(),
                    require_hitl: true,
                },
                x: 540,
                y: 110,
            },
            WorkflowNode {
                id: "end_approved".into(),
                label: "Access Granted".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Approved,
                },
                x: 780,
                y: 110,
            },
            WorkflowNode {
                id: "end_rejected".into(),
                label: "Access Denied".into(),
                kind: NodeKind::End {
                    outcome: EndOutcome::Rejected,
                },
                x: 540,
                y: 245,
            },
        ],
        edges: vec![
            WorkflowEdge {
                id: "a1".into(),
                from: "start".into(),
                to: "sec_quorum".into(),
                condition_branch: None,
                label: None,
            },
            WorkflowEdge {
                id: "a2".into(),
                from: "sec_quorum".into(),
                to: "n8n_pam".into(),
                condition_branch: Some("approved".into()),
                label: Some("Approved".into()),
            },
            WorkflowEdge {
                id: "a3".into(),
                from: "sec_quorum".into(),
                to: "end_rejected".into(),
                condition_branch: Some("rejected".into()),
                label: Some("Rejected".into()),
            },
            WorkflowEdge {
                id: "a4".into(),
                from: "n8n_pam".into(),
                to: "end_approved".into(),
                condition_branch: None,
                label: Some("HITL OK".into()),
            },
        ],
    };

    vec![
        it_purchase,
        prod_change_cab,
        project_stage_gate,
        privileged_access,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_templates_pass_dag_validation() {
        let templates = builtin_templates(Uuid::new_v4(), EntityPath::root());
        assert_eq!(templates.len(), 4);
        for tpl in &templates {
            let order = validate_dag(tpl).unwrap_or_else(|e| panic!("{}: {e}", tpl.slug));
            assert_eq!(order.len(), tpl.nodes.len());
        }
    }

    #[test]
    fn detects_cycles_and_unreachable_nodes_and_missing_hitl() {
        let mut tpl = builtin_templates(Uuid::new_v4(), EntityPath::root())
            .into_iter()
            .next()
            .unwrap();
        // Add a cycle back from mgr_approval -> check_amount
        tpl.edges.push(WorkflowEdge {
            id: "cycle".into(),
            from: "mgr_approval".into(),
            to: "check_amount".into(),
            condition_branch: None,
            label: None,
        });
        assert!(matches!(
            validate_dag(&tpl),
            Err(DagValidationError::CycleDetected(_))
        ));

        // Remove cycle, add orphan node
        tpl.edges.pop();
        tpl.nodes.push(WorkflowNode {
            id: "orphan".into(),
            label: "Orphan".into(),
            kind: NodeKind::FreezeCheck,
            x: 0,
            y: 0,
        });
        assert!(matches!(
            validate_dag(&tpl),
            Err(DagValidationError::UnreachableNodes(_))
        ));

        // Webhook without HITL must be rejected
        tpl.nodes.pop();
        tpl.nodes.push(WorkflowNode {
            id: "bad_wh".into(),
            label: "Unsafe Webhook".into(),
            kind: NodeKind::WebhookAction {
                target_url: "https://example.org/hook".into(),
                action_name: "mutate".into(),
                require_hitl: false,
            },
            x: 0,
            y: 0,
        });
        assert!(matches!(
            validate_dag(&tpl),
            Err(DagValidationError::WebhookMissingHitl { .. })
        ));
    }
}
