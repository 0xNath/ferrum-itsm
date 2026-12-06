#![forbid(unsafe_code)]

use chrono::Utc;
use ferrum_core::EntityPath;
use ferrum_workflows::{
    EndOutcome, ExprError, NodeKind, TargetKind, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    evaluate_condition, parse_expr, validate_dag,
};
use serde_json::{Value, json};
use uuid::Uuid;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

#[test]
fn expr_parser_and_evaluator_never_panic_and_enforce_depth_limit() {
    // Deeply nested parentheses must cleanly return ExprError::TooDeep (no stack overflow).
    let deep = format!("{}true{}", "(".repeat(80), ")".repeat(80));
    assert_eq!(parse_expr(&deep), Err(ExprError::TooDeep));

    let corpus = [
        "",
        "   ",
        "!",
        "\"unterminated",
        "123.45.67",
        "true &&",
        "|| false",
        "ticket.priority == \"Critical\"",
        "ticket.risk in [10, 20, \"high\"]",
        "ticket.tags contains \"prod\"",
        "a.b.c..d == null",
        "1e999999999999999999999",
        "éàü🚀",
        "[[[[[]]]]]",
    ];

    let vars = json!({
        "ticket": {
            "priority": "Critical",
            "risk": 20,
            "tags": ["prod", "db"],
            "active": true
        }
    });

    for expr_str in corpus {
        if parse_expr(expr_str).is_ok() {
            let _ = evaluate_condition(expr_str, &vars);
        }
    }

    let tokens = [
        "(",
        ")",
        "[",
        "]",
        ",",
        "&&",
        "||",
        "!",
        "==",
        "!=",
        "<",
        "<=",
        ">",
        ">=",
        "in",
        "contains",
        "true",
        "false",
        "42",
        "-3.5",
        "\"prod\"",
        "\"unterminated",
        "ticket.priority",
        "ticket.risk",
        "ticket.tags",
        "unknown.field",
        " ",
        "🚀",
    ];

    let mut rng = XorShift64(0x1337_babe_9876_5432);
    for _ in 0..450 {
        let mut expr_str = String::new();
        let len = 1 + rng.next_usize(18);
        for _ in 0..len {
            expr_str.push_str(tokens[rng.next_usize(tokens.len())]);
            expr_str.push(' ');
        }
        let _ = parse_expr(&expr_str);
        let _ = evaluate_condition(&expr_str, &vars);
    }

    // Confirm Value::Null / unrelated vars never panic when evaluating valid ASTs.
    let empty_vars = json!({ "ticket": Value::Null });
    let _ = evaluate_condition(
        "ticket.priority == \"Critical\" || ticket.risk >= 10",
        &empty_vars,
    );
}

#[test]
fn dag_validator_never_panics_on_random_and_adversarial_graphs() {
    let mut rng = XorShift64(0xface_feed_0000_0001);
    let now = Utc::now();

    for case in 0..220 {
        let node_count = rng.next_usize(7);
        let mut nodes = Vec::new();
        for i in 0..node_count {
            let id = if case % 11 == 0 && i > 0 {
                "n0".to_string() // intentional duplicate id
            } else {
                format!("n{i}")
            };
            let kind = match rng.next_usize(7) {
                0 => NodeKind::Start,
                1 => NodeKind::End {
                    outcome: EndOutcome::Approved,
                },
                2 => NodeKind::Condition {
                    expr: if rng.next_usize(2) == 0 {
                        "ticket.risk >= 50".into()
                    } else {
                        "broken ===".into()
                    },
                },
                3 => NodeKind::Approval {
                    approver_role: "admin".into(),
                    quorum_required: (rng.next_usize(4)) as u32,
                    total_approvers: (rng.next_usize(3)) as u32,
                    timeout_hours: 24,
                    escalate_to_role: None,
                    allow_self_approval: false,
                },
                4 => NodeKind::ParallelSplit,
                5 => NodeKind::ParallelJoin { quorum: 1 },
                _ => NodeKind::WebhookAction {
                    target_url: "https://hooks.example.org/test".into(),
                    action_name: "notify".into(),
                    require_hitl: rng.next_usize(2) == 0,
                },
            };
            nodes.push(WorkflowNode {
                id,
                label: format!("Node {i}"),
                kind,
                x: 0,
                y: 0,
            });
        }

        let edge_count = rng.next_usize(10);
        let mut edges = Vec::new();
        for e in 0..edge_count {
            let from = format!("n{}", rng.next_usize(node_count + 2));
            let to = format!("n{}", rng.next_usize(node_count + 2));
            edges.push(WorkflowEdge {
                id: format!("e{e}"),
                from,
                to,
                condition_branch: None,
                label: None,
            });
        }

        let def = WorkflowDefinition {
            id: Uuid::new_v4(),
            slug: format!("fuzz-{case}"),
            name: format!("Fuzz {case}"),
            entity_id: Uuid::new_v4(),
            entity_path: EntityPath::root(),
            target_kind: TargetKind::Change,
            version: 1,
            nodes,
            edges,
            enabled: true,
            created_at: now,
            updated_at: now,
        };

        let _ = validate_dag(&def);
    }
}
