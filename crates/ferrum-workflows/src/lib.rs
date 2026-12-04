#![forbid(unsafe_code)]

//! `ferrum-workflows`: Dynamic Self-Service Forms, Pure-Rust Algorithmic DAG
//! Approval Engine, Change Freeze/Risk Governance & Project Stage-Gates.

pub mod change_guard;
pub mod dag;
pub mod engine;
pub mod expr;
pub mod forms;
pub mod projects;

pub use change_guard::{
    ChangeRiskInput, ChangeRiskReport, ChangeRiskScorer, ChangeRiskTier, FreezeEnforcement,
    FreezeWindow,
};
pub use dag::{
    DagValidationError, EndOutcome, NodeKind, TargetKind, WorkflowDefinition, WorkflowEdge,
    WorkflowNode, builtin_templates, validate_dag,
};
pub use engine::{
    ApprovalDecision, ApprovalDecisionKind, ApprovalStep, CreateFormInput, CreateFreezeWindowInput,
    CreateProjectInput, CreateWorkflowInput, FormSubmissionOutcome, QuorumTally, SimulationTrace,
    WorkflowError, WorkflowInstance, WorkflowService, simulate_dag,
};
pub use expr::{EvalTrace, ExprError, evaluate_condition, parse_expr};
pub use forms::{FormDefinition, FormError, FormQuestion, QuestionKind, validate_submission};
pub use projects::{Project, ProjectStage};
