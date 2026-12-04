#![forbid(unsafe_code)]

//! Unified CMDB, Business-Service Impact Graph, Drift/Shadow IT Detection,
//! and Live Agent Ingestion for Ferrum ITSM (`v0.3.0`).

pub mod drift;
pub mod impact;
pub mod ingest;
pub mod model;
pub mod schema;
pub mod service;

pub use drift::{
    DriftError, DriftEvaluation, DynatraceClient, LiveSnapshot, ReconciliationProposal,
    detect_ghost_cis, evaluate_snapshot, parse_dynatrace_entities_v2, validate_dynatrace_url,
};
pub use impact::{BlastRadiusReport, ImpactGraph, ImpactedService};
pub use ingest::{
    AGENT_MAX_SKEW_SECS, AGENT_SIGNATURE_HEADER, AGENT_TIMESTAMP_HEADER, AgentAuthError,
    AgentTelemetryPayload, sign_agent_payload, verify_agent_signature,
};
pub use model::{
    AttributeFieldKind, AttributeFieldSpec, CiItem, CiRelation, CiStatus, CiType, Criticality,
    DriftFinding, DriftKind, ReconciliationAction, RelationKind,
};
pub use schema::{SchemaError, builtin_ci_types, validate_attributes};
pub use service::{
    CiListFilter, CiRelationDetail, CmdbError, CmdbService, CreateCiInput, IngestOutcome,
    ReconcileDecision, UpdateCiInput,
};
