#![forbid(unsafe_code)]

//! Native Sovereign Hybrid AI Copilot (`ferrum-ai`):
//! - Pluggable `LlmProvider` (`OpenAiCompatProvider` for Ollama/vLLM/Cloud + `DeterministicLocalProvider` + `MockLlmProvider`)
//! - `SovereignCircuitBreaker` & `SovereignRouter` (strict fail-closed on `sovereign_only = true`)
//! - ACL-Before-LLM Hybrid BM25 + Cosine Vector RAG with Reciprocal Rank Fusion
//! - ACL-Scoped Bounded LRU+TTL Prompt Cache (zero cross-user/entity leakage)
//! - FinOps Ledger, per-entity monthly budget governance (80% warning / 100% cap), and OWASP-safe CSV export
//! - Copilot actions (`summarize_ticket`, `draft_reply`, `auto_triage`, `generate_kb_draft`) + AI Workflow DAG Designer

pub mod cache;
pub mod circuit_breaker;
pub mod finops;
pub mod provider;
pub mod rag;
pub mod service;

pub use cache::{AclFingerprint, AclScopedCache, CacheStats, compute_cache_key};
pub use circuit_breaker::{CircuitState, SovereignCircuitBreaker, SovereignRouter};
pub use finops::{
    BudgetStatus, EntityFinopsSummary, FinopsReport, evaluate_budget, export_finops_csv,
    sanitize_csv_cell,
};
pub use provider::{
    AiError, DeterministicLocalProvider, LlmProvider, LlmRequest, LlmResponse, MockLlmProvider,
    OpenAiCompatProvider,
};
pub use rag::{RagCitation, RagDocument, hybrid_retrieve};
pub use service::{AiAction, AiService, CopilotRequest, CopilotResponse, GeneratedWorkflowResult};
