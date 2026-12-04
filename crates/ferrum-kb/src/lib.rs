#![forbid(unsafe_code)]

//! Knowledge Base domain crate (`ferrum-kb`):
//! - Versioned Markdown articles with `Public | Internal` visibility
//! - Strict `AuthorizedContext` RBAC enforcement (`kb:read`, `kb:write`, `kb:read_internal`)
//! - `SecretGuard` leak prevention before publishing `Public` articles
//! - Local zero-egress text extraction helper + pure-Rust deterministic embeddings
//! - Native FTS-powered self-service deflection matcher

pub mod extract;
pub mod model;
pub mod service;

pub use extract::{
    EMBEDDING_DIM, compute_text_embedding, cosine_similarity, extract_text_from_attachment,
};
pub use model::{
    CreateKbArticleInput, DeflectionSuggestion, KbArticle, KbError, KbRevision, KbVisibility,
    UpdateKbArticleInput,
};
pub use service::KbService;
