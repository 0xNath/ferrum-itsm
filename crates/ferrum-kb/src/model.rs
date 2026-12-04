#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use ferrum_core::{AuthzError, EntityPath};
use ferrum_db::DbError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum KbError {
    #[error("authorization error: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("knowledge base article not found: {0}")]
    NotFound(String),
    #[error("invalid knowledge base input: {0}")]
    InvalidInput(String),
    #[error("public article blocked by SecretGuard: {0}")]
    SecretBlocked(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KbVisibility {
    Public,
    Internal,
}

impl KbVisibility {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "Public",
            Self::Internal => "Internal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

impl std::fmt::Display for KbVisibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbArticle {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub tags: Vec<String>,
    pub visibility: KbVisibility,
    pub version: i32,
    pub author_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbRevision {
    pub id: Uuid,
    pub article_id: Uuid,
    pub version: i32,
    pub title: String,
    pub body_md: String,
    pub tags: Vec<String>,
    pub visibility: KbVisibility,
    pub author_id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateKbArticleInput {
    pub entity_id: Uuid,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub visibility: KbVisibility,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateKbArticleInput {
    pub title: Option<String>,
    pub body_md: Option<String>,
    pub tags: Option<Vec<String>>,
    pub visibility: Option<KbVisibility>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeflectionSuggestion {
    pub article_id: Uuid,
    pub slug: String,
    pub title: String,
    pub snippet: String,
    pub visibility: KbVisibility,
    pub entity_path: String,
    pub tags: Vec<String>,
}
