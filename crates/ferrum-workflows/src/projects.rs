#![forbid(unsafe_code)]

//! Project Stage-Gate governance model.

use chrono::{DateTime, Utc};
use ferrum_core::EntityPath;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProjectStage {
    Proposal,
    Architecture,
    Security,
    Build,
    GoLive,
    Closed,
}

impl ProjectStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Proposal => "Proposal",
            Self::Architecture => "Architecture",
            Self::Security => "Security",
            Self::Build => "Build",
            Self::GoLive => "GoLive",
            Self::Closed => "Closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "proposal" => Some(Self::Proposal),
            "architecture" => Some(Self::Architecture),
            "security" => Some(Self::Security),
            "build" => Some(Self::Build),
            "golive" | "go_live" | "go-live" => Some(Self::GoLive),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    pub fn next(&self) -> Option<Self> {
        match self {
            Self::Proposal => Some(Self::Architecture),
            Self::Architecture => Some(Self::Security),
            Self::Security => Some(Self::Build),
            Self::Build => Some(Self::GoLive),
            Self::GoLive => Some(Self::Closed),
            Self::Closed => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Proposal,
            Self::Architecture,
            Self::Security,
            Self::Build,
            Self::GoLive,
            Self::Closed,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub name: String,
    pub description: String,
    pub stage: ProjectStage,
    pub budget: f64,
    pub owner_id: Uuid,
    pub linked_workflow_instance_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
