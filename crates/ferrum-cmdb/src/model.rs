#![forbid(unsafe_code)]

use std::fmt;

use chrono::{DateTime, Utc};
use ferrum_core::EntityPath;
use ferrum_db::{CiItemRecord, CiRelationRecord, CiTypeRecord, DriftFindingRecord};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CiStatus {
    Active,
    Maintenance,
    Retired,
    ShadowIt,
}

impl CiStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Maintenance => "Maintenance",
            Self::Retired => "Retired",
            Self::ShadowIt => "ShadowIt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Active" | "active" => Some(Self::Active),
            "Maintenance" | "maintenance" => Some(Self::Maintenance),
            "Retired" | "retired" => Some(Self::Retired),
            "ShadowIt" | "shadow_it" | "shadowit" => Some(Self::ShadowIt),
            _ => None,
        }
    }
}

impl fmt::Display for CiStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Criticality {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Criticality {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Low" | "low" => Some(Self::Low),
            "Medium" | "medium" => Some(Self::Medium),
            "High" | "high" => Some(Self::High),
            "Critical" | "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn base_score(&self) -> u8 {
        match self {
            Self::Low => 15,
            Self::Medium => 35,
            Self::High => 60,
            Self::Critical => 80,
        }
    }
}

impl fmt::Display for Criticality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelationKind {
    RunsOn,
    DependsOn,
    OwnedBy,
    Impacts,
    ConnectsTo,
}

impl RelationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RunsOn => "RunsOn",
            Self::DependsOn => "DependsOn",
            Self::OwnedBy => "OwnedBy",
            Self::Impacts => "Impacts",
            Self::ConnectsTo => "ConnectsTo",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "RunsOn" | "runs_on" => Some(Self::RunsOn),
            "DependsOn" | "depends_on" => Some(Self::DependsOn),
            "OwnedBy" | "owned_by" => Some(Self::OwnedBy),
            "Impacts" | "impacts" => Some(Self::Impacts),
            "ConnectsTo" | "connects_to" => Some(Self::ConnectsTo),
            _ => None,
        }
    }
}

impl fmt::Display for RelationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "values")]
pub enum AttributeFieldKind {
    String,
    Integer,
    Boolean,
    Enum(Vec<String>),
    StringList,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeFieldSpec {
    pub name: String,
    pub kind: AttributeFieldKind,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiType {
    pub slug: String,
    pub name: String,
    pub icon: String,
    pub attribute_schema: Vec<AttributeFieldSpec>,
    pub created_at: DateTime<Utc>,
}

impl CiType {
    pub fn to_record(&self) -> Result<CiTypeRecord, String> {
        let attribute_schema_json =
            serde_json::to_string(&self.attribute_schema).map_err(|e| e.to_string())?;
        Ok(CiTypeRecord {
            slug: self.slug.clone(),
            name: self.name.clone(),
            icon: self.icon.clone(),
            attribute_schema_json,
            created_at: self.created_at,
        })
    }

    pub fn from_record(rec: CiTypeRecord) -> Result<Self, String> {
        let attribute_schema: Vec<AttributeFieldSpec> =
            serde_json::from_str(&rec.attribute_schema_json).map_err(|e| e.to_string())?;
        Ok(Self {
            slug: rec.slug,
            name: rec.name,
            icon: rec.icon,
            attribute_schema,
            created_at: rec.created_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiItem {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub ci_type_slug: String,
    pub name: String,
    pub external_key: String,
    pub status: CiStatus,
    pub criticality: Criticality,
    pub attributes: serde_json::Value,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl CiItem {
    pub fn to_record(&self) -> Result<CiItemRecord, String> {
        let attributes_json = serde_json::to_string(&self.attributes).map_err(|e| e.to_string())?;
        Ok(CiItemRecord {
            id: self.id,
            entity_id: self.entity_id,
            entity_path: self.entity_path.as_str().to_string(),
            ci_type_slug: self.ci_type_slug.clone(),
            name: self.name.clone(),
            external_key: self.external_key.clone(),
            status: self.status.as_str().to_string(),
            criticality: self.criticality.as_str().to_string(),
            attributes_json,
            last_seen_at: self.last_seen_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }

    pub fn from_record(rec: CiItemRecord) -> Result<Self, String> {
        let entity_path = EntityPath::parse(&rec.entity_path).map_err(|e| e.to_string())?;
        let status = CiStatus::parse(&rec.status)
            .ok_or_else(|| format!("unknown CI status '{}'", rec.status))?;
        let criticality = Criticality::parse(&rec.criticality)
            .ok_or_else(|| format!("unknown CI criticality '{}'", rec.criticality))?;
        let attributes: serde_json::Value =
            serde_json::from_str(&rec.attributes_json).map_err(|e| e.to_string())?;
        Ok(Self {
            id: rec.id,
            entity_id: rec.entity_id,
            entity_path,
            ci_type_slug: rec.ci_type_slug,
            name: rec.name,
            external_key: rec.external_key,
            status,
            criticality,
            attributes,
            last_seen_at: rec.last_seen_at,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiRelation {
    pub id: Uuid,
    pub source_ci_id: Uuid,
    pub target_ci_id: Uuid,
    pub relation_kind: RelationKind,
    pub created_at: DateTime<Utc>,
}

impl CiRelation {
    pub fn to_record(&self) -> CiRelationRecord {
        CiRelationRecord {
            id: self.id,
            source_ci_id: self.source_ci_id,
            target_ci_id: self.target_ci_id,
            relation_kind: self.relation_kind.as_str().to_string(),
            created_at: self.created_at,
        }
    }

    pub fn from_record(rec: CiRelationRecord) -> Result<Self, String> {
        let relation_kind = RelationKind::parse(&rec.relation_kind)
            .ok_or_else(|| format!("unknown relation kind '{}'", rec.relation_kind))?;
        Ok(Self {
            id: rec.id,
            source_ci_id: rec.source_ci_id,
            target_ci_id: rec.target_ci_id,
            relation_kind,
            created_at: rec.created_at,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriftKind {
    ShadowIt,
    GhostCi,
    AttributeDrift,
    InSync,
}

impl DriftKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ShadowIt => "ShadowIt",
            Self::GhostCi => "GhostCi",
            Self::AttributeDrift => "AttributeDrift",
            Self::InSync => "InSync",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ShadowIt" | "shadow_it" => Some(Self::ShadowIt),
            "GhostCi" | "ghost_ci" => Some(Self::GhostCi),
            "AttributeDrift" | "attribute_drift" => Some(Self::AttributeDrift),
            "InSync" | "in_sync" => Some(Self::InSync),
            _ => None,
        }
    }
}

impl fmt::Display for DriftKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconciliationAction {
    CreateCi,
    UpdateAttributes,
    MarkRetired,
    Ignore,
}

impl ReconciliationAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CreateCi => "CreateCi",
            Self::UpdateAttributes => "UpdateAttributes",
            Self::MarkRetired => "MarkRetired",
            Self::Ignore => "Ignore",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "CreateCi" | "create_ci" => Some(Self::CreateCi),
            "UpdateAttributes" | "update_attributes" => Some(Self::UpdateAttributes),
            "MarkRetired" | "mark_retired" => Some(Self::MarkRetired),
            "Ignore" | "ignore" => Some(Self::Ignore),
            _ => None,
        }
    }
}

impl fmt::Display for ReconciliationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFinding {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub ci_id: Option<Uuid>,
    pub external_key: String,
    pub ci_name: String,
    pub ci_type_slug: String,
    pub source: String,
    pub drift_kind: DriftKind,
    pub proposed_action: ReconciliationAction,
    pub diff: serde_json::Value,
    pub status: String,
    pub detected_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<Uuid>,
}

impl DriftFinding {
    pub fn to_record(&self) -> Result<DriftFindingRecord, String> {
        let diff_json = serde_json::to_string(&self.diff).map_err(|e| e.to_string())?;
        Ok(DriftFindingRecord {
            id: self.id,
            entity_id: self.entity_id,
            entity_path: self.entity_path.as_str().to_string(),
            ci_id: self.ci_id,
            external_key: self.external_key.clone(),
            ci_name: self.ci_name.clone(),
            ci_type_slug: self.ci_type_slug.clone(),
            source: self.source.clone(),
            drift_kind: self.drift_kind.as_str().to_string(),
            proposed_action: self.proposed_action.as_str().to_string(),
            diff_json,
            status: self.status.clone(),
            detected_at: self.detected_at,
            resolved_at: self.resolved_at,
            resolved_by: self.resolved_by,
        })
    }

    pub fn from_record(rec: DriftFindingRecord) -> Result<Self, String> {
        let entity_path = EntityPath::parse(&rec.entity_path).map_err(|e| e.to_string())?;
        let drift_kind = DriftKind::parse(&rec.drift_kind)
            .ok_or_else(|| format!("unknown drift kind '{}'", rec.drift_kind))?;
        let proposed_action = ReconciliationAction::parse(&rec.proposed_action)
            .ok_or_else(|| format!("unknown reconciliation action '{}'", rec.proposed_action))?;
        let diff: serde_json::Value =
            serde_json::from_str(&rec.diff_json).map_err(|e| e.to_string())?;
        Ok(Self {
            id: rec.id,
            entity_id: rec.entity_id,
            entity_path,
            ci_id: rec.ci_id,
            external_key: rec.external_key,
            ci_name: rec.ci_name,
            ci_type_slug: rec.ci_type_slug,
            source: rec.source,
            drift_kind,
            proposed_action,
            diff,
            status: rec.status,
            detected_at: rec.detected_at,
            resolved_at: rec.resolved_at,
            resolved_by: rec.resolved_by,
        })
    }
}
