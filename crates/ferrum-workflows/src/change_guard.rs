#![forbid(unsafe_code)]

//! Change freeze windows & deterministic CMDB-aware Change Risk Scorer (0–100).

use chrono::{DateTime, Utc};
use ferrum_cmdb::Criticality;
use ferrum_core::EntityPath;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FreezeEnforcement {
    Warn,
    Block,
}

impl FreezeEnforcement {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeWindow {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub name: String,
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub enforcement: FreezeEnforcement,
    pub created_at: DateTime<Utc>,
}

impl FreezeWindow {
    /// Returns `true` if `at` falls inside `[starts_at, ends_at]` and this window's
    /// entity path covers `target_entity` (hierarchical inheritance).
    pub fn covers(&self, target_entity: &EntityPath, at: DateTime<Utc>) -> bool {
        self.entity_path.is_ancestor_of(target_entity) && at >= self.starts_at && at <= self.ends_at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ChangeRiskTier {
    Low,
    Medium,
    High,
    Critical,
}

impl ChangeRiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRiskInput {
    pub in_freeze: bool,
    pub freeze_enforcement: Option<FreezeEnforcement>,
    /// CMDB blast-radius score in `0..=100` from `ferrum-cmdb::ImpactGraph`.
    pub cmdb_impact_score: u8,
    pub has_rollback_plan: bool,
    pub criticality: Criticality,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRiskReport {
    pub score: u8,
    pub tier: ChangeRiskTier,
    pub blocked_by_freeze: bool,
    pub factors: Vec<String>,
}

pub struct ChangeRiskScorer;

impl ChangeRiskScorer {
    /// Deterministic 0–100 risk score combining:
    /// - CMDB blast-radius impact score (up to 40 pts)
    /// - Target criticality (Low=5, Medium=15, High=25, Critical=35)
    /// - Active freeze window overlap (+20 pts for warn, +30 pts + blocked for block)
    /// - Missing rollback plan (+15 pts)
    pub fn score(input: &ChangeRiskInput) -> ChangeRiskReport {
        let mut total: u16 = 0;
        let mut factors = Vec::new();

        let cmdb_pts = ((u16::from(input.cmdb_impact_score.min(100))) * 40) / 100;
        total += cmdb_pts;
        if cmdb_pts > 0 {
            factors.push(format!(
                "CMDB blast-radius impact ({}/100 -> +{cmdb_pts})",
                input.cmdb_impact_score
            ));
        }

        let crit_pts: u16 = match input.criticality {
            Criticality::Low => 5,
            Criticality::Medium => 15,
            Criticality::High => 25,
            Criticality::Critical => 35,
        };
        total += crit_pts;
        factors.push(format!(
            "Target criticality {:?} (+{crit_pts})",
            input.criticality
        ));

        let mut blocked_by_freeze = false;
        if input.in_freeze {
            match input.freeze_enforcement {
                Some(FreezeEnforcement::Block) => {
                    total += 30;
                    blocked_by_freeze = true;
                    factors.push("Active BLOCK freeze window (+30)".into());
                }
                _ => {
                    total += 20;
                    factors.push("Active WARN freeze window (+20)".into());
                }
            }
        }

        if !input.has_rollback_plan {
            total += 15;
            factors.push("No rollback plan documented (+15)".into());
        }

        let score = total.min(100) as u8;
        let tier = match score {
            0..=29 => ChangeRiskTier::Low,
            30..=59 => ChangeRiskTier::Medium,
            60..=79 => ChangeRiskTier::High,
            _ => ChangeRiskTier::Critical,
        };

        ChangeRiskReport {
            score,
            tier,
            blocked_by_freeze,
            factors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn scores_low_and_critical_changes_deterministically() {
        let low = ChangeRiskScorer::score(&ChangeRiskInput {
            in_freeze: false,
            freeze_enforcement: None,
            cmdb_impact_score: 10,
            has_rollback_plan: true,
            criticality: Criticality::Low,
        });
        assert_eq!(low.tier, ChangeRiskTier::Low);
        assert!(!low.blocked_by_freeze);
        assert!(low.score < 30);

        let crit = ChangeRiskScorer::score(&ChangeRiskInput {
            in_freeze: true,
            freeze_enforcement: Some(FreezeEnforcement::Block),
            cmdb_impact_score: 90,
            has_rollback_plan: false,
            criticality: Criticality::Critical,
        });
        assert_eq!(crit.tier, ChangeRiskTier::Critical);
        assert!(crit.blocked_by_freeze);
        assert_eq!(crit.score, 100);
    }

    #[test]
    fn freeze_window_covers_descendant_entities_in_time_range() {
        let now = Utc::now();
        let fw = FreezeWindow {
            id: Uuid::new_v4(),
            entity_id: Uuid::new_v4(),
            entity_path: EntityPath::parse("/root/corp/").unwrap(),
            name: "Q4 Freeze".into(),
            reason: "Financial close".into(),
            starts_at: now - Duration::hours(1),
            ends_at: now + Duration::hours(4),
            enforcement: FreezeEnforcement::Block,
            created_at: now,
        };
        let fr = EntityPath::parse("/root/corp/fr/").unwrap();
        let other = EntityPath::parse("/root/other/").unwrap();
        assert!(fw.covers(&fr, now));
        assert!(!fw.covers(&other, now));
        assert!(!fw.covers(&fr, now + Duration::hours(10)));
    }
}
