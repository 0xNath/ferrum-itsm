#![forbid(unsafe_code)]

//! Configurable audit retention policy and immutable Legal Hold enforcement.

use chrono::{DateTime, Duration, Utc};
use ferrum_core::AuditEntry;
use ferrum_db::SiemLegalHoldRecord;
use serde::{Deserialize, Serialize};

use crate::compliance::AuditCategory;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub default_days: i64,
    pub security_days: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            default_days: 365,
            security_days: 1095,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionDecision {
    RetainWithinWindow { retain_until: DateTime<Utc> },
    RetainLegalHold { reason: String },
    EligibleForPurge { expired_at: DateTime<Utc> },
}

/// Evaluates whether an audit entry can be purged under the configured retention window.
/// An active `SiemLegalHoldRecord` ALWAYS blocks purge regardless of record age.
pub fn evaluate_retention(
    entry: &AuditEntry,
    category: AuditCategory,
    legal_hold: Option<&SiemLegalHoldRecord>,
    policy: RetentionPolicy,
    now: DateTime<Utc>,
) -> RetentionDecision {
    if let Some(hold) = legal_hold {
        return RetentionDecision::RetainLegalHold {
            reason: hold.reason.clone(),
        };
    }
    let days = if category.is_security_sensitive() {
        policy.security_days.max(1)
    } else {
        policy.default_days.max(1)
    };
    let retain_until = entry.created_at + Duration::days(days);
    if now <= retain_until {
        RetentionDecision::RetainWithinWindow { retain_until }
    } else {
        RetentionDecision::EligibleForPurge {
            expired_at: retain_until,
        }
    }
}
