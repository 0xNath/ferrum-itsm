#![forbid(unsafe_code)]

use std::fmt;

use chrono::{DateTime, Utc};
use ferrum_core::EntityPath;
use ferrum_db::{FollowupRecord, TicketRecord};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketKind {
    Incident,
    Request,
    Change,
}

impl TicketKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Incident => "Incident",
            Self::Request => "Request",
            Self::Change => "Change",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Incident" | "incident" => Some(Self::Incident),
            "Request" | "request" => Some(Self::Request),
            "Change" | "change" => Some(Self::Change),
            _ => None,
        }
    }
}

impl fmt::Display for TicketKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketStatus {
    New,
    Assigned,
    InProgress,
    Pending,
    Resolved,
    Closed,
}

impl TicketStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Assigned => "Assigned",
            Self::InProgress => "InProgress",
            Self::Pending => "Pending",
            Self::Resolved => "Resolved",
            Self::Closed => "Closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "New" | "new" => Some(Self::New),
            "Assigned" | "assigned" => Some(Self::Assigned),
            "InProgress" | "in_progress" => Some(Self::InProgress),
            "Pending" | "pending" => Some(Self::Pending),
            "Resolved" | "resolved" => Some(Self::Resolved),
            "Closed" | "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    /// Explicit ITIL state transition machine.
    pub fn can_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        matches!(
            (self, next),
            (
                Self::New,
                Self::Assigned | Self::InProgress | Self::Pending | Self::Resolved | Self::Closed
            ) | (
                Self::Assigned,
                Self::InProgress | Self::Pending | Self::Resolved | Self::Closed
            ) | (
                Self::InProgress,
                Self::Assigned | Self::Pending | Self::Resolved | Self::Closed
            ) | (
                Self::Pending,
                Self::Assigned | Self::InProgress | Self::Resolved | Self::Closed
            ) | (Self::Resolved, Self::InProgress | Self::Closed)
                | (Self::Closed, Self::InProgress)
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Resolved | Self::Closed)
    }
}

impl fmt::Display for TicketStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Impact {
    Low,
    Medium,
    High,
}

impl Impact {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Low" | "low" => Some(Self::Low),
            "Medium" | "medium" => Some(Self::Medium),
            "High" | "high" => Some(Self::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Urgency {
    Low,
    Medium,
    High,
}

impl Urgency {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Low" | "low" => Some(Self::Low),
            "Medium" | "medium" => Some(Self::Medium),
            "High" | "high" => Some(Self::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Priority {
    Low,
    Medium,
    High,
    Critical,
}

impl Priority {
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

    /// Standard ITIL 3x3 Impact x Urgency priority matrix.
    pub fn from_matrix(impact: Impact, urgency: Urgency) -> Self {
        match (impact, urgency) {
            (Impact::High, Urgency::High) => Self::Critical,
            (Impact::High, Urgency::Medium) | (Impact::Medium, Urgency::High) => Self::High,
            (Impact::High, Urgency::Low)
            | (Impact::Medium, Urgency::Medium)
            | (Impact::Low, Urgency::High) => Self::Medium,
            (Impact::Medium, Urgency::Low)
            | (Impact::Low, Urgency::Medium)
            | (Impact::Low, Urgency::Low) => Self::Low,
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub id: Uuid,
    pub number: i64,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub kind: TicketKind,
    pub status: TicketStatus,
    pub priority: Priority,
    pub impact: Impact,
    pub urgency: Urgency,
    pub title: String,
    pub description: String,
    pub requester_id: Uuid,
    pub assignee_id: Option<Uuid>,
    pub tto_due_at: DateTime<Utc>,
    pub ttr_due_at: DateTime<Utc>,
    pub pending_started_at: Option<DateTime<Utc>>,
    pub pending_total_secs: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

impl Ticket {
    pub fn from_record(r: TicketRecord) -> Result<Self, String> {
        Ok(Self {
            id: r.id,
            number: r.number,
            entity_id: r.entity_id,
            entity_path: EntityPath::parse(&r.entity_path).map_err(|e| e.to_string())?,
            kind: TicketKind::parse(&r.kind).ok_or_else(|| format!("invalid kind {}", r.kind))?,
            status: TicketStatus::parse(&r.status)
                .ok_or_else(|| format!("invalid status {}", r.status))?,
            priority: Priority::parse(&r.priority)
                .ok_or_else(|| format!("invalid priority {}", r.priority))?,
            impact: Impact::parse(&r.impact)
                .ok_or_else(|| format!("invalid impact {}", r.impact))?,
            urgency: Urgency::parse(&r.urgency)
                .ok_or_else(|| format!("invalid urgency {}", r.urgency))?,
            title: r.title,
            description: r.description,
            requester_id: r.requester_id,
            assignee_id: r.assignee_id,
            tto_due_at: r.tto_due_at,
            ttr_due_at: r.ttr_due_at,
            pending_started_at: r.pending_started_at,
            pending_total_secs: r.pending_total_secs,
            created_at: r.created_at,
            updated_at: r.updated_at,
            resolved_at: r.resolved_at,
        })
    }

    pub fn to_record(&self) -> TicketRecord {
        TicketRecord {
            id: self.id,
            number: self.number,
            entity_id: self.entity_id,
            entity_path: self.entity_path.as_str().to_string(),
            kind: self.kind.as_str().to_string(),
            status: self.status.as_str().to_string(),
            priority: self.priority.as_str().to_string(),
            impact: self.impact.as_str().to_string(),
            urgency: self.urgency.as_str().to_string(),
            title: self.title.clone(),
            description: self.description.clone(),
            requester_id: self.requester_id,
            assignee_id: self.assignee_id,
            tto_due_at: self.tto_due_at,
            ttr_due_at: self.ttr_due_at,
            pending_started_at: self.pending_started_at,
            pending_total_secs: self.pending_total_secs,
            created_at: self.created_at,
            updated_at: self.updated_at,
            resolved_at: self.resolved_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Followup {
    pub id: Uuid,
    pub ticket_id: Uuid,
    pub author_id: Uuid,
    pub author_name: String,
    pub body: String,
    pub is_private: bool,
    pub created_at: DateTime<Utc>,
}

impl From<FollowupRecord> for Followup {
    fn from(r: FollowupRecord) -> Self {
        Self {
            id: r.id,
            ticket_id: r.ticket_id,
            author_id: r.author_id,
            author_name: r.author_name,
            body: r.body,
            is_private: r.is_private,
            created_at: r.created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itil_priority_matrix_and_state_machine() {
        assert_eq!(
            Priority::from_matrix(Impact::High, Urgency::High),
            Priority::Critical
        );
        assert_eq!(
            Priority::from_matrix(Impact::High, Urgency::Medium),
            Priority::High
        );
        assert_eq!(
            Priority::from_matrix(Impact::Medium, Urgency::Medium),
            Priority::Medium
        );
        assert_eq!(
            Priority::from_matrix(Impact::Low, Urgency::Low),
            Priority::Low
        );

        assert!(TicketStatus::New.can_transition_to(TicketStatus::Assigned));
        assert!(TicketStatus::Resolved.can_transition_to(TicketStatus::Closed));
        assert!(!TicketStatus::Closed.can_transition_to(TicketStatus::New));
        assert!(!TicketStatus::Resolved.can_transition_to(TicketStatus::Pending));
    }
}
