#![forbid(unsafe_code)]

//! ITIL Ticket domain module: Incidents, Requests, Changes, SLA engine,
//! public/private followups, and RBAC-enforced `TicketService`.

pub mod model;
pub mod service;
pub mod sla;

pub use ferrum_db::QuickView;
pub use model::{Followup, Impact, Priority, Ticket, TicketKind, TicketStatus, Urgency};
pub use service::{
    CreateTicketInput, TicketError, TicketSearchRequest, TicketService, UpdateTicketDetailsInput,
};
pub use sla::{BusinessHours, SlaEvaluation, SlaPolicy, SlaStatus};
