#![forbid(unsafe_code)]

//! Core domain primitives for Ferrum ITSM:
//! - Materialized-path entity hierarchy
//! - Type-safe RBAC (`AuthorizedContext`)
//! - Argon2id password hashing and HMAC-SHA256 session tokens
//! - Tamper-evident SHA-256 audit hash chain
//! - Pluggable `EventBus` with `InMemoryBus` default
//! - Module activation registry and configuration loading

pub mod audit;
pub mod auth;
pub mod bus_ha;
pub mod config;
pub mod entity;
pub mod event_bus;
pub mod modules;
pub mod oidc;
pub mod rbac;
pub mod ssrf;

pub use audit::{AuditEntry, AuditError, HashChain};
pub use auth::{
    AuthError, AuthProvider, LdapConfig, LocalAuth, OidcConfig, OidcGroupMapping, SessionToken,
};
pub use bus_ha::{DynamicEventBus, EventBusError, NatsEventBus, ValkeyEventBus};
pub use config::{AppConfig, ConfigError, SiemConfig, VaultConfig};
pub use entity::{Entity, EntityError, EntityPath};
pub use event_bus::{DomainEvent, EventBus, InMemoryBus};
pub use modules::{ModuleId, ModuleRegistry};
pub use oidc::{IdTokenClaims, OidcError, OidcMapper, OidcTransaction, Pkce, ResolvedAssignment};
pub use rbac::{AuthorizedContext, AuthzError, Permission, Role, RoleAssignment};
