#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::entity::EntityPath;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "ticket:read")]
    TicketRead,
    #[serde(rename = "ticket:write")]
    TicketWrite,
    #[serde(rename = "ticket:assign")]
    TicketAssign,
    #[serde(rename = "ticket:read_private")]
    TicketReadPrivate,
    #[serde(rename = "change:approve")]
    ChangeApprove,
    #[serde(rename = "entity:admin")]
    EntityAdmin,
    #[serde(rename = "audit:read")]
    AuditRead,
    #[serde(rename = "webhook:manage")]
    WebhookManage,
    #[serde(rename = "cmdb:read")]
    CmdbRead,
    #[serde(rename = "cmdb:write")]
    CmdbWrite,
    #[serde(rename = "cmdb:reconcile")]
    CmdbReconcile,
    #[serde(rename = "workflow:read")]
    WorkflowRead,
    #[serde(rename = "workflow:manage")]
    WorkflowManage,
    #[serde(rename = "project:manage")]
    ProjectManage,
    #[serde(rename = "kb:read")]
    KbRead,
    #[serde(rename = "kb:write")]
    KbWrite,
    #[serde(rename = "kb:read_internal")]
    KbReadInternal,
    #[serde(rename = "ai:use")]
    AiUse,
    #[serde(rename = "ai:finops_read")]
    AiFinopsRead,
    #[serde(rename = "vault:read")]
    VaultRead,
    #[serde(rename = "vault:write")]
    VaultWrite,
    #[serde(rename = "vault:approve")]
    VaultApprove,
    #[serde(rename = "siem:read")]
    SiemRead,
    #[serde(rename = "siem:manage")]
    SiemManage,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TicketRead => "ticket:read",
            Self::TicketWrite => "ticket:write",
            Self::TicketAssign => "ticket:assign",
            Self::TicketReadPrivate => "ticket:read_private",
            Self::ChangeApprove => "change:approve",
            Self::EntityAdmin => "entity:admin",
            Self::AuditRead => "audit:read",
            Self::WebhookManage => "webhook:manage",
            Self::CmdbRead => "cmdb:read",
            Self::CmdbWrite => "cmdb:write",
            Self::CmdbReconcile => "cmdb:reconcile",
            Self::WorkflowRead => "workflow:read",
            Self::WorkflowManage => "workflow:manage",
            Self::ProjectManage => "project:manage",
            Self::KbRead => "kb:read",
            Self::KbWrite => "kb:write",
            Self::KbReadInternal => "kb:read_internal",
            Self::AiUse => "ai:use",
            Self::AiFinopsRead => "ai:finops_read",
            Self::VaultRead => "vault:read",
            Self::VaultWrite => "vault:write",
            Self::VaultApprove => "vault:approve",
            Self::SiemRead => "siem:read",
            Self::SiemManage => "siem:manage",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ticket:read" => Some(Self::TicketRead),
            "ticket:write" => Some(Self::TicketWrite),
            "ticket:assign" => Some(Self::TicketAssign),
            "ticket:read_private" => Some(Self::TicketReadPrivate),
            "change:approve" => Some(Self::ChangeApprove),
            "entity:admin" => Some(Self::EntityAdmin),
            "audit:read" => Some(Self::AuditRead),
            "webhook:manage" => Some(Self::WebhookManage),
            "cmdb:read" => Some(Self::CmdbRead),
            "cmdb:write" => Some(Self::CmdbWrite),
            "cmdb:reconcile" => Some(Self::CmdbReconcile),
            "workflow:read" => Some(Self::WorkflowRead),
            "workflow:manage" => Some(Self::WorkflowManage),
            "project:manage" => Some(Self::ProjectManage),
            "kb:read" => Some(Self::KbRead),
            "kb:write" => Some(Self::KbWrite),
            "kb:read_internal" => Some(Self::KbReadInternal),
            "ai:use" => Some(Self::AiUse),
            "ai:finops_read" => Some(Self::AiFinopsRead),
            "vault:read" => Some(Self::VaultRead),
            "vault:write" => Some(Self::VaultWrite),
            "vault:approve" => Some(Self::VaultApprove),
            "siem:read" => Some(Self::SiemRead),
            "siem:manage" => Some(Self::SiemManage),
            _ => None,
        }
    }

    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::TicketRead,
            Self::TicketWrite,
            Self::TicketAssign,
            Self::TicketReadPrivate,
            Self::ChangeApprove,
            Self::EntityAdmin,
            Self::AuditRead,
            Self::WebhookManage,
            Self::CmdbRead,
            Self::CmdbWrite,
            Self::CmdbReconcile,
            Self::WorkflowRead,
            Self::WorkflowManage,
            Self::ProjectManage,
            Self::KbRead,
            Self::KbWrite,
            Self::KbReadInternal,
            Self::AiUse,
            Self::AiFinopsRead,
            Self::VaultRead,
            Self::VaultWrite,
            Self::VaultApprove,
            Self::SiemRead,
            Self::SiemManage,
        ])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    pub id: Uuid,
    pub name: String,
    pub permissions: BTreeSet<Permission>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleAssignment {
    pub user_id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub recursive: bool,
    pub role_id: Uuid,
    pub permissions: BTreeSet<Permission>,
}

impl RoleAssignment {
    pub fn covers_path(&self, target: &EntityPath) -> bool {
        if self.recursive {
            self.entity_path.is_ancestor_of(target)
        } else {
            &self.entity_path == target
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthzError {
    #[error("permission '{permission:?}' denied on entity '{entity_path}'")]
    Forbidden {
        permission: Permission,
        entity_path: String,
    },
}

/// Authenticated actor with pre-loaded entity role assignments.
/// Domain services accept `&AuthorizedContext` to enforce RBAC at the type boundary.
#[derive(Debug, Clone)]
pub struct AuthorizedContext {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub assignments: Vec<RoleAssignment>,
}

impl AuthorizedContext {
    pub fn new(
        user_id: Uuid,
        username: impl Into<String>,
        display_name: impl Into<String>,
        assignments: Vec<RoleAssignment>,
    ) -> Self {
        Self {
            user_id,
            username: username.into(),
            display_name: display_name.into(),
            assignments,
        }
    }

    pub fn can(&self, permission: Permission, target_entity_path: &EntityPath) -> bool {
        self.assignments
            .iter()
            .any(|a| a.permissions.contains(&permission) && a.covers_path(target_entity_path))
    }

    pub fn require(
        &self,
        permission: Permission,
        target_entity_path: &EntityPath,
    ) -> Result<(), AuthzError> {
        if self.can(permission, target_entity_path) {
            Ok(())
        } else {
            Err(AuthzError::Forbidden {
                permission,
                entity_path: target_entity_path.as_str().to_string(),
            })
        }
    }

    /// Returns `true` if the actor holds `permission` on at least one entity.
    pub fn can_anywhere(&self, permission: Permission) -> bool {
        self.assignments
            .iter()
            .any(|a| a.permissions.contains(&permission))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursive_and_non_recursive_entity_scopes() {
        let user_id = Uuid::new_v4();
        let role_id = Uuid::new_v4();
        let fr = EntityPath::parse("/root/corp/fr/").unwrap();
        let paris = EntityPath::parse("/root/corp/fr/paris/").unwrap();
        let de = EntityPath::parse("/root/corp/de/").unwrap();

        let non_recursive = AuthorizedContext::new(
            user_id,
            "alice",
            "Alice",
            vec![RoleAssignment {
                user_id,
                entity_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                recursive: false,
                role_id,
                permissions: BTreeSet::from([Permission::TicketRead]),
            }],
        );
        assert!(non_recursive.can(Permission::TicketRead, &fr));
        assert!(!non_recursive.can(Permission::TicketRead, &paris));
        assert!(!non_recursive.can(Permission::TicketWrite, &fr));

        let recursive = AuthorizedContext::new(
            user_id,
            "bob",
            "Bob",
            vec![RoleAssignment {
                user_id,
                entity_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                recursive: true,
                role_id,
                permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
            }],
        );
        assert!(recursive.require(Permission::TicketWrite, &paris).is_ok());
        assert!(recursive.require(Permission::TicketRead, &de).is_err());
    }
}
