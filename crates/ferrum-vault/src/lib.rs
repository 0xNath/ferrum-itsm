#![forbid(unsafe_code)]

//! `ferrum-vault`: Pure-Rust AEAD burn-after-reading ephemeral secrets,
//! 2-person break-glass dual custody, and zero-plaintext rotation metadata tracking.
//!
//! Security invariants:
//! - Master key derives per-secret `XChaCha20Poly1305` keys via HKDF-SHA256 with unique
//!   192-bit random nonces and AAD bound to `(secret_id, entity_path)`.
//! - Burn-after-reading atomically reads and wipes ciphertext+nonce in the database so
//!   a second reveal ALWAYS fails with `VaultError::AlreadyBurned`.
//! - 2-person break-glass strictly forbids self-approval (`approver_id != owner_id`) and
//!   enforces `Permission::VaultApprove`.
//! - ZERO plaintext is ever logged, put in audit payloads, or persisted after burn.

pub mod crypto;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use ferrum_core::{AuthorizedContext, AuthzError, DomainEvent, EntityPath, EventBus, Permission};
use ferrum_db::{
    AuditRepo, DbError, EntityRepo, EntityScope, NewAuditEntry, VaultRepo, VaultSecretRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum accepted plaintext secret payload size (64 KiB).
pub const MAX_SECRET_PLAINTEXT_BYTES: usize = 64 * 1024;

fn require_anywhere(ctx: &AuthorizedContext, permission: Permission) -> Result<(), VaultError> {
    if ctx.can_anywhere(permission) {
        Ok(())
    } else {
        Err(VaultError::Authz(AuthzError::Forbidden {
            permission,
            entity_path: "/root/".into(),
        }))
    }
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("authorization denied: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("vault secret not found")]
    NotFound,
    #[error("vault secret has already been burned")]
    AlreadyBurned,
    #[error("vault secret has expired")]
    Expired,
    #[error("vault secret requires 2-person break-glass approval before reveal")]
    AwaitingSecondApprover,
    #[error("2-person break-glass strictly forbids self-approval")]
    SelfApprovalForbidden,
    #[error("vault secret is already approved")]
    AlreadyApproved,
    #[error("vault secret does not require 2-person break-glass approval")]
    NotBreakGlass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultSecretStatus {
    Active,
    PendingApproval,
    Burned,
    Expired,
    RotationOverdue,
}

impl VaultSecretStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::PendingApproval => "PendingApproval",
            Self::Burned => "Burned",
            Self::Expired => "Expired",
            Self::RotationOverdue => "RotationOverdue",
        }
    }
}

/// Zero-plaintext metadata summary of a vault secret (safe for UI, API lists, and logs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSecretSummary {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub entity_path: String,
    pub label: String,
    pub linked_ticket_id: Option<Uuid>,
    pub linked_ci_id: Option<Uuid>,
    pub owner_id: Uuid,
    pub require_second_approver: bool,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub burned_by: Option<Uuid>,
    pub burned_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub rotation_due_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub status: VaultSecretStatus,
    pub rotation_overdue: bool,
    pub has_ciphertext: bool,
}

impl VaultSecretSummary {
    pub fn from_record(rec: &VaultSecretRecord, now: DateTime<Utc>) -> Self {
        let rotation_overdue = rec.rotation_due_at.is_some_and(|due| now > due);
        let status = if rec.burned_at.is_some() || rec.ciphertext.is_none() {
            VaultSecretStatus::Burned
        } else if now > rec.expires_at {
            VaultSecretStatus::Expired
        } else if rec.require_second_approver && rec.approved_by.is_none() {
            VaultSecretStatus::PendingApproval
        } else if rotation_overdue {
            VaultSecretStatus::RotationOverdue
        } else {
            VaultSecretStatus::Active
        };

        Self {
            id: rec.id,
            entity_id: rec.entity_id,
            entity_path: rec.entity_path.clone(),
            label: rec.label.clone(),
            linked_ticket_id: rec.linked_ticket_id,
            linked_ci_id: rec.linked_ci_id,
            owner_id: rec.owner_id,
            require_second_approver: rec.require_second_approver,
            approved_by: rec.approved_by,
            approved_at: rec.approved_at,
            burned_by: rec.burned_by,
            burned_at: rec.burned_at,
            expires_at: rec.expires_at,
            rotation_due_at: rec.rotation_due_at,
            created_at: rec.created_at,
            status,
            rotation_overdue,
            has_ciphertext: rec.ciphertext.is_some(),
        }
    }
}

/// One-time revealed secret. `Debug` intentionally redacts `plaintext` to uphold
/// the zero-plaintext logging invariant.
pub struct RevealedSecret {
    pub summary: VaultSecretSummary,
    plaintext: Zeroizing<String>,
}

impl RevealedSecret {
    pub fn plaintext(&self) -> &str {
        self.plaintext.as_str()
    }
}

impl std::fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("summary", &self.summary)
            .field("plaintext", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
pub struct CreateSecretInput {
    pub entity_path: String,
    pub label: String,
    pub plaintext: String,
    pub linked_ticket_id: Option<Uuid>,
    pub linked_ci_id: Option<Uuid>,
    pub require_second_approver: bool,
    pub ttl_secs: Option<i64>,
    pub rotation_due_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for CreateSecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateSecretInput")
            .field("entity_path", &self.entity_path)
            .field("label", &self.label)
            .field("plaintext", &"[REDACTED]")
            .field("linked_ticket_id", &self.linked_ticket_id)
            .field("linked_ci_id", &self.linked_ci_id)
            .field("require_second_approver", &self.require_second_approver)
            .field("ttl_secs", &self.ttl_secs)
            .field("rotation_due_at", &self.rotation_due_at)
            .finish()
    }
}

#[derive(Clone)]
pub struct VaultService<R, B> {
    repo: Arc<R>,
    bus: Arc<B>,
    master_key: Arc<Zeroizing<Vec<u8>>>,
    default_ttl_secs: i64,
}

impl<R, B> VaultService<R, B>
where
    R: VaultRepo + EntityRepo + AuditRepo + 'static,
    B: EventBus + 'static,
{
    pub fn new(
        repo: Arc<R>,
        bus: Arc<B>,
        master_key: impl AsRef<[u8]>,
        default_ttl_secs: i64,
    ) -> Self {
        Self {
            repo,
            bus,
            master_key: Arc::new(Zeroizing::new(master_key.as_ref().to_vec())),
            default_ttl_secs: default_ttl_secs.max(60),
        }
    }

    pub async fn create_secret(
        &self,
        ctx: &AuthorizedContext,
        input: CreateSecretInput,
    ) -> Result<VaultSecretSummary, VaultError> {
        let path = EntityPath::parse(&input.entity_path)
            .map_err(|e| VaultError::Validation(e.to_string()))?;
        ctx.require(Permission::VaultWrite, &path)?;

        let label = input.label.trim().to_string();
        if label.is_empty() || label.len() > 200 {
            return Err(VaultError::Validation(
                "label must be 1..=200 characters".into(),
            ));
        }
        if input.plaintext.is_empty() {
            return Err(VaultError::Validation(
                "secret plaintext must not be empty".into(),
            ));
        }
        if input.plaintext.len() > MAX_SECRET_PLAINTEXT_BYTES {
            return Err(VaultError::Validation(format!(
                "secret plaintext exceeds maximum {MAX_SECRET_PLAINTEXT_BYTES} bytes"
            )));
        }

        let entity = self
            .repo
            .get_entity_by_path(path.as_str())
            .await?
            .ok_or_else(|| VaultError::Validation(format!("unknown entity '{}'", path.as_str())))?;

        let ttl_secs = input.ttl_secs.unwrap_or(self.default_ttl_secs);
        if ttl_secs <= 0 || ttl_secs > 30 * 86_400 {
            return Err(VaultError::Validation(
                "ttl_secs must be between 1 second and 30 days".into(),
            ));
        }

        let id = Uuid::new_v4();
        let now = Utc::now();
        let (ciphertext, nonce) = crypto::seal_secret(
            &self.master_key,
            id,
            path.as_str(),
            input.plaintext.as_bytes(),
        )?;

        let rec = VaultSecretRecord {
            id,
            entity_id: entity.id,
            entity_path: path.as_str().to_string(),
            label: label.clone(),
            linked_ticket_id: input.linked_ticket_id,
            linked_ci_id: input.linked_ci_id,
            owner_id: ctx.user_id,
            ciphertext: Some(ciphertext),
            nonce: Some(nonce),
            require_second_approver: input.require_second_approver,
            approved_by: None,
            approved_at: None,
            burned_by: None,
            burned_at: None,
            expires_at: now + Duration::seconds(ttl_secs),
            rotation_due_at: input.rotation_due_at,
            created_at: now,
        };
        self.repo.create_vault_secret(&rec).await?;

        // Zero-plaintext audit entry
        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: rec.entity_path.clone(),
                action: "vault.created".into(),
                target_type: "vault_secret".into(),
                target_id: rec.id.to_string(),
                payload_json: json!({
                    "label": rec.label,
                    "require_second_approver": rec.require_second_approver,
                    "linked_ticket_id": rec.linked_ticket_id,
                    "linked_ci_id": rec.linked_ci_id,
                    "expires_at": rec.expires_at,
                    "rotation_due_at": rec.rotation_due_at,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::VaultSecretCreated {
                secret_id: rec.id,
                entity_path: rec.entity_path.clone(),
                require_second_approver: rec.require_second_approver,
                occurred_at: now,
            })
            .await;

        Ok(VaultSecretSummary::from_record(&rec, now))
    }

    pub async fn list_secrets(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<Vec<VaultSecretSummary>, VaultError> {
        let scopes: Vec<EntityScope> = ctx
            .assignments
            .iter()
            .filter(|a| {
                a.permissions.contains(&Permission::VaultRead)
                    || a.permissions.contains(&Permission::VaultApprove)
                    || a.permissions.contains(&Permission::VaultWrite)
            })
            .map(|a| EntityScope {
                path: a.entity_path.as_str().to_string(),
                recursive: a.recursive,
            })
            .collect();
        let rows = self.repo.list_vault_secrets(&scopes).await?;
        let now = Utc::now();
        Ok(rows
            .iter()
            .map(|r| VaultSecretSummary::from_record(r, now))
            .collect())
    }

    pub async fn approve_breakglass(
        &self,
        ctx: &AuthorizedContext,
        secret_id: Uuid,
    ) -> Result<VaultSecretSummary, VaultError> {
        require_anywhere(ctx, Permission::VaultApprove)?;
        let rec = self
            .repo
            .get_vault_secret(secret_id)
            .await?
            .ok_or(VaultError::NotFound)?;
        let path = EntityPath::parse(&rec.entity_path)
            .map_err(|e| VaultError::Validation(e.to_string()))?;
        ctx.require(Permission::VaultApprove, &path)?;

        let now = Utc::now();
        if !rec.require_second_approver {
            return Err(VaultError::NotBreakGlass);
        }
        if rec.burned_at.is_some() || rec.ciphertext.is_none() {
            return Err(VaultError::AlreadyBurned);
        }
        if now > rec.expires_at {
            return Err(VaultError::Expired);
        }
        if rec.approved_by.is_some() {
            return Err(VaultError::AlreadyApproved);
        }
        if rec.owner_id == ctx.user_id {
            return Err(VaultError::SelfApprovalForbidden);
        }

        let updated = self
            .repo
            .approve_vault_secret(secret_id, ctx.user_id, now)
            .await?;
        if !updated {
            return Err(VaultError::AlreadyApproved);
        }

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: rec.entity_path.clone(),
                action: "vault.breakglass_approved".into(),
                target_type: "vault_secret".into(),
                target_id: rec.id.to_string(),
                payload_json: json!({
                    "label": rec.label,
                    "owner_id": rec.owner_id,
                    "approver_id": ctx.user_id,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::VaultSecretApproved {
                secret_id: rec.id,
                entity_path: rec.entity_path.clone(),
                approver_id: ctx.user_id,
                occurred_at: now,
            })
            .await;

        let fresh = self
            .repo
            .get_vault_secret(secret_id)
            .await?
            .ok_or(VaultError::NotFound)?;
        Ok(VaultSecretSummary::from_record(&fresh, now))
    }

    /// Atomically burns and decrypts a secret once. Any subsequent reveal ALWAYS
    /// returns `VaultError::AlreadyBurned` and zero ciphertext remains in storage.
    pub async fn reveal_and_burn(
        &self,
        ctx: &AuthorizedContext,
        secret_id: Uuid,
    ) -> Result<RevealedSecret, VaultError> {
        require_anywhere(ctx, Permission::VaultRead)?;
        let rec = self
            .repo
            .get_vault_secret(secret_id)
            .await?
            .ok_or(VaultError::NotFound)?;
        let path = EntityPath::parse(&rec.entity_path)
            .map_err(|e| VaultError::Validation(e.to_string()))?;
        ctx.require(Permission::VaultRead, &path)?;

        let now = Utc::now();
        if rec.burned_at.is_some() || rec.ciphertext.is_none() {
            return Err(VaultError::AlreadyBurned);
        }
        if now > rec.expires_at {
            // Wipe expired ciphertext so expired secrets can never be decrypted later.
            let _ = self
                .repo
                .burn_vault_secret(secret_id, ctx.user_id, now)
                .await;
            self.repo
                .append_audit(NewAuditEntry {
                    actor_id: Some(ctx.user_id),
                    entity_path: rec.entity_path.clone(),
                    action: "vault.expired".into(),
                    target_type: "vault_secret".into(),
                    target_id: rec.id.to_string(),
                    payload_json: json!({
                        "label": rec.label,
                        "expired_at": rec.expires_at,
                    })
                    .to_string(),
                    created_at: now,
                })
                .await?;
            return Err(VaultError::Expired);
        }
        if rec.require_second_approver && rec.approved_by.is_none() {
            return Err(VaultError::AwaitingSecondApprover);
        }

        let Some((ciphertext, nonce)) = self
            .repo
            .burn_vault_secret(secret_id, ctx.user_id, now)
            .await?
        else {
            return Err(VaultError::AlreadyBurned);
        };

        let mut pt_bytes = crypto::open_secret(
            &self.master_key,
            rec.id,
            &rec.entity_path,
            &ciphertext,
            &nonce,
        )?;
        let raw_bytes = std::mem::take(&mut *pt_bytes);
        let plaintext = Zeroizing::new(String::from_utf8(raw_bytes).map_err(|e| {
            let _wiped = Zeroizing::new(e.into_bytes());
            VaultError::Crypto("invalid UTF-8 plaintext".into())
        })?);

        // Zero-plaintext audit entry
        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: rec.entity_path.clone(),
                action: "vault.burned".into(),
                target_type: "vault_secret".into(),
                target_id: rec.id.to_string(),
                payload_json: json!({
                    "label": rec.label,
                    "require_second_approver": rec.require_second_approver,
                    "approved_by": rec.approved_by,
                    "burned_by": ctx.user_id,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        self.bus
            .publish(DomainEvent::VaultSecretBurned {
                secret_id: rec.id,
                entity_path: rec.entity_path.clone(),
                occurred_at: now,
            })
            .await;

        let fresh = self
            .repo
            .get_vault_secret(secret_id)
            .await?
            .ok_or(VaultError::NotFound)?;

        Ok(RevealedSecret {
            summary: VaultSecretSummary::from_record(&fresh, now),
            plaintext,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::{Entity, HashChain, InMemoryBus, RoleAssignment};
    use ferrum_db::{Database, UserRecord, UserRepo};

    use super::*;

    async fn setup() -> (
        Arc<Database>,
        VaultService<Database, InMemoryBus>,
        AuthorizedContext,
        AuthorizedContext,
    ) {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let bus = Arc::new(InMemoryBus::new(64));
        let now = Utc::now();

        let entity = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        db.create_entity(&entity).await.unwrap();

        let alice = UserRecord {
            id: Uuid::new_v4(),
            username: "alice".into(),
            display_name: "Alice".into(),
            email: "alice@example.test".into(),
            password_hash: "$argon2id$stub".into(),
            active: true,
            created_at: now,
        };
        let bob = UserRecord {
            id: Uuid::new_v4(),
            username: "bob".into(),
            display_name: "Bob".into(),
            email: "bob@example.test".into(),
            password_hash: "$argon2id$stub".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&alice).await.unwrap();
        db.create_user(&bob).await.unwrap();

        let perms = BTreeSet::from([
            Permission::VaultRead,
            Permission::VaultWrite,
            Permission::VaultApprove,
        ]);
        let alice_ctx = AuthorizedContext::new(
            alice.id,
            "alice",
            "Alice",
            vec![RoleAssignment {
                user_id: alice.id,
                entity_id: entity.id,
                entity_path: EntityPath::root(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: perms.clone(),
            }],
        );
        let bob_ctx = AuthorizedContext::new(
            bob.id,
            "bob",
            "Bob",
            vec![RoleAssignment {
                user_id: bob.id,
                entity_id: entity.id,
                entity_path: EntityPath::root(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: perms,
            }],
        );

        let svc = VaultService::new(
            db.clone(),
            bus,
            b"super-secret-master-key-at-least-32-bytes-long!!",
            3600,
        );
        (db, svc, alice_ctx, bob_ctx)
    }

    #[tokio::test]
    async fn burn_after_reading_and_zero_plaintext_audit_invariant() {
        let (db, svc, alice, bob) = setup().await;
        let secret_value = "TOP-SECRET-ROOT-PASSWORD-987654321!";

        let summary = svc
            .create_secret(
                &alice,
                CreateSecretInput {
                    entity_path: "/root/".into(),
                    label: "Emergency DB Root Password".into(),
                    plaintext: secret_value.into(),
                    linked_ticket_id: None,
                    linked_ci_id: None,
                    require_second_approver: false,
                    ttl_secs: Some(600),
                    rotation_due_at: Some(Utc::now() - Duration::days(1)),
                },
            )
            .await
            .unwrap();
        assert_eq!(summary.status, VaultSecretStatus::RotationOverdue);
        assert!(summary.rotation_overdue);

        // First reveal succeeds and burns
        let revealed = svc.reveal_and_burn(&bob, summary.id).await.unwrap();
        assert_eq!(revealed.plaintext(), secret_value);
        assert_eq!(revealed.summary.status, VaultSecretStatus::Burned);
        assert!(!revealed.summary.has_ciphertext);
        assert!(!format!("{revealed:?}").contains(secret_value));

        // Second reveal ALWAYS fails with AlreadyBurned
        let err = svc.reveal_and_burn(&bob, summary.id).await.unwrap_err();
        assert!(matches!(err, VaultError::AlreadyBurned));

        // Verify SHA-256 audit hash chain and ZERO plaintext anywhere in audit logs
        let entries = db.list_audit_entries().await.unwrap();
        HashChain::verify(&entries).unwrap();
        for e in &entries {
            assert!(!e.payload_json.contains(secret_value));
        }
        assert!(entries.iter().any(|e| e.action == "vault.created"));
        assert!(entries.iter().any(|e| e.action == "vault.burned"));
    }

    #[tokio::test]
    async fn two_person_breakglass_enforces_distinct_approver() {
        let (_db, svc, alice, bob) = setup().await;
        let summary = svc
            .create_secret(
                &alice,
                CreateSecretInput {
                    entity_path: "/root/".into(),
                    label: "Production Firewall Break-Glass".into(),
                    plaintext: "fw-breakglass-token-xyz".into(),
                    linked_ticket_id: None,
                    linked_ci_id: None,
                    require_second_approver: true,
                    ttl_secs: Some(600),
                    rotation_due_at: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(summary.status, VaultSecretStatus::PendingApproval);

        // Reveal before approval MUST fail
        assert!(matches!(
            svc.reveal_and_burn(&bob, summary.id).await,
            Err(VaultError::AwaitingSecondApprover)
        ));

        // Self-approval MUST fail
        assert!(matches!(
            svc.approve_breakglass(&alice, summary.id).await,
            Err(VaultError::SelfApprovalForbidden)
        ));

        // Distinct approver unlocks single-use burn-after-reading reveal
        let approved = svc.approve_breakglass(&bob, summary.id).await.unwrap();
        assert_eq!(approved.status, VaultSecretStatus::Active);
        assert_eq!(approved.approved_by, Some(bob.user_id));

        let revealed = svc.reveal_and_burn(&alice, summary.id).await.unwrap();
        assert_eq!(revealed.plaintext(), "fw-breakglass-token-xyz");
        assert!(matches!(
            svc.reveal_and_burn(&alice, summary.id).await,
            Err(VaultError::AlreadyBurned)
        ));
    }

    #[test]
    fn aead_rejects_wrong_aad_or_tampered_ciphertext() {
        let master = b"0123456789abcdef0123456789abcdef";
        let id = Uuid::new_v4();
        let (mut ct, nonce) = crypto::seal_secret(master, id, "/root/corp/fr/", b"secret").unwrap();
        // Wrong entity_path AAD fails
        assert!(crypto::open_secret(master, id, "/root/corp/de/", &ct, &nonce).is_err());
        // Tampered ciphertext fails
        ct[0] ^= 0xff;
        assert!(crypto::open_secret(master, id, "/root/corp/fr/", &ct, &nonce).is_err());
    }

    #[tokio::test]
    async fn create_secret_rejects_oversized_plaintext() {
        let (_db, svc, alice, _bob) = setup().await;
        let err = svc
            .create_secret(
                &alice,
                CreateSecretInput {
                    entity_path: "/root/".into(),
                    label: "Too Big".into(),
                    plaintext: "A".repeat(MAX_SECRET_PLAINTEXT_BYTES + 1),
                    linked_ticket_id: None,
                    linked_ci_id: None,
                    require_second_approver: false,
                    ttl_secs: Some(600),
                    rotation_due_at: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, VaultError::Validation(ref msg) if msg.contains("exceeds maximum")),
            "expected VaultError::Validation for oversized plaintext, got {err:?}"
        );
    }
}
