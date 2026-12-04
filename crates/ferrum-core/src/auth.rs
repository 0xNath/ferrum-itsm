#![forbid(unsafe_code)]

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("password hashing failed: {0}")]
    HashError(String),
    #[error("invalid session token")]
    InvalidSession,
    #[error("session token expired")]
    ExpiredSession,
    #[error("invalid auth provider configuration: {0}")]
    InvalidProviderConfig(String),
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::HashError(e.to_string()))
}

pub fn verify_password(password: &str, password_hash: &str) -> Result<bool, AuthError> {
    let parsed =
        PasswordHash::new(password_hash).map_err(|e| AuthError::HashError(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionToken {
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
}

impl SessionToken {
    /// Signs `<user_id>.<exp_unix>.<hex_hmac_sha256>`.
    pub fn sign(user_id: Uuid, ttl: Duration, secret: &[u8]) -> Result<String, AuthError> {
        let expires_at = Utc::now() + ttl;
        let payload = format!("{user_id}.{}", expires_at.timestamp());
        let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| AuthError::InvalidSession)?;
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        Ok(format!("{payload}.{sig}"))
    }

    /// Verifies a signed session token using constant-time comparison.
    pub fn verify(token: &str, secret: &[u8]) -> Result<Self, AuthError> {
        let mut parts = token.split('.');
        let uid_str = parts.next().ok_or(AuthError::InvalidSession)?;
        let exp_str = parts.next().ok_or(AuthError::InvalidSession)?;
        let sig_hex = parts.next().ok_or(AuthError::InvalidSession)?;
        if parts.next().is_some() {
            return Err(AuthError::InvalidSession);
        }

        let payload = format!("{uid_str}.{exp_str}");
        let provided_sig = hex::decode(sig_hex).map_err(|_| AuthError::InvalidSession)?;

        let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| AuthError::InvalidSession)?;
        mac.update(payload.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        if provided_sig.len() != expected_sig.len()
            || !bool::from(provided_sig.as_slice().ct_eq(expected_sig.as_slice()))
        {
            return Err(AuthError::InvalidSession);
        }

        let user_id = Uuid::parse_str(uid_str).map_err(|_| AuthError::InvalidSession)?;
        let exp_ts: i64 = exp_str.parse().map_err(|_| AuthError::InvalidSession)?;
        let expires_at =
            DateTime::<Utc>::from_timestamp(exp_ts, 0).ok_or(AuthError::InvalidSession)?;

        if Utc::now() >= expires_at {
            return Err(AuthError::ExpiredSession);
        }

        Ok(Self {
            user_id,
            expires_at,
        })
    }
}

/// Declarative mapping of one IdP group/claim value to an entity-scoped role.
///
/// ```toml
/// [[auth.oidc.group_mappings]]
/// claim_value = "itsm-techs-fr"
/// entity_path = "/root/corp/fr/"
/// role = "technician"
/// recursive = true
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcGroupMapping {
    pub claim_value: String,
    pub entity_path: String,
    pub role: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub enabled: bool,
    pub issuer_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    /// Confidential-client secret (optional: PKCE-only public clients omit it).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Overrides discovery (`<issuer>/.well-known/openid-configuration`) when set.
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    /// Overrides discovery when set.
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: String,
    /// Name of the ID-token claim holding the user's groups.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Entity granted `default_role` to users matching no mapping (none = login refused).
    #[serde(default)]
    pub default_entity_path: Option<String>,
    #[serde(default = "default_oidc_role")]
    pub default_role: String,
    #[serde(default)]
    pub group_mappings: Vec<OidcGroupMapping>,
}

fn default_oidc_scopes() -> String {
    "openid profile email".to_string()
}

fn default_groups_claim() -> String {
    "groups".to_string()
}

fn default_oidc_role() -> String {
    "requester".to_string()
}

impl OidcConfig {
    pub fn validate(&self) -> Result<(), AuthError> {
        if !self.enabled {
            return Ok(());
        }
        let invalid = |msg: String| AuthError::InvalidProviderConfig(msg);
        if !self.issuer_url.starts_with("https://") {
            return Err(invalid("oidc.issuer_url must use https://".into()));
        }
        if self.client_id.trim().is_empty() || self.redirect_uri.trim().is_empty() {
            return Err(invalid(
                "oidc.client_id and oidc.redirect_uri are required".into(),
            ));
        }
        for (name, endpoint) in [
            ("authorization_endpoint", &self.authorization_endpoint),
            ("token_endpoint", &self.token_endpoint),
        ] {
            if let Some(url) = endpoint
                && !url.starts_with("https://")
            {
                return Err(invalid(format!("oidc.{name} must use https://")));
            }
        }
        if self.groups_claim.trim().is_empty() || self.default_role.trim().is_empty() {
            return Err(invalid(
                "oidc.groups_claim and oidc.default_role must not be empty".into(),
            ));
        }
        if let Some(path) = &self.default_entity_path {
            crate::entity::EntityPath::parse(path)
                .map_err(|e| invalid(format!("oidc.default_entity_path: {e}")))?;
        }
        for m in &self.group_mappings {
            if m.claim_value.trim().is_empty() || m.role.trim().is_empty() {
                return Err(invalid(
                    "oidc.group_mappings entries need claim_value and role".into(),
                ));
            }
            crate::entity::EntityPath::parse(&m.entity_path).map_err(|e| {
                invalid(format!(
                    "oidc.group_mappings '{}' entity_path: {e}",
                    m.claim_value
                ))
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapConfig {
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub require_tls: bool,
}

impl LdapConfig {
    pub fn validate(&self) -> Result<(), AuthError> {
        if !self.enabled {
            return Ok(());
        }
        if self.require_tls && !self.url.starts_with("ldaps://") {
            return Err(AuthError::InvalidProviderConfig(
                "ldap.url must use ldaps:// when require_tls is true".into(),
            ));
        }
        if self.base_dn.trim().is_empty() {
            return Err(AuthError::InvalidProviderConfig(
                "ldap.base_dn is required".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
pub trait AuthProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn verify_secret(&self, password: &str, stored_hash: &str) -> Result<bool, AuthError>;
}

#[derive(Debug, Default, Clone)]
pub struct LocalAuth;

#[async_trait]
impl AuthProvider for LocalAuth {
    fn provider_name(&self) -> &'static str {
        "local-argon2id"
    }

    async fn verify_secret(&self, password: &str, stored_hash: &str) -> Result<bool, AuthError> {
        verify_password(password, stored_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_round_trip() {
        let hashed = hash_password("correct-horse-battery-staple").unwrap();
        assert!(hashed.starts_with("$argon2id$"));
        assert!(verify_password("correct-horse-battery-staple", &hashed).unwrap());
        assert!(!verify_password("wrong-password", &hashed).unwrap());
    }

    #[test]
    fn session_token_sign_verify_and_tamper_detection() {
        let uid = Uuid::new_v4();
        let secret = b"super-secret-signing-key-32-bytes!";
        let token = SessionToken::sign(uid, Duration::hours(1), secret).unwrap();
        let verified = SessionToken::verify(&token, secret).unwrap();
        assert_eq!(verified.user_id, uid);

        let mut tampered = token.clone();
        tampered.push('0');
        assert!(SessionToken::verify(&tampered, secret).is_err());

        let expired = SessionToken::sign(uid, Duration::seconds(-5), secret).unwrap();
        assert!(matches!(
            SessionToken::verify(&expired, secret),
            Err(AuthError::ExpiredSession)
        ));
    }
}
