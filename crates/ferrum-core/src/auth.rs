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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub enabled: bool,
    pub issuer_url: String,
    pub client_id: String,
    pub redirect_uri: String,
}

impl OidcConfig {
    pub fn validate(&self) -> Result<(), AuthError> {
        if !self.enabled {
            return Ok(());
        }
        if !self.issuer_url.starts_with("https://") {
            return Err(AuthError::InvalidProviderConfig(
                "oidc.issuer_url must use https://".into(),
            ));
        }
        if self.client_id.trim().is_empty() || self.redirect_uri.trim().is_empty() {
            return Err(AuthError::InvalidProviderConfig(
                "oidc.client_id and oidc.redirect_uri are required".into(),
            ));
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
