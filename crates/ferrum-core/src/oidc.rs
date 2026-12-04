#![forbid(unsafe_code)]

//! Pure (I/O-free) building blocks of the OIDC Authorization Code + PKCE flow:
//! PKCE S256, the signed transient transaction cookie, ID-token claim checks and
//! the declarative claim-to-`(entity_path, role, recursive)` mapper.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::auth::OidcConfig;
use crate::entity::EntityPath;

type HmacSha256 = Hmac<Sha256>;

/// Name of the transient cookie carrying the signed OIDC transaction.
pub const OIDC_TX_COOKIE_NAME: &str = "ferrum_oidc_tx";
/// Lifetime of an OIDC transaction (login redirect to callback).
pub const OIDC_TX_TTL_SECS: i64 = 300;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OidcError {
    #[error("invalid or expired OIDC transaction")]
    InvalidTransaction,
    #[error("OIDC state mismatch")]
    StateMismatch,
    #[error("OIDC nonce mismatch")]
    NonceMismatch,
    #[error("invalid ID token: {0}")]
    InvalidToken(String),
    #[error("OIDC provider error: {0}")]
    Provider(String),
}

/// Cryptographically random, URL-safe token of `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// RFC 7636 PKCE pair (`S256` method only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Self {
        // 32 random bytes -> 43 base64url characters (RFC 7636 minimum length).
        let verifier = random_token(32);
        let challenge = Self::challenge_for(&verifier);
        Self {
            verifier,
            challenge,
        }
    }

    /// `BASE64URL(SHA256(ASCII(code_verifier)))`.
    pub fn challenge_for(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    }

    pub fn verify(verifier: &str, challenge: &str) -> bool {
        let expected = Self::challenge_for(verifier);
        bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
    }
}

/// State kept between `/auth/oidc/login` and `/auth/oidc/callback`, carried in an
/// HMAC-signed `HttpOnly; SameSite=Lax` cookie (no server-side storage needed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcTransaction {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub expires_at: i64,
}

impl OidcTransaction {
    /// Fresh transaction plus the PKCE challenge to send to the IdP.
    pub fn begin() -> (Self, String) {
        let pkce = Pkce::generate();
        let tx = Self {
            state: random_token(32),
            nonce: random_token(32),
            code_verifier: pkce.verifier,
            expires_at: (Utc::now() + Duration::seconds(OIDC_TX_TTL_SECS)).timestamp(),
        };
        (tx, pkce.challenge)
    }

    /// `<base64url(json)>.<hex hmac>`
    pub fn sign(&self, secret: &[u8]) -> Result<String, OidcError> {
        let json = serde_json::to_vec(self).map_err(|_| OidcError::InvalidTransaction)?;
        let payload = URL_SAFE_NO_PAD.encode(json);
        let mac = Self::mac(&payload, secret)?;
        Ok(format!("{payload}.{}", hex::encode(mac)))
    }

    pub fn verify(token: &str, secret: &[u8]) -> Result<Self, OidcError> {
        let (payload, sig_hex) = token.split_once('.').ok_or(OidcError::InvalidTransaction)?;
        let provided = hex::decode(sig_hex).map_err(|_| OidcError::InvalidTransaction)?;
        let expected = Self::mac(payload, secret)?;
        if provided.len() != expected.len() || !bool::from(provided.as_slice().ct_eq(&expected)) {
            return Err(OidcError::InvalidTransaction);
        }
        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| OidcError::InvalidTransaction)?;
        let tx: Self = serde_json::from_slice(&json).map_err(|_| OidcError::InvalidTransaction)?;
        if Utc::now().timestamp() >= tx.expires_at {
            return Err(OidcError::InvalidTransaction);
        }
        Ok(tx)
    }

    /// Constant-time comparison of the `state` echoed by the IdP.
    pub fn check_state(&self, returned_state: &str) -> Result<(), OidcError> {
        if bool::from(self.state.as_bytes().ct_eq(returned_state.as_bytes())) {
            Ok(())
        } else {
            Err(OidcError::StateMismatch)
        }
    }

    fn mac(payload: &str, secret: &[u8]) -> Result<Vec<u8>, OidcError> {
        // Domain-separate from session tokens signed with the same secret.
        let mut mac =
            HmacSha256::new_from_slice(secret).map_err(|_| OidcError::InvalidTransaction)?;
        mac.update(b"ferrum-oidc-tx:");
        mac.update(payload.as_bytes());
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

/// Claims of an ID token (standard ones typed, everything else kept in `extra`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdTokenClaims {
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub sub: String,
    /// String or array of strings per the OIDC spec.
    #[serde(default)]
    pub aud: Value,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

impl IdTokenClaims {
    /// Decodes the payload of a compact JWT. The signature is NOT checked here: the
    /// token is obtained straight from the token endpoint over TLS, which OIDC Core
    /// 3.1.3.7 accepts as proof of origin in the authorization code flow.
    pub fn from_jwt(jwt: &str) -> Result<Self, OidcError> {
        let mut parts = jwt.split('.');
        let (_header, payload, _sig) = match (parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s)) if parts.next().is_none() => (h, p, s),
            _ => return Err(OidcError::InvalidToken("not a compact JWT".into())),
        };
        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| OidcError::InvalidToken("payload is not base64url".into()))?;
        serde_json::from_slice(&json).map_err(|e| OidcError::InvalidToken(e.to_string()))
    }

    /// Checks issuer, audience, expiry and nonce.
    pub fn validate(
        &self,
        config: &OidcConfig,
        expected_nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<(), OidcError> {
        if self.iss.trim_end_matches('/') != config.issuer_url.trim_end_matches('/') {
            return Err(OidcError::InvalidToken("issuer mismatch".into()));
        }
        let aud_ok = match &self.aud {
            Value::String(s) => s == &config.client_id,
            Value::Array(items) => items.iter().any(|v| v.as_str() == Some(&config.client_id)),
            _ => false,
        };
        if !aud_ok {
            return Err(OidcError::InvalidToken("audience mismatch".into()));
        }
        if self.exp <= now.timestamp() {
            return Err(OidcError::InvalidToken("token expired".into()));
        }
        if self.sub.trim().is_empty() {
            return Err(OidcError::InvalidToken("missing sub".into()));
        }
        match &self.nonce {
            Some(n) if bool::from(n.as_bytes().ct_eq(expected_nonce.as_bytes())) => Ok(()),
            _ => Err(OidcError::NonceMismatch),
        }
    }

    /// Group values found in the configured groups claim (array or single string).
    pub fn groups(&self, groups_claim: &str) -> Vec<String> {
        match self.extra.get(groups_claim) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        }
    }
}

/// One `(entity_path, role, recursive)` grant resolved from the claims.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedAssignment {
    pub entity_path: EntityPath,
    pub role: String,
    pub recursive: bool,
}

pub struct OidcMapper;

impl OidcMapper {
    /// Applies `[[auth.oidc.group_mappings]]` to the user's groups. Users matching no
    /// mapping fall back to `default_role` on `default_entity_path` (non-recursive);
    /// without a default entity the result is empty and the login must be refused.
    pub fn resolve_assignments(
        claims: &IdTokenClaims,
        config: &OidcConfig,
    ) -> Vec<ResolvedAssignment> {
        let groups = claims.groups(&config.groups_claim);
        let mut out: Vec<ResolvedAssignment> = Vec::new();
        for mapping in &config.group_mappings {
            if !groups.iter().any(|g| g == &mapping.claim_value) {
                continue;
            }
            let Ok(entity_path) = EntityPath::parse(&mapping.entity_path) else {
                continue;
            };
            let resolved = ResolvedAssignment {
                entity_path,
                role: mapping.role.clone(),
                recursive: mapping.recursive,
            };
            if !out.contains(&resolved) {
                out.push(resolved);
            }
        }
        if out.is_empty()
            && let Some(Ok(entity_path)) =
                config.default_entity_path.as_deref().map(EntityPath::parse)
        {
            out.push(ResolvedAssignment {
                entity_path,
                role: config.default_role.clone(),
                recursive: false,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::auth::OidcGroupMapping;

    fn config() -> OidcConfig {
        OidcConfig {
            enabled: true,
            issuer_url: "https://idp.example.test".into(),
            client_id: "ferrum".into(),
            redirect_uri: "https://itsm.example.test/auth/oidc/callback".into(),
            client_secret: None,
            authorization_endpoint: None,
            token_endpoint: None,
            scopes: "openid profile email".into(),
            groups_claim: "groups".into(),
            default_entity_path: Some("/root/corp/fr/".into()),
            default_role: "requester".into(),
            group_mappings: vec![
                OidcGroupMapping {
                    claim_value: "itsm-techs-fr".into(),
                    entity_path: "/root/corp/fr/".into(),
                    role: "technician".into(),
                    recursive: true,
                },
                OidcGroupMapping {
                    claim_value: "itsm-admins".into(),
                    entity_path: "/root/".into(),
                    role: "admin".into(),
                    recursive: true,
                },
            ],
        }
    }

    fn claims(groups: Value) -> IdTokenClaims {
        serde_json::from_value(json!({
            "iss": "https://idp.example.test/",
            "sub": "user-1",
            "aud": ["other", "ferrum"],
            "exp": (Utc::now() + Duration::minutes(5)).timestamp(),
            "nonce": "n-123",
            "groups": groups,
        }))
        .unwrap()
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            Pkce::challenge_for(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let pair = Pkce::generate();
        assert_eq!(pair.verifier.len(), 43);
        assert!(Pkce::verify(&pair.verifier, &pair.challenge));
        assert!(!Pkce::verify("another-verifier", &pair.challenge));
    }

    #[test]
    fn transaction_cookie_round_trip_tamper_and_expiry() {
        let secret = b"unit-test-secret-at-least-16-bytes";
        let (tx, challenge) = OidcTransaction::begin();
        assert!(Pkce::verify(&tx.code_verifier, &challenge));
        assert_ne!(tx.state, tx.nonce);

        let cookie = tx.sign(secret).unwrap();
        assert_eq!(OidcTransaction::verify(&cookie, secret).unwrap(), tx);
        assert!(OidcTransaction::verify(&cookie, b"a-different-secret-value").is_err());
        assert!(OidcTransaction::verify(&format!("{cookie}0"), secret).is_err());
        assert!(OidcTransaction::verify("garbage", secret).is_err());

        let expired = OidcTransaction {
            expires_at: Utc::now().timestamp() - 1,
            ..tx.clone()
        };
        let cookie = expired.sign(secret).unwrap();
        assert_eq!(
            OidcTransaction::verify(&cookie, secret),
            Err(OidcError::InvalidTransaction)
        );

        assert!(tx.check_state(&tx.state).is_ok());
        assert_eq!(tx.check_state("forged"), Err(OidcError::StateMismatch));
    }

    #[test]
    fn claims_validation_rejects_nonce_issuer_audience_and_expiry() {
        let cfg = config();
        let now = Utc::now();
        let good = claims(json!([]));
        assert!(good.validate(&cfg, "n-123", now).is_ok());
        assert_eq!(
            good.validate(&cfg, "other-nonce", now),
            Err(OidcError::NonceMismatch)
        );

        let mut no_nonce = good.clone();
        no_nonce.nonce = None;
        assert_eq!(
            no_nonce.validate(&cfg, "n-123", now),
            Err(OidcError::NonceMismatch)
        );

        let mut bad_iss = good.clone();
        bad_iss.iss = "https://evil.example.test".into();
        assert!(bad_iss.validate(&cfg, "n-123", now).is_err());

        let mut bad_aud = good.clone();
        bad_aud.aud = json!("someone-else");
        assert!(bad_aud.validate(&cfg, "n-123", now).is_err());

        let mut expired = good;
        expired.exp = now.timestamp() - 1;
        assert!(expired.validate(&cfg, "n-123", now).is_err());
    }

    #[test]
    fn jwt_payload_is_decoded() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"abc","groups":["g"]}"#);
        let jwt = format!("e30.{payload}.sig");
        let c = IdTokenClaims::from_jwt(&jwt).unwrap();
        assert_eq!(c.sub, "abc");
        assert_eq!(c.groups("groups"), vec!["g".to_string()]);
        assert!(IdTokenClaims::from_jwt("only.two").is_err());
    }

    #[test]
    fn declarative_mapping_with_recursive_scope() {
        let cfg = config();
        let out = OidcMapper::resolve_assignments(&claims(json!(["itsm-techs-fr", "noise"])), &cfg);
        assert_eq!(
            out,
            vec![ResolvedAssignment {
                entity_path: EntityPath::parse("/root/corp/fr/").unwrap(),
                role: "technician".into(),
                recursive: true,
            }]
        );

        let out =
            OidcMapper::resolve_assignments(&claims(json!(["itsm-admins", "itsm-techs-fr"])), &cfg);
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|a| a.role == "admin" && a.recursive));
    }

    #[test]
    fn unmatched_users_fall_back_to_requester_or_nothing() {
        let mut cfg = config();
        let out = OidcMapper::resolve_assignments(&claims(json!(["unrelated"])), &cfg);
        assert_eq!(
            out,
            vec![ResolvedAssignment {
                entity_path: EntityPath::parse("/root/corp/fr/").unwrap(),
                role: "requester".into(),
                recursive: false,
            }]
        );
        // A single string groups claim and a missing claim both work.
        assert_eq!(
            OidcMapper::resolve_assignments(&claims(json!("itsm-admins")), &cfg)[0].role,
            "admin"
        );
        assert_eq!(
            OidcMapper::resolve_assignments(&IdTokenClaims::default(), &cfg)[0].role,
            "requester"
        );

        cfg.default_entity_path = None;
        assert!(OidcMapper::resolve_assignments(&claims(json!(["unrelated"])), &cfg).is_empty());
    }

    #[test]
    fn config_validation_checks_mappings() {
        assert!(config().validate().is_ok());
        let mut bad = config();
        bad.group_mappings[0].entity_path = "not-a-path".into();
        assert!(bad.validate().is_err());
        let mut bad = config();
        bad.token_endpoint = Some("http://insecure.test/token".into());
        assert!(bad.validate().is_err());
    }
}
