#![forbid(unsafe_code)]

//! OIDC Authorization Code + PKCE (S256) login: HTTP client and the two routes.

use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use async_trait::async_trait;
use axum::extract::{Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_core::oidc::OIDC_TX_COOKIE_NAME;
use ferrum_core::ssrf::is_disallowed_host;
use ferrum_core::{
    AuthorizedContext, IdTokenClaims, OidcConfig, OidcError, OidcMapper, OidcTransaction,
};
use ferrum_db::{AuditRepo, NewAuditEntry, OidcAssignmentInput, OidcUserUpsert, UserRepo};
use ferrum_webhooks::PublicDnsResolver;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::OnceCell;
use tracing::{info, warn};

use crate::routes::LoginTemplate;
use crate::state::{AppState, landing_path};

/// Network side of the flow, abstracted so tests can run without an IdP.
#[async_trait]
pub trait OidcClient: Send + Sync {
    /// The IdP authorization endpoint (from config or discovery).
    async fn authorization_endpoint(&self) -> Result<String, OidcError>;

    /// Exchanges the authorization code (proving possession of the PKCE verifier) and
    /// returns the claims of the resulting ID token.
    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<IdTokenClaims, OidcError>;
}

#[derive(Debug, Clone)]
struct Endpoints {
    authorization: String,
    token: String,
}

/// Validates an OIDC issuer or endpoint URL: requires `https://` and blocks loopback,
/// RFC 1918, link-local, metadata, and IPv4-mapped IPv6 SSRF targets.
pub fn validate_oidc_endpoint_url(raw: &str) -> Result<String, OidcError> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| OidcError::Provider(format!("invalid OIDC endpoint URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(OidcError::Provider(
            "OIDC endpoint URL must use https://".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::Provider(
            "OIDC endpoint URL must not embed credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| OidcError::Provider("OIDC endpoint URL missing host".into()))?;
    if is_disallowed_host(host) {
        return Err(OidcError::Provider(format!(
            "OIDC endpoint host '{host}' is blocked by SSRF guard"
        )));
    }
    Ok(trimmed.to_string())
}

/// Real client: `reqwest` over rustls with connect-time `PublicDnsResolver`,
/// endpoints from config or OIDC discovery.
pub struct HttpOidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    endpoints: OnceCell<Endpoints>,
}

impl HttpOidcClient {
    pub fn new(config: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicDnsResolver))
            .build()
            .expect("oidc reqwest client");
        Self {
            config,
            http,
            endpoints: OnceCell::new(),
        }
    }

    async fn endpoints(&self) -> Result<&Endpoints, OidcError> {
        self.endpoints
            .get_or_try_init(|| async {
                if let (Some(a), Some(t)) = (
                    &self.config.authorization_endpoint,
                    &self.config.token_endpoint,
                ) {
                    return Ok(Endpoints {
                        authorization: validate_oidc_endpoint_url(a)?,
                        token: validate_oidc_endpoint_url(t)?,
                    });
                }
                let validated_issuer = validate_oidc_endpoint_url(&self.config.issuer_url)?;
                let expected_issuer = validated_issuer.trim_end_matches('/');
                let url = format!("{expected_issuer}/.well-known/openid-configuration");
                let doc: serde_json::Value = self
                    .http
                    .get(url)
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| OidcError::Provider(format!("discovery failed: {e}")))?
                    .json()
                    .await
                    .map_err(|e| OidcError::Provider(format!("discovery decode failed: {e}")))?;

                // OIDC Discovery §4.3: discovery issuer MUST match configured issuer_url.
                let doc_issuer = doc
                    .get("issuer")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_end_matches('/'))
                    .ok_or_else(|| {
                        OidcError::Provider("discovery document missing issuer".into())
                    })?;
                if doc_issuer != expected_issuer {
                    return Err(OidcError::Provider(format!(
                        "discovery issuer mismatch: expected '{expected_issuer}', got '{doc_issuer}'"
                    )));
                }

                let pick = |key: &str, over: &Option<String>| -> Result<String, OidcError> {
                    let raw = over
                        .clone()
                        .or_else(|| doc.get(key).and_then(|v| v.as_str()).map(str::to_string))
                        .ok_or_else(|| OidcError::Provider(format!("discovery lacks {key}")))?;
                    validate_oidc_endpoint_url(&raw)
                };
                Ok(Endpoints {
                    authorization: pick(
                        "authorization_endpoint",
                        &self.config.authorization_endpoint,
                    )?,
                    token: pick("token_endpoint", &self.config.token_endpoint)?,
                })
            })
            .await
    }
}

#[async_trait]
impl OidcClient for HttpOidcClient {
    async fn authorization_endpoint(&self) -> Result<String, OidcError> {
        Ok(self.endpoints().await?.authorization.clone())
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<IdTokenClaims, OidcError> {
        let endpoints = self.endpoints().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("code_verifier", code_verifier),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.as_str()));
        }
        let resp = self
            .http
            .post(&endpoints.token)
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("token request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::Provider(format!(
                "token endpoint answered {}",
                resp.status()
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OidcError::Provider(format!("token response decode failed: {e}")))?;
        let id_token = body
            .get("id_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OidcError::Provider("token response lacks id_token".into()))?;
        IdTokenClaims::from_jwt(id_token)
    }
}

// --- Routes ---

fn error_page(state: &AppState, status: StatusCode, msg: &str) -> Response {
    let html = LoginTemplate {
        error: msg.to_string(),
        oidc_enabled: state.oidc_enabled(),
    }
    .render()
    .unwrap_or_else(|_| msg.to_string());
    let mut resp = (status, Html(html)).into_response();
    if let Ok(v) = HeaderValue::from_str(&state.clear_oidc_tx_cookie()) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
    resp
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let header = headers.get(COOKIE)?.to_str().ok()?;
    header.split(';').find_map(|part| {
        part.trim()
            .strip_prefix(&format!("{name}="))
            .map(str::to_string)
    })
}

/// `GET /auth/oidc/login`: starts the flow with PKCE S256, state and nonce.
pub async fn oidc_login(State(state): State<AppState>) -> Response {
    let (Some(cfg), Some(client)) = (state.oidc_config(), state.oidc.clone()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let endpoint = match client.authorization_endpoint().await {
        Ok(e) => e,
        Err(err) => {
            warn!(error = %err, "OIDC authorization endpoint unavailable");
            return error_page(
                &state,
                StatusCode::BAD_GATEWAY,
                "Single sign-on is currently unavailable",
            );
        }
    };
    let Ok(mut url) = url::Url::parse(&endpoint) else {
        return error_page(
            &state,
            StatusCode::BAD_GATEWAY,
            "Single sign-on is misconfigured",
        );
    };

    let (tx, challenge) = OidcTransaction::begin();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &cfg.redirect_uri)
        .append_pair("scope", &cfg.scopes)
        .append_pair("state", &tx.state)
        .append_pair("nonce", &tx.nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    let Ok(signed) = tx.sign(state.config.security.session_secret.as_bytes()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut resp = Redirect::to(url.as_str()).into_response();
    if let Ok(v) = HeaderValue::from_str(&state.build_oidc_tx_cookie(&signed)) {
        resp.headers_mut().insert(SET_COOKIE, v);
    }
    resp
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /auth/oidc/callback`: verifies state (cookie), exchanges the code, checks
/// nonce and claims, provisions the user (JIT), syncs roles and opens a session.
pub async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let (Some(cfg), Some(client)) = (state.oidc_config().cloned(), state.oidc.clone()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let bad = |msg: &str| error_page(&state, StatusCode::BAD_REQUEST, msg);

    if let Some(err) = q.error {
        warn!(error = %err, "OIDC provider returned an error");
        return bad("Single sign-on was refused by the identity provider");
    }
    let (Some(code), Some(returned_state)) = (q.code, q.state) else {
        return bad("Malformed single sign-on response");
    };
    let Some(tx_cookie) = cookie_value(&headers, OIDC_TX_COOKIE_NAME) else {
        return bad("Single sign-on session expired, please try again");
    };
    let secret = state.config.security.session_secret.as_bytes();
    let tx = match OidcTransaction::verify(&tx_cookie, secret) {
        Ok(tx) => tx,
        Err(_) => return bad("Single sign-on session expired, please try again"),
    };
    if tx.check_state(&returned_state).is_err() {
        warn!("OIDC callback rejected: state mismatch");
        return bad("Single sign-on state mismatch");
    }

    let claims = match client.exchange_code(&code, &tx.code_verifier).await {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "OIDC code exchange failed");
            return error_page(
                &state,
                StatusCode::BAD_GATEWAY,
                "Single sign-on failed, please try again",
            );
        }
    };
    if let Err(err) = claims.validate(&cfg, &tx.nonce, Utc::now()) {
        warn!(error = %err, "OIDC ID token rejected");
        return bad("Single sign-on token rejected");
    }

    let resolved = OidcMapper::resolve_assignments(&claims, &cfg);
    let username_hint = claims
        .preferred_username
        .clone()
        .or_else(|| {
            claims
                .email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .map(str::to_string)
        })
        .unwrap_or_else(|| claims.sub.clone());
    let display_name = claims
        .name
        .clone()
        .or_else(|| claims.preferred_username.clone())
        .or_else(|| claims.email.clone())
        .unwrap_or_else(|| claims.sub.clone());
    let upsert = OidcUserUpsert {
        provider: cfg.issuer_url.trim_end_matches('/').to_string(),
        subject: claims.sub.clone(),
        username_hint,
        display_name,
        email: claims.email.clone().unwrap_or_default(),
        assignments: resolved
            .iter()
            .map(|a| OidcAssignmentInput {
                entity_path: a.entity_path.as_str().to_string(),
                role_name: a.role.clone(),
                recursive: a.recursive,
            })
            .collect(),
    };
    let outcome = match state.db.upsert_oidc_user(&upsert).await {
        Ok(o) => o,
        Err(err) => {
            warn!(error = %err, "OIDC user provisioning failed");
            return error_page(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Single sign-on provisioning failed",
            );
        }
    };
    for reason in &outcome.skipped {
        warn!(user = %outcome.user.username, %reason, "OIDC grant skipped");
    }
    let user = outcome.user.clone();
    if !user.active {
        return error_page(&state, StatusCode::FORBIDDEN, "This account is disabled");
    }
    let assignments = match state.db.list_role_assignments(user.id).await {
        Ok(a) => a,
        Err(_) => {
            return error_page(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Single sign-on failed",
            );
        }
    };
    if assignments.is_empty() {
        return error_page(
            &state,
            StatusCode::FORBIDDEN,
            "Your account has no access to Ferrum ITSM; contact your administrator",
        );
    }

    let audit_path = outcome
        .applied
        .first()
        .map(|a| a.entity_path.clone())
        .unwrap_or_else(|| "/root/".to_string());
    let granted: Vec<_> = outcome
        .applied
        .iter()
        .map(|a| {
            json!({
                "entity_path": a.entity_path,
                "role": a.role_name,
                "recursive": a.recursive,
            })
        })
        .collect();
    let now = Utc::now();
    if outcome.created {
        let _ = state
            .db
            .append_audit(NewAuditEntry {
                actor_id: Some(user.id),
                entity_path: audit_path.clone(),
                action: "user.jit_provision".into(),
                target_type: "user".into(),
                target_id: user.id.to_string(),
                payload_json: json!({
                    "provider": upsert.provider,
                    "username": user.username,
                })
                .to_string(),
                created_at: now,
            })
            .await;
    }
    let _ = state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(user.id),
            entity_path: audit_path,
            action: "auth.oidc_login".into(),
            target_type: "user".into(),
            target_id: user.id.to_string(),
            payload_json: json!({
                "username": user.username,
                "created": outcome.created,
                "assignments_changed": outcome.assignments_changed,
                "assignments": granted,
                "skipped": outcome.skipped,
            })
            .to_string(),
            created_at: now,
        })
        .await;
    info!(user = %user.username, created = outcome.created, "OIDC login");

    let ctx = AuthorizedContext::new(
        user.id,
        user.username.clone(),
        user.display_name.clone(),
        assignments,
    );
    let Ok(token) = state.sign_session(user.id) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut resp = Redirect::to(landing_path(&ctx)).into_response();
    if let Ok(v) = HeaderValue::from_str(&state.build_session_cookie(&token)) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&state.clear_oidc_tx_cookie()) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_oidc_config(issuer_url: &str) -> OidcConfig {
        OidcConfig {
            enabled: true,
            issuer_url: issuer_url.into(),
            client_id: "ferrum-test".into(),
            client_secret: None,
            redirect_uri: "https://itsm.example.org/auth/oidc/callback".into(),
            scopes: "openid profile email".into(),
            groups_claim: "groups".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            default_entity_path: None,
            default_role: "requester".into(),
            group_mappings: vec![],
        }
    }

    #[test]
    fn validate_oidc_endpoint_url_blocks_ssrf_and_plaintext() {
        for bad in [
            "http://idp.example.org/auth",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/oauth/token",
            "https://[::ffff:127.0.0.1]/oauth/token",
            "https://metadata.google.internal./computeMetadata/v1/",
            "https://localhost/oauth/authorize",
            "https://user:pass@idp.example.org/auth",
        ] {
            assert!(
                validate_oidc_endpoint_url(bad).is_err(),
                "expected validate_oidc_endpoint_url to reject: {bad}"
            );
        }

        assert_eq!(
            validate_oidc_endpoint_url("https://idp.example.org/auth").unwrap(),
            "https://idp.example.org/auth"
        );
    }

    #[tokio::test]
    async fn http_oidc_client_rejects_private_issuer_and_endpoints_before_network() {
        for bad_issuer in ["https://127.0.0.1:9999", "https://169.254.169.254"] {
            let client = HttpOidcClient::new(test_oidc_config(bad_issuer));
            let err = client
                .authorization_endpoint()
                .await
                .expect_err("private/loopback issuer must be rejected before network");
            assert!(
                err.to_string().contains("SSRF"),
                "expected SSRF error for {bad_issuer}, got: {err}"
            );
        }

        let mut cfg = test_oidc_config("https://idp.example.org");
        cfg.authorization_endpoint = Some("https://idp.example.org/auth".into());
        cfg.token_endpoint = Some("https://10.0.0.5/token".into());
        let client = HttpOidcClient::new(cfg);
        let err = client
            .authorization_endpoint()
            .await
            .expect_err("private token_endpoint override must be rejected");
        assert!(err.to_string().contains("SSRF"));
    }
}
