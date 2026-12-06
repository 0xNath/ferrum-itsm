#![forbid(unsafe_code)]

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::auth::{LdapConfig, OidcConfig};
use crate::modules::{ModuleId, ModuleRegistry};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub event_bus: EventBusConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub modules: ModulesConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub secret_guard: SecretGuardConfig,
    #[serde(default)]
    pub mail: MailConfig,
    #[serde(default)]
    pub cmdb: CmdbConfig,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub vault: VaultConfig,
    #[serde(default)]
    pub siem: SiemConfig,
    #[serde(default)]
    pub webhooks: Vec<WebhookTargetConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_cookie_secure")]
    pub cookie_secure: bool,
    /// Tracing output format: `"pretty"` (default) or `"json"` (SIEM/log-aggregator friendly).
    #[serde(default = "default_log_format")]
    pub log_format: String,
    /// Enables gzip/brotli compression for dynamic HTTP responses (defaults to `false` to protect
    /// authenticated HTML/API responses against BREACH; embedded `/static/*` assets are always compressed).
    #[serde(default)]
    pub compression: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            cookie_secure: default_cookie_secure(),
            log_format: default_log_format(),
            compression: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    #[serde(default = "default_database_url")]
    pub url: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_database_url(),
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventBusConfig {
    #[serde(default = "default_bus_backend")]
    pub backend: String,
    #[serde(default = "default_bus_capacity")]
    pub capacity: usize,
    pub url: Option<String>,
    #[serde(default = "default_bus_channel_prefix")]
    pub channel_prefix: String,
    #[serde(default = "default_true")]
    pub tls_required: bool,
}

impl Default for EventBusConfig {
    fn default() -> Self {
        Self {
            backend: default_bus_backend(),
            capacity: default_bus_capacity(),
            url: None,
            channel_prefix: default_bus_channel_prefix(),
            tls_required: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default = "default_session_ttl_hours")]
    pub session_ttl_hours: i64,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    #[serde(default)]
    pub ldap: Option<LdapConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_hours: default_session_ttl_hours(),
            oidc: None,
            ldap: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulesConfig {
    #[serde(default = "default_true")]
    pub tickets: bool,
    #[serde(default = "default_true")]
    pub webhooks: bool,
    #[serde(default)]
    pub cmdb: bool,
    #[serde(default)]
    pub workflows: bool,
    #[serde(default, alias = "kb")]
    pub knowledge_base: bool,
    #[serde(default, alias = "ai")]
    pub sovereign_ai: bool,
    #[serde(default)]
    pub vault: bool,
    #[serde(default)]
    pub siem: bool,
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            tickets: true,
            webhooks: true,
            cmdb: false,
            workflows: false,
            knowledge_base: false,
            sovereign_ai: false,
            vault: false,
            siem: false,
        }
    }
}

impl ModulesConfig {
    pub fn to_registry(&self) -> ModuleRegistry {
        let mut enabled = Vec::new();
        if self.tickets {
            enabled.push(ModuleId::Tickets);
        }
        if self.webhooks {
            enabled.push(ModuleId::Webhooks);
        }
        if self.cmdb {
            enabled.push(ModuleId::Cmdb);
        }
        if self.workflows {
            enabled.push(ModuleId::Workflows);
        }
        if self.knowledge_base {
            enabled.push(ModuleId::KnowledgeBase);
        }
        if self.sovereign_ai {
            enabled.push(ModuleId::SovereignAi);
        }
        if self.vault {
            enabled.push(ModuleId::Vault);
        }
        if self.siem {
            enabled.push(ModuleId::Siem);
        }
        ModuleRegistry::from_enabled(enabled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_session_secret")]
    pub session_secret: String,
    #[serde(default)]
    pub allow_private_webhooks_dev: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            session_secret: default_session_secret(),
            allow_private_webhooks_dev: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookTargetConfig {
    pub name: String,
    pub url: String,
    pub secret: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// "local" (default) or "s3"
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    #[serde(default = "default_storage_path")]
    pub local_path: String,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: usize,
    #[serde(default)]
    pub s3: Option<S3StorageConfig>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: default_storage_backend(),
            local_path: default_storage_path(),
            max_upload_bytes: default_max_upload_bytes(),
            s3: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3StorageConfig {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGuardConfig {
    /// Global default policy: "off" | "warn" | "redact" | "block"
    #[serde(default = "default_secret_guard_policy")]
    pub policy: String,
    /// Optional per-entity policy overrides keyed by entity path (e.g. "/root/corp/fr/" = "block").
    #[serde(default)]
    pub entity_policies: std::collections::HashMap<String, String>,
}

impl Default for SecretGuardConfig {
    fn default() -> Self {
        Self {
            policy: default_secret_guard_policy(),
            entity_policies: std::collections::HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MailConfig {
    #[serde(default)]
    pub smtp: Option<SmtpMailConfig>,
    #[serde(default)]
    pub ingest: Option<MailIngestConfig>,
    #[serde(default)]
    pub imap: Option<ImapMailConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpMailConfig {
    #[serde(default)]
    pub enabled: bool,
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub from: String,
    #[serde(default = "default_mail_domain")]
    pub message_id_domain: String,
    #[serde(default)]
    pub implicit_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailIngestConfig {
    #[serde(default)]
    pub enabled: bool,
    pub secret: String,
    #[serde(default = "default_entity_path")]
    pub default_entity_path: String,
    #[serde(default = "default_ingest_skew")]
    pub max_skew_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapMailConfig {
    #[serde(default)]
    pub enabled: bool,
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default = "default_imap_mailbox")]
    pub mailbox: String,
    #[serde(default = "default_imap_poll")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub require_tls: bool,
    #[serde(default = "default_entity_path")]
    pub default_entity_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdbConfig {
    #[serde(default)]
    pub agent_ingest: Option<CmdbAgentIngestConfig>,
    #[serde(default = "default_cmdb_stale_hours")]
    pub stale_threshold_hours: i64,
    #[serde(default)]
    pub ignored_fields: Vec<String>,
    #[serde(default)]
    pub dynatrace: Option<DynatraceConfig>,
}

impl Default for CmdbConfig {
    fn default() -> Self {
        Self {
            agent_ingest: None,
            stale_threshold_hours: default_cmdb_stale_hours(),
            ignored_fields: Vec::new(),
            dynatrace: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdbAgentIngestConfig {
    #[serde(default)]
    pub enabled: bool,
    pub secret: String,
    #[serde(default = "default_entity_path")]
    pub default_entity_path: String,
    #[serde(default = "default_ingest_skew")]
    pub max_skew_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynatraceConfig {
    #[serde(default)]
    pub enabled: bool,
    pub base_url: String,
    pub api_token: String,
    #[serde(default = "default_entity_path")]
    pub default_entity_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    /// "local_deterministic" (default offline), "ollama", or "openai_compat"
    #[serde(default = "default_ai_provider")]
    pub provider: String,
    /// Optional local OpenAI-compatible endpoint (e.g. "http://127.0.0.1:11434").
    #[serde(default)]
    pub local_endpoint: Option<String>,
    #[serde(default = "default_ai_local_model")]
    pub local_model: String,
    /// Optional external cloud OpenAI-compatible endpoint (must be https:// unless loopback).
    #[serde(default)]
    pub cloud_endpoint: Option<String>,
    #[serde(default)]
    pub cloud_model: Option<String>,
    /// Override via `FERRUM_AI_CLOUD_API_KEY`.
    #[serde(default)]
    pub cloud_api_key: Option<String>,
    /// Default sovereign-only policy for entities without an explicit `ai_entity_policies` row.
    #[serde(default = "default_true")]
    pub default_sovereign_only: bool,
    #[serde(default = "default_ai_cache_max_entries")]
    pub cache_max_entries: usize,
    #[serde(default = "default_ai_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_ai_monthly_budget_usd")]
    pub default_monthly_budget_usd: f64,
    #[serde(default = "default_ai_monthly_token_limit")]
    pub default_monthly_token_limit: i64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: default_ai_provider(),
            local_endpoint: None,
            local_model: default_ai_local_model(),
            cloud_endpoint: None,
            cloud_model: None,
            cloud_api_key: None,
            default_sovereign_only: true,
            cache_max_entries: default_ai_cache_max_entries(),
            cache_ttl_secs: default_ai_cache_ttl_secs(),
            default_monthly_budget_usd: default_ai_monthly_budget_usd(),
            default_monthly_token_limit: default_ai_monthly_token_limit(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Master key material used to derive per-secret XChaCha20-Poly1305 keys via HKDF-SHA256.
    /// Override in production via `FERRUM_VAULT_MASTER_KEY` (>= 32 chars).
    #[serde(default = "default_vault_master_key")]
    pub master_key: String,
    /// Default TTL for ephemeral burn-after-reading secrets in seconds (default 24h).
    #[serde(default = "default_vault_ttl_secs")]
    pub default_ttl_secs: i64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            master_key: default_vault_master_key(),
            default_ttl_secs: default_vault_ttl_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemConfig {
    /// Default audit retention period in days.
    #[serde(default = "default_siem_retention_days")]
    pub retention_days_default: i64,
    /// Security/incident audit retention period in days (NIS2 / ISO 27001 / SOC 2).
    #[serde(default = "default_siem_security_retention_days")]
    pub retention_days_security: i64,
    /// Optional HTTPS SIEM / Dynatrace Grail HTTP collector endpoint.
    #[serde(default)]
    pub sink_url: Option<String>,
    /// Optional bearer/API token for outbound SIEM sink (override via `FERRUM_SIEM_SINK_TOKEN`).
    #[serde(default)]
    pub sink_token: Option<String>,
    /// Optional RFC 5424 Syslog collector address (host:port).
    #[serde(default)]
    pub syslog_addr: Option<String>,
    /// Optional local JSONL export file path.
    #[serde(default)]
    pub jsonl_path: Option<String>,
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            retention_days_default: default_siem_retention_days(),
            retention_days_security: default_siem_security_retention_days(),
            sink_url: None,
            sink_token: None,
            syslog_addr: None,
            jsonl_path: None,
        }
    }
}

impl AppConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut cfg = if let Some(p) = path {
            let content = std::fs::read_to_string(p)?;
            toml::from_str::<AppConfig>(&content)?
        } else {
            AppConfig::default()
        };

        if let Ok(bind) = std::env::var("FERRUM_BIND") {
            cfg.server.bind = bind;
        }
        if let Ok(url) = std::env::var("DATABASE_URL") {
            cfg.database.url = url;
        }
        if let Ok(url) = std::env::var("FERRUM_DATABASE_URL") {
            cfg.database.url = url;
        }
        if let Ok(secret) = std::env::var("FERRUM_SESSION_SECRET") {
            cfg.security.session_secret = secret;
        }
        if let Ok(secure) = std::env::var("FERRUM_COOKIE_SECURE") {
            cfg.server.cookie_secure = matches!(secure.as_str(), "1" | "true" | "yes");
        }
        if let Ok(fmt) = std::env::var("FERRUM_LOG_FORMAT") {
            cfg.server.log_format = fmt;
        }
        if let Ok(comp) = std::env::var("FERRUM_COMPRESSION") {
            cfg.server.compression = matches!(comp.as_str(), "1" | "true" | "yes");
        }
        if let Ok(path) = std::env::var("FERRUM_STORAGE_PATH") {
            cfg.storage.local_path = path;
        }
        if let Ok(secret) = std::env::var("FERRUM_MAIL_INGEST_SECRET")
            && let Some(ingest) = cfg.mail.ingest.as_mut()
        {
            ingest.secret = secret;
        }
        if let Ok(secret) = std::env::var("FERRUM_CMDB_INGEST_SECRET")
            && let Some(ingest) = cfg.cmdb.agent_ingest.as_mut()
        {
            ingest.secret = secret;
        }
        if let Ok(api_key) = std::env::var("FERRUM_AI_CLOUD_API_KEY") {
            cfg.ai.cloud_api_key = Some(api_key);
        }
        if let Ok(url) = std::env::var("FERRUM_EVENT_BUS_URL") {
            cfg.event_bus.url = Some(url);
        }
        if let Ok(master_key) = std::env::var("FERRUM_VAULT_MASTER_KEY") {
            cfg.vault.master_key = master_key;
        }
        if let Ok(token) = std::env::var("FERRUM_SIEM_SINK_TOKEN") {
            cfg.siem.sink_token = Some(token);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(self.server.log_format.as_str(), "pretty" | "json") {
            return Err(ConfigError::Validation(format!(
                "unsupported server.log_format '{}'; expected pretty or json",
                self.server.log_format
            )));
        }
        if self.security.session_secret.len() < 16 {
            return Err(ConfigError::Validation(
                "security.session_secret must be at least 16 characters".into(),
            ));
        }
        if !(self.database.url.starts_with("sqlite:")
            || self.database.url.starts_with("postgres://")
            || self.database.url.starts_with("postgresql://"))
        {
            return Err(ConfigError::Validation(
                "database.url must start with sqlite:, postgres://, or postgresql://".into(),
            ));
        }
        if !matches!(
            self.event_bus.backend.as_str(),
            "memory" | "valkey" | "nats"
        ) {
            return Err(ConfigError::Validation(format!(
                "unsupported event_bus.backend '{}'",
                self.event_bus.backend
            )));
        }
        if self.event_bus.channel_prefix.trim().is_empty()
            || self
                .event_bus
                .channel_prefix
                .chars()
                .any(|c| c.is_whitespace())
        {
            return Err(ConfigError::Validation(
                "event_bus.channel_prefix must be non-empty and contain no whitespace".into(),
            ));
        }
        if matches!(self.event_bus.backend.as_str(), "valkey" | "nats") {
            let raw_url = self.event_bus.url.as_deref().ok_or_else(|| {
                ConfigError::Validation(format!(
                    "event_bus.url is required when event_bus.backend = \"{}\"",
                    self.event_bus.backend
                ))
            })?;
            let parsed = url::Url::parse(raw_url).map_err(|e| {
                ConfigError::Validation(format!("invalid event_bus.url '{raw_url}': {e}"))
            })?;
            let scheme = parsed.scheme();
            let host = parsed.host_str().ok_or_else(|| {
                ConfigError::Validation("event_bus.url must include a host".into())
            })?;
            let is_loopback = matches!(
                host.to_ascii_lowercase().as_str(),
                "127.0.0.1" | "localhost" | "[::1]" | "::1"
            );
            let is_tls = match self.event_bus.backend.as_str() {
                "valkey" => match scheme {
                    "rediss" | "valkeys" => true,
                    "redis" | "valkey" => false,
                    other => {
                        return Err(ConfigError::Validation(format!(
                            "unsupported Valkey URL scheme '{other}'; expected redis://, rediss://, valkey://, or valkeys://"
                        )));
                    }
                },
                "nats" => match scheme {
                    "tls" | "natss" => true,
                    "nats" => false,
                    other => {
                        return Err(ConfigError::Validation(format!(
                            "unsupported NATS URL scheme '{other}'; expected nats:// or tls://"
                        )));
                    }
                },
                _ => false,
            };
            if self.event_bus.tls_required && !is_tls && !is_loopback {
                return Err(ConfigError::Validation(format!(
                    "event_bus.tls_required is true: refusing plaintext {} URL for non-loopback host '{host}'",
                    self.event_bus.backend
                )));
            }
        }
        if let Some(oidc) = &self.auth.oidc {
            oidc.validate()
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        if let Some(ldap) = &self.auth.ldap {
            ldap.validate()
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }

        // Storage validation
        if !matches!(self.storage.backend.as_str(), "local" | "s3") {
            return Err(ConfigError::Validation(format!(
                "unsupported storage.backend '{}'",
                self.storage.backend
            )));
        }
        if self.storage.max_upload_bytes == 0 {
            return Err(ConfigError::Validation(
                "storage.max_upload_bytes must be > 0".into(),
            ));
        }
        if self.storage.backend == "s3" {
            let s3 = self.storage.s3.as_ref().ok_or_else(|| {
                ConfigError::Validation(
                    "storage.s3 section is required when storage.backend = \"s3\"".into(),
                )
            })?;
            if !(s3.endpoint.starts_with("http://") || s3.endpoint.starts_with("https://")) {
                return Err(ConfigError::Validation(
                    "storage.s3.endpoint must start with http:// or https://".into(),
                ));
            }
            if s3.region.trim().is_empty()
                || s3.bucket.trim().is_empty()
                || s3.access_key_id.trim().is_empty()
                || s3.secret_access_key.trim().is_empty()
            {
                return Err(ConfigError::Validation(
                    "storage.s3 region, bucket, access_key_id, and secret_access_key must be set"
                        .into(),
                ));
            }
        }

        // SecretGuard policy validation
        let valid_policy = |p: &str| matches!(p, "off" | "warn" | "redact" | "block");
        if !valid_policy(self.secret_guard.policy.as_str()) {
            return Err(ConfigError::Validation(format!(
                "invalid secret_guard.policy '{}'; expected off|warn|redact|block",
                self.secret_guard.policy
            )));
        }
        for (entity_path, pol) in &self.secret_guard.entity_policies {
            if !valid_policy(pol.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "invalid secret_guard.entity_policies['{entity_path}'] = '{pol}'"
                )));
            }
        }

        // Mail validation
        if let Some(smtp) = &self.mail.smtp
            && smtp.enabled
            && (smtp.host.trim().is_empty() || smtp.port == 0 || !smtp.from.contains('@'))
        {
            return Err(ConfigError::Validation(
                "mail.smtp requires non-empty host, port > 0, and valid from address".into(),
            ));
        }
        if let Some(ingest) = &self.mail.ingest
            && ingest.enabled
            && ingest.secret.len() < 16
        {
            return Err(ConfigError::Validation(
                "mail.ingest.secret must be at least 16 characters".into(),
            ));
        }
        if let Some(imap) = &self.mail.imap
            && imap.enabled
        {
            if !imap.require_tls {
                return Err(ConfigError::Validation(
                    "mail.imap.require_tls must be true (plaintext IMAP is forbidden)".into(),
                ));
            }
            if imap.host.trim().is_empty()
                || imap.port == 0
                || imap.username.trim().is_empty()
                || imap.password.is_empty()
            {
                return Err(ConfigError::Validation(
                    "mail.imap requires non-empty host, port > 0, username, and password".into(),
                ));
            }
        }

        // CMDB validation
        if let Some(ingest) = &self.cmdb.agent_ingest
            && ingest.enabled
            && ingest.secret.len() < 16
        {
            return Err(ConfigError::Validation(
                "cmdb.agent_ingest.secret must be at least 16 characters".into(),
            ));
        }
        if self.cmdb.stale_threshold_hours <= 0 {
            return Err(ConfigError::Validation(
                "cmdb.stale_threshold_hours must be > 0".into(),
            ));
        }
        if let Some(dt) = &self.cmdb.dynatrace
            && dt.enabled
        {
            if !dt.base_url.starts_with("https://") {
                return Err(ConfigError::Validation(
                    "cmdb.dynatrace.base_url must start with https://".into(),
                ));
            }
            if dt.api_token.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "cmdb.dynatrace.api_token must not be empty".into(),
                ));
            }
        }

        // Sovereign AI validation
        if !matches!(
            self.ai.provider.as_str(),
            "local_deterministic" | "ollama" | "openai_compat"
        ) {
            return Err(ConfigError::Validation(format!(
                "unsupported ai.provider '{}'; expected local_deterministic|ollama|openai_compat",
                self.ai.provider
            )));
        }
        if let Some(ep) = &self.ai.local_endpoint
            && !(ep.starts_with("http://") || ep.starts_with("https://"))
        {
            return Err(ConfigError::Validation(
                "ai.local_endpoint must start with http:// or https://".into(),
            ));
        }
        if let Some(ep) = &self.ai.cloud_endpoint {
            let parsed = url::Url::parse(ep).map_err(|e| {
                ConfigError::Validation(format!("invalid ai.cloud_endpoint '{ep}': {e}"))
            })?;
            let host = parsed.host_str().ok_or_else(|| {
                ConfigError::Validation("ai.cloud_endpoint must include a host".into())
            })?;
            if parsed.scheme() != "https" {
                return Err(ConfigError::Validation(
                    "ai.cloud_endpoint must use https://".into(),
                ));
            }
            if crate::ssrf::is_disallowed_host(host) {
                return Err(ConfigError::Validation(format!(
                    "ai.cloud_endpoint host '{host}' is blocked by SSRF guard"
                )));
            }
        }
        if self.ai.default_monthly_budget_usd < 0.0 || self.ai.default_monthly_token_limit <= 0 {
            return Err(ConfigError::Validation(
                "ai.default_monthly_budget_usd must be >= 0 and default_monthly_token_limit > 0"
                    .into(),
            ));
        }
        // Vault validation
        if self.vault.master_key.len() < 32 {
            return Err(ConfigError::Validation(
                "vault.master_key must be at least 32 characters".into(),
            ));
        }
        if self.vault.default_ttl_secs <= 0 {
            return Err(ConfigError::Validation(
                "vault.default_ttl_secs must be > 0".into(),
            ));
        }
        // SIEM validation
        if self.siem.retention_days_default <= 0 || self.siem.retention_days_security <= 0 {
            return Err(ConfigError::Validation(
                "siem retention_days_default and retention_days_security must be > 0".into(),
            ));
        }
        if let Some(url) = &self.siem.sink_url
            && !url.starts_with("https://")
        {
            return Err(ConfigError::Validation(
                "siem.sink_url must start with https://".into(),
            ));
        }
        Ok(())
    }

    /// Return non-fatal production security warnings (insecure defaults, disabled
    /// TLS/SSRF guards, or placeholder secrets). Used by `--check --strict` and
    /// server startup logging.
    pub fn security_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();

        if looks_like_dev_secret(&self.security.session_secret) {
            warnings.push(
                "security.session_secret uses a default or placeholder value; set a unique >= 32-char secret via FERRUM_SESSION_SECRET"
                    .into(),
            );
        }

        if self.modules.vault && looks_like_dev_secret(&self.vault.master_key) {
            warnings.push(
                "vault.master_key uses a default or placeholder value while modules.vault is enabled; set a unique >= 32-char key via FERRUM_VAULT_MASTER_KEY"
                    .into(),
            );
        }

        if !self.server.cookie_secure && !is_loopback_bind(&self.server.bind) {
            warnings.push(format!(
                "server.cookie_secure is false while server.bind ('{}') is non-loopback; enable cookie_secure = true behind TLS",
                self.server.bind
            ));
        }

        if self.security.allow_private_webhooks_dev {
            warnings.push(
                "security.allow_private_webhooks_dev is true; disable in production to enforce webhook SSRF protection"
                    .into(),
            );
        }

        if self.event_bus.backend != "memory" && !self.event_bus.tls_required {
            warnings.push(format!(
                "event_bus.tls_required is false for '{}' event bus backend; enable TLS in production",
                self.event_bus.backend
            ));
        }

        warnings
    }
}

fn looks_like_dev_secret(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("dev-")
        || lower.starts_with("ferrum-dev-")
        || lower.contains("change-this")
        || lower.contains("changeme")
        || lower.contains("change-me")
        || lower.contains("change-in-production")
}

fn is_loopback_bind(bind: &str) -> bool {
    let trimmed = bind.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, _)) => ipv6,
            None => trimmed,
        }
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_cookie_secure() -> bool {
    false
}

fn default_log_format() -> String {
    "pretty".to_string()
}

fn default_database_url() -> String {
    "sqlite://ferrum-itsm.db?mode=rwc".to_string()
}

fn default_max_connections() -> u32 {
    10
}

fn default_bus_backend() -> String {
    "memory".to_string()
}

fn default_bus_capacity() -> usize {
    512
}

fn default_bus_channel_prefix() -> String {
    "ferrum.events".to_string()
}

fn default_vault_master_key() -> String {
    "ferrum-dev-vault-master-key-change-in-production-32b".to_string()
}

fn default_vault_ttl_secs() -> i64 {
    86_400
}

fn default_siem_retention_days() -> i64 {
    365
}

fn default_siem_security_retention_days() -> i64 {
    1_095
}

fn default_session_ttl_hours() -> i64 {
    12
}

fn default_true() -> bool {
    true
}

fn default_session_secret() -> String {
    "ferrum-dev-change-me-in-production-32bytes".to_string()
}

fn default_max_retries() -> u32 {
    3
}

fn default_storage_backend() -> String {
    "local".to_string()
}

fn default_storage_path() -> String {
    "./data/blobs".to_string()
}

fn default_max_upload_bytes() -> usize {
    10 * 1024 * 1024
}

fn default_secret_guard_policy() -> String {
    "redact".to_string()
}

fn default_smtp_port() -> u16 {
    587
}

fn default_mail_domain() -> String {
    "ferrum.local".to_string()
}

fn default_entity_path() -> String {
    "/root/".to_string()
}

fn default_ingest_skew() -> i64 {
    300
}

fn default_imap_port() -> u16 {
    993
}

fn default_imap_mailbox() -> String {
    "INBOX".to_string()
}

fn default_imap_poll() -> u64 {
    60
}

fn default_cmdb_stale_hours() -> i64 {
    72
}

fn default_ai_provider() -> String {
    "local_deterministic".to_string()
}

fn default_ai_local_model() -> String {
    "llama3.2:3b".to_string()
}

fn default_ai_cache_max_entries() -> usize {
    512
}

fn default_ai_cache_ttl_secs() -> u64 {
    300
}

fn default_ai_monthly_budget_usd() -> f64 {
    50.0
}

fn default_ai_monthly_token_limit() -> i64 {
    1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_bus_tls_required_rejects_non_loopback_plaintext() {
        let mut cfg = AppConfig::default();
        cfg.event_bus.backend = "valkey".into();
        cfg.event_bus.url = Some("valkey://valkey.prod.internal:6379".into());
        cfg.event_bus.tls_required = true;
        assert!(cfg.validate().is_err());

        cfg.event_bus.url = Some("valkeys://valkey.prod.internal:6379".into());
        assert!(cfg.validate().is_ok());

        cfg.event_bus.url = Some("redis://127.0.0.1:6379".into());
        assert!(cfg.validate().is_ok());

        cfg.event_bus.backend = "nats".into();
        cfg.event_bus.url = Some("nats://nats.prod.internal:4222".into());
        assert!(cfg.validate().is_err());

        cfg.event_bus.url = Some("tls://nats.prod.internal:4222".into());
        assert!(cfg.validate().is_ok());

        cfg.event_bus.url = Some("nats://127.0.0.1:4222".into());
        assert!(cfg.validate().is_ok());
    }

    fn hardened_prod_config() -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.server.bind = "0.0.0.0:8080".into();
        cfg.server.cookie_secure = true;
        cfg.security.session_secret = "9f3a7b2c4d8e1f0a6b5c4d3e2f1a0b9c8d7e6f5a".into();
        cfg.security.allow_private_webhooks_dev = false;
        cfg.modules.vault = true;
        cfg.vault.master_key = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d".into();
        cfg.event_bus.backend = "valkey".into();
        cfg.event_bus.url = Some("valkeys://valkey.prod.internal:6379".into());
        cfg.event_bus.tls_required = true;
        cfg
    }

    #[test]
    fn hardened_production_config_has_zero_security_warnings() {
        let cfg = hardened_prod_config();
        assert!(cfg.validate().is_ok());
        assert!(
            cfg.security_warnings().is_empty(),
            "unexpected warnings: {:?}",
            cfg.security_warnings()
        );
    }

    #[test]
    fn security_warnings_detect_dev_session_secret() {
        for bad in [
            "dev-session-secret-0123456789abcdef",
            "change-this-to-a-long-random-secret",
            "please-ChangeMe-in-production-123456",
            "ferrum-dev-change-me-in-production-32bytes",
        ] {
            let mut cfg = hardened_prod_config();
            cfg.security.session_secret = bad.into();
            let warnings = cfg.security_warnings();
            assert_eq!(warnings.len(), 1, "expected 1 warning for '{bad}'");
            assert!(warnings[0].contains("security.session_secret"));
        }
    }

    #[test]
    fn security_warnings_detect_dev_vault_master_key_only_when_vault_enabled() {
        let mut cfg = hardened_prod_config();
        cfg.modules.vault = true;
        cfg.vault.master_key = "dev-vault-key-0123456789abcdef0123456789".into();
        let warnings = cfg.security_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("vault.master_key"));

        cfg.vault.master_key = "change-this-vault-master-key-0123456789".into();
        assert_eq!(cfg.security_warnings().len(), 1);

        cfg.vault.master_key = "super-ChangeMe-vault-key-0123456789abcd".into();
        assert_eq!(cfg.security_warnings().len(), 1);

        cfg.modules.vault = false;
        assert!(cfg.security_warnings().is_empty());
    }

    #[test]
    fn security_warnings_detect_insecure_cookie_on_non_loopback_bind() {
        for non_loopback in ["0.0.0.0:8080", "[::]:8080", "192.168.1.50:8080"] {
            let mut cfg = hardened_prod_config();
            cfg.server.bind = non_loopback.into();
            cfg.server.cookie_secure = false;
            let warnings = cfg.security_warnings();
            assert_eq!(
                warnings.len(),
                1,
                "expected cookie_secure warning for bind '{non_loopback}'"
            );
            assert!(warnings[0].contains("server.cookie_secure"));
        }

        for loopback in ["127.0.0.1:8080", "localhost:8080", "[::1]:8080"] {
            let mut cfg = hardened_prod_config();
            cfg.server.bind = loopback.into();
            cfg.server.cookie_secure = false;
            assert!(
                cfg.security_warnings().is_empty(),
                "expected no cookie_secure warning for loopback bind '{loopback}'"
            );
        }
    }

    #[test]
    fn security_warnings_detect_private_webhooks_dev_flag() {
        let mut cfg = hardened_prod_config();
        cfg.security.allow_private_webhooks_dev = true;
        let warnings = cfg.security_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("security.allow_private_webhooks_dev"));
    }

    #[test]
    fn security_warnings_detect_disabled_event_bus_tls_for_ha_backends() {
        let mut cfg = hardened_prod_config();
        cfg.event_bus.backend = "nats".into();
        cfg.event_bus.url = Some("nats://nats.prod.internal:4222".into());
        cfg.event_bus.tls_required = false;
        let warnings = cfg.security_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("event_bus.tls_required"));

        // Memory backend does not use network TLS.
        cfg.event_bus.backend = "memory".into();
        cfg.event_bus.url = None;
        assert!(cfg.security_warnings().is_empty());
    }

    #[test]
    fn server_log_format_validation_and_breach_safe_compression_default() {
        let mut cfg = AppConfig::default();
        assert_eq!(cfg.server.log_format, "pretty");
        assert!(!cfg.server.compression);
        assert!(cfg.validate().is_ok());

        cfg.server.log_format = "json".into();
        assert!(cfg.validate().is_ok());

        cfg.server.log_format = "xml".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn ai_cloud_endpoint_validation_blocks_prefix_spoofing_and_ssrf() {
        for bad in [
            "http://api.openai.com",
            "http://localhost.attacker.example",
            "http://127.0.0.1.attacker.example",
            "http://127.0.0.1:8080",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/v1",
            "https://localhost./v1",
            "https://metadata.google.internal./v1",
            "https://[::ffff:127.0.0.1]/v1",
            "https://[64:ff9b::169.254.169.254]/v1",
        ] {
            let mut cfg = AppConfig::default();
            cfg.ai.cloud_endpoint = Some(bad.into());
            assert!(
                cfg.validate().is_err(),
                "ai.cloud_endpoint must reject SSRF / insecure URL '{bad}'"
            );
        }

        let mut ok_cfg = AppConfig::default();
        ok_cfg.ai.cloud_endpoint = Some("https://api.openai.com".into());
        assert!(ok_cfg.validate().is_ok());
    }
}
