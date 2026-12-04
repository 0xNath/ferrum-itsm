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
    pub webhooks: Vec<WebhookTargetConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_cookie_secure")]
    pub cookie_secure: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            cookie_secure: default_cookie_secure(),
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
}

impl Default for EventBusConfig {
    fn default() -> Self {
        Self {
            backend: default_bus_backend(),
            capacity: default_bus_capacity(),
            url: None,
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
    #[serde(default)]
    pub knowledge_base: bool,
    #[serde(default)]
    pub sovereign_ai: bool,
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

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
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
        if let Some(oidc) = &self.auth.oidc {
            oidc.validate()
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        if let Some(ldap) = &self.auth.ldap {
            ldap.validate()
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        Ok(())
    }
}

fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_cookie_secure() -> bool {
    false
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
