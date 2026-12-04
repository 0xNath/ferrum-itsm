#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use axum::http::HeaderMap;
use chrono::Duration;
use ferrum_core::auth::SessionToken;
use ferrum_core::oidc::{OIDC_TX_COOKIE_NAME, OIDC_TX_TTL_SECS};
use ferrum_core::{
    AppConfig, AuthorizedContext, InMemoryBus, ModuleRegistry, OidcConfig, Permission,
};
use ferrum_db::{Database, UserRepo};
use ferrum_tickets::{SlaPolicy, TicketService};
use tokio::sync::RwLock;

use crate::oidc::{HttpOidcClient, OidcClient};

pub const SESSION_COOKIE_NAME: &str = "ferrum_session";

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: Arc<Database>,
    pub bus: Arc<InMemoryBus>,
    pub tickets: TicketService<Database, InMemoryBus>,
    pub modules: Arc<ModuleRegistry>,
    pub draining: Arc<AtomicBool>,
    pub http_requests_total: Arc<AtomicU64>,
    pub ws_connections_active: Arc<AtomicU64>,
    pub presence: Arc<RwLock<HashMap<String, BTreeSet<String>>>>,
    /// Present when `[auth.oidc]` is enabled; swappable for a mock in tests.
    pub oidc: Option<Arc<dyn OidcClient>>,
}

/// Technicians and administrators land on the console, everybody else on the portal.
pub fn is_technician(ctx: &AuthorizedContext) -> bool {
    [
        Permission::TicketAssign,
        Permission::TicketReadPrivate,
        Permission::EntityAdmin,
        Permission::AuditRead,
    ]
    .into_iter()
    .any(|p| ctx.can_anywhere(p))
}

pub fn landing_path(ctx: &AuthorizedContext) -> &'static str {
    if is_technician(ctx) {
        "/tickets"
    } else {
        "/portal"
    }
}

impl AppState {
    pub fn new(config: AppConfig, db: Database) -> Self {
        let bus = Arc::new(InMemoryBus::new(config.event_bus.capacity));
        let db = Arc::new(db);
        let tickets = TicketService::new(db.clone(), bus.clone(), SlaPolicy::default());
        let modules = Arc::new(config.modules.to_registry());
        let oidc: Option<Arc<dyn OidcClient>> = match &config.auth.oidc {
            Some(cfg) if cfg.enabled => Some(Arc::new(HttpOidcClient::new(cfg.clone()))),
            _ => None,
        };
        Self {
            config: Arc::new(config),
            db,
            bus,
            tickets,
            modules,
            draining: Arc::new(AtomicBool::new(false)),
            http_requests_total: Arc::new(AtomicU64::new(0)),
            ws_connections_active: Arc::new(AtomicU64::new(0)),
            presence: Arc::new(RwLock::new(HashMap::new())),
            oidc,
        }
    }

    /// Replaces the OIDC client (used by tests to avoid any network access).
    pub fn with_oidc_client(mut self, client: Arc<dyn OidcClient>) -> Self {
        self.oidc = Some(client);
        self
    }

    /// The enabled OIDC configuration, if any.
    pub fn oidc_config(&self) -> Option<&OidcConfig> {
        self.config.auth.oidc.as_ref().filter(|c| c.enabled)
    }

    pub fn oidc_enabled(&self) -> bool {
        self.oidc.is_some() && self.oidc_config().is_some()
    }

    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::SeqCst);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub fn sign_session(&self, user_id: uuid::Uuid) -> Result<String, ferrum_core::AuthError> {
        let ttl = Duration::hours(self.config.auth.session_ttl_hours.max(1));
        SessionToken::sign(user_id, ttl, self.config.security.session_secret.as_bytes())
    }

    pub fn build_session_cookie(&self, token: &str) -> String {
        let secure = if self.config.server.cookie_secure {
            "; Secure"
        } else {
            ""
        };
        format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/{secure}")
    }

    fn cookie_attrs(&self) -> &'static str {
        if self.config.server.cookie_secure {
            "; Secure"
        } else {
            ""
        }
    }

    /// Transient cookie carrying the signed OIDC transaction (5 minutes).
    pub fn build_oidc_tx_cookie(&self, value: &str) -> String {
        format!(
            "{OIDC_TX_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/auth/oidc; Max-Age={OIDC_TX_TTL_SECS}{}",
            self.cookie_attrs()
        )
    }

    pub fn clear_oidc_tx_cookie(&self) -> String {
        format!(
            "{OIDC_TX_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/auth/oidc; Max-Age=0{}",
            self.cookie_attrs()
        )
    }

    pub async fn authenticate_headers(&self, headers: &HeaderMap) -> Option<AuthorizedContext> {
        let cookie_header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
        let token = cookie_header.split(';').find_map(|part| {
            let trimmed = part.trim();
            trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        })?;

        let verified =
            SessionToken::verify(token, self.config.security.session_secret.as_bytes()).ok()?;
        let user = self.db.get_user_by_id(verified.user_id).await.ok()??;
        if !user.active {
            return None;
        }
        let assignments = self.db.list_role_assignments(user.id).await.ok()?;
        Some(AuthorizedContext::new(
            user.id,
            user.username,
            user.display_name,
            assignments,
        ))
    }
}
