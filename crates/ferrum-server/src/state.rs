#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use axum::http::HeaderMap;
use chrono::Duration;
use ferrum_core::auth::SessionToken;
use ferrum_core::{AppConfig, AuthorizedContext, InMemoryBus, ModuleRegistry};
use ferrum_db::{Database, UserRepo};
use ferrum_tickets::{SlaPolicy, TicketService};
use tokio::sync::RwLock;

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
}

impl AppState {
    pub fn new(config: AppConfig, db: Database) -> Self {
        let bus = Arc::new(InMemoryBus::new(config.event_bus.capacity));
        let db = Arc::new(db);
        let tickets = TicketService::new(db.clone(), bus.clone(), SlaPolicy::default());
        let modules = Arc::new(config.modules.to_registry());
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
        }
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
