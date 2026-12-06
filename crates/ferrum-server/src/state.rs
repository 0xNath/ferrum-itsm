#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use axum::http::HeaderMap;
use chrono::Duration;
use ferrum_ai::AiService;
use ferrum_blobs::{
    BlobStore, LocalFsBlobStore, S3BlobStore, S3Config, SecretGuard, SecretGuardPolicy,
};
use ferrum_cmdb::CmdbService;
use ferrum_core::auth::SessionToken;
use ferrum_core::oidc::{OIDC_TX_COOKIE_NAME, OIDC_TX_TTL_SECS};
use ferrum_core::{
    AppConfig, AuthorizedContext, DynamicEventBus, ModuleRegistry, OidcConfig, Permission,
};
use ferrum_db::{Database, UserRepo};
use ferrum_kb::KbService;
use ferrum_mail::{
    MailSender, OutboundEmail, SmtpConfig, SmtpSender, format_followup_message_id,
    format_ticket_message_id, format_ticket_subject,
};
use ferrum_siem::{RetentionPolicy, SiemService};
use ferrum_tickets::{Followup, SlaPolicy, Ticket, TicketService};
use ferrum_vault::VaultService;
use ferrum_workflows::WorkflowService;
use tokio::sync::{RwLock, watch};
use tracing::warn;

use crate::oidc::{HttpOidcClient, OidcClient};

pub const SESSION_COOKIE_NAME: &str = "ferrum_session";
pub const LOGIN_RATE_LIMIT_MAX_ATTEMPTS: usize = 10;
pub const IP_LOGIN_RATE_LIMIT_MAX_ATTEMPTS: usize = 30;
pub const LOGIN_RATE_LIMIT_WINDOW_SECS: u64 = 300;
const LOGIN_RATE_LIMIT_MAX_KEYS: usize = 4096;

/// Lightweight in-memory sliding-window brute-force limiter keyed by normalized string
/// (lowercased username or peer IP address).
#[derive(Debug)]
pub struct LoginRateLimiter {
    attempts: Mutex<HashMap<String, VecDeque<Instant>>>,
    max_failures: usize,
    window: StdDuration,
    max_keys: usize,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self::with_limits(
            LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
            StdDuration::from_secs(LOGIN_RATE_LIMIT_WINDOW_SECS),
            LOGIN_RATE_LIMIT_MAX_KEYS,
        )
    }

    pub fn with_limits(max_failures: usize, window: StdDuration, max_keys: usize) -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
            max_failures: max_failures.max(1),
            window,
            max_keys: max_keys.max(1),
        }
    }

    fn normalize(key: &str) -> String {
        key.trim().to_ascii_lowercase()
    }

    fn prune(queue: &mut VecDeque<Instant>, now: Instant, window: StdDuration) {
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns `Ok(())` if login may proceed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check(&self, username: &str) -> Result<(), u64> {
        let key = Self::normalize(username);
        let now = Instant::now();
        let mut map = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(queue) = map.get_mut(&key) {
            Self::prune(queue, now, self.window);
            if queue.len() >= self.max_failures {
                let oldest = queue.front().copied().unwrap_or(now);
                let elapsed = now.saturating_duration_since(oldest);
                let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
                return Err(remaining);
            }
            if queue.is_empty() {
                map.remove(&key);
            }
        }
        Ok(())
    }

    /// Records a failed login attempt for `username`, evicting expired/oldest keys above the cap.
    pub fn record_failure(&self, username: &str) {
        let key = Self::normalize(username);
        let now = Instant::now();
        let mut map = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) && map.len() >= self.max_keys {
            map.retain(|_, q| {
                Self::prune(q, now, self.window);
                !q.is_empty()
            });
            if map.len() >= self.max_keys
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        let queue = map.entry(key).or_default();
        Self::prune(queue, now, self.window);
        queue.push_back(now);
    }

    /// Clears tracked failures for `username` upon successful authentication.
    pub fn clear(&self, username: &str) {
        let key = Self::normalize(username);
        let mut map = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&key);
    }
}

const HTTP_LATENCY_BUCKETS_MICROS: [u64; 10] = [
    5_000,     // 0.005s
    10_000,    // 0.01s
    25_000,    // 0.025s
    50_000,    // 0.05s
    100_000,   // 0.1s
    250_000,   // 0.25s
    500_000,   // 0.5s
    1_000_000, // 1.0s
    2_500_000, // 2.5s
    5_000_000, // 5.0s
];
const HTTP_LATENCY_BUCKET_LABELS: [&str; 10] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0", "2.5", "5.0",
];

/// Lock-free Prometheus histogram for HTTP request latency in seconds.
#[derive(Debug, Default)]
pub struct HttpLatencyHistogram {
    buckets: [AtomicU64; 10],
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl HttpLatencyHistogram {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, duration: StdDuration) {
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        for (i, &bound) in HTTP_LATENCY_BUCKETS_MICROS.iter().enumerate() {
            if micros <= bound {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::from(
            "# HELP ferrum_http_request_duration_seconds HTTP request latency in seconds.\n\
             # TYPE ferrum_http_request_duration_seconds histogram\n",
        );
        let total = self.count.load(Ordering::Relaxed);
        let mut prev = 0u64;
        for (i, label) in HTTP_LATENCY_BUCKET_LABELS.iter().enumerate() {
            let c = self.buckets[i].load(Ordering::Relaxed).max(prev).min(total);
            prev = c;
            out.push_str(&format!(
                "ferrum_http_request_duration_seconds_bucket{{le=\"{label}\"}} {c}\n"
            ));
        }
        out.push_str(&format!(
            "ferrum_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {total}\n"
        ));
        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        out.push_str(&format!(
            "ferrum_http_request_duration_seconds_sum {sum_secs:.6}\n\
             ferrum_http_request_duration_seconds_count {total}\n"
        ));
        out
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: Arc<Database>,
    pub bus: Arc<DynamicEventBus>,
    pub tickets: TicketService<Database, DynamicEventBus>,
    pub cmdb: CmdbService<Database, DynamicEventBus>,
    pub workflows: WorkflowService<Database, DynamicEventBus>,
    pub kb: KbService<Database>,
    pub ai: AiService<Database>,
    pub vault: VaultService<Database, DynamicEventBus>,
    pub siem: SiemService<Database, DynamicEventBus>,
    pub modules: Arc<ModuleRegistry>,
    pub blobs: Arc<dyn BlobStore>,
    pub mail_sender: Option<Arc<dyn MailSender>>,
    pub draining: Arc<AtomicBool>,
    pub drain_tx: tokio::sync::watch::Sender<bool>,
    pub http_requests_total: Arc<AtomicU64>,
    pub http_responses_5xx_total: Arc<AtomicU64>,
    pub http_latency: Arc<HttpLatencyHistogram>,
    pub ws_connections_active: Arc<AtomicU64>,
    pub mail_auto_replies_ignored: Arc<AtomicU64>,
    pub secret_guard_redactions_total: Arc<AtomicU64>,
    pub auth_login_success_total: Arc<AtomicU64>,
    pub auth_login_failures_total: Arc<AtomicU64>,
    pub auth_rate_limited_total: Arc<AtomicU64>,
    pub presence: Arc<RwLock<HashMap<String, BTreeMap<String, usize>>>>,
    pub login_limiter: Arc<LoginRateLimiter>,
    pub ip_login_limiter: Arc<LoginRateLimiter>,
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
        let bus = Arc::new(
            DynamicEventBus::from_config(&config.event_bus).unwrap_or_else(|err| {
                warn!(error = %err, "Failed to initialize configured EventBus; falling back to InMemoryBus");
                DynamicEventBus::in_memory(config.event_bus.capacity)
            }),
        );
        let db = Arc::new(db);
        let tickets = TicketService::new(db.clone(), bus.clone(), SlaPolicy::default());
        let cmdb = CmdbService::new(db.clone(), bus.clone());
        let workflows = WorkflowService::new(db.clone(), bus.clone());
        let kb = KbService::new(db.clone());
        let ai = AiService::from_config(db.clone(), config.ai.clone());
        let vault = VaultService::new(
            db.clone(),
            bus.clone(),
            config.vault.master_key.as_bytes(),
            config.vault.default_ttl_secs,
        );
        let siem = SiemService::new(
            db.clone(),
            bus.clone(),
            RetentionPolicy {
                default_days: config.siem.retention_days_default,
                security_days: config.siem.retention_days_security,
            },
        );
        let modules = Arc::new(config.modules.to_registry());
        let oidc: Option<Arc<dyn OidcClient>> = match &config.auth.oidc {
            Some(cfg) if cfg.enabled => Some(Arc::new(HttpOidcClient::new(cfg.clone()))),
            _ => None,
        };

        let blobs: Arc<dyn BlobStore> = if config.storage.backend == "s3" {
            if let Some(s3) = &config.storage.s3 {
                let s3_cfg = S3Config {
                    endpoint: s3.endpoint.clone(),
                    region: s3.region.clone(),
                    bucket: s3.bucket.clone(),
                    access_key_id: s3.access_key_id.clone(),
                    secret_access_key: s3.secret_access_key.clone(),
                    prefix: s3.prefix.clone(),
                    max_size_bytes: config.storage.max_upload_bytes,
                };
                match S3BlobStore::new(s3_cfg) {
                    Ok(store) => Arc::new(store),
                    Err(err) => {
                        warn!(error = %err, "Failed to initialize S3BlobStore; falling back to local FS");
                        Arc::new(LocalFsBlobStore::new(
                            &config.storage.local_path,
                            config.storage.max_upload_bytes,
                        ))
                    }
                }
            } else {
                Arc::new(LocalFsBlobStore::new(
                    &config.storage.local_path,
                    config.storage.max_upload_bytes,
                ))
            }
        } else {
            Arc::new(LocalFsBlobStore::new(
                &config.storage.local_path,
                config.storage.max_upload_bytes,
            ))
        };

        let mail_sender: Option<Arc<dyn MailSender>> = match &config.mail.smtp {
            Some(smtp) if smtp.enabled => {
                let cfg = SmtpConfig {
                    enabled: smtp.enabled,
                    host: smtp.host.clone(),
                    port: smtp.port,
                    username: smtp.username.clone(),
                    password: smtp.password.clone(),
                    from: smtp.from.clone(),
                    message_id_domain: smtp.message_id_domain.clone(),
                    implicit_tls: smtp.implicit_tls,
                };
                match SmtpSender::new(&cfg) {
                    Ok(sender) => Some(Arc::new(sender)),
                    Err(err) => {
                        warn!(error = %err, "Failed to initialize SmtpSender");
                        None
                    }
                }
            }
            _ => None,
        };

        let (drain_tx, _drain_rx) = tokio::sync::watch::channel(false);

        Self {
            config: Arc::new(config),
            db,
            bus,
            tickets,
            cmdb,
            workflows,
            kb,
            ai,
            vault,
            siem,
            modules,
            blobs,
            mail_sender,
            draining: Arc::new(AtomicBool::new(false)),
            drain_tx,
            http_requests_total: Arc::new(AtomicU64::new(0)),
            http_responses_5xx_total: Arc::new(AtomicU64::new(0)),
            http_latency: Arc::new(HttpLatencyHistogram::new()),
            ws_connections_active: Arc::new(AtomicU64::new(0)),
            mail_auto_replies_ignored: Arc::new(AtomicU64::new(0)),
            secret_guard_redactions_total: Arc::new(AtomicU64::new(0)),
            auth_login_success_total: Arc::new(AtomicU64::new(0)),
            auth_login_failures_total: Arc::new(AtomicU64::new(0)),
            auth_rate_limited_total: Arc::new(AtomicU64::new(0)),
            presence: Arc::new(RwLock::new(HashMap::new())),
            login_limiter: Arc::new(LoginRateLimiter::new()),
            ip_login_limiter: Arc::new(LoginRateLimiter::with_limits(
                IP_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
                StdDuration::from_secs(LOGIN_RATE_LIMIT_WINDOW_SECS),
                LOGIN_RATE_LIMIT_MAX_KEYS,
            )),
            oidc,
        }
    }

    /// Replaces the OIDC client (used by tests to avoid any network access).
    pub fn with_oidc_client(mut self, client: Arc<dyn OidcClient>) -> Self {
        self.oidc = Some(client);
        self
    }

    /// Replaces the BlobStore (used by tests with tempdir or custom adapters).
    pub fn with_blob_store(mut self, store: Arc<dyn BlobStore>) -> Self {
        self.blobs = store;
        self
    }

    /// Replaces the outbound MailSender (used by tests with `MockMailSender`).
    pub fn with_mail_sender(mut self, sender: Arc<dyn MailSender>) -> Self {
        self.mail_sender = Some(sender);
        self
    }

    /// Resolves the `SecretGuard` policy for a given entity path (longest prefix override,
    /// falling back to the global `[secret_guard].policy`).
    pub fn secret_guard_for_entity(&self, entity_path: &str) -> SecretGuard {
        let mut best: Option<(&str, &str)> = None;
        for (path, pol) in &self.config.secret_guard.entity_policies {
            if entity_path.starts_with(path.as_str())
                && best.is_none_or(|(b, _)| path.len() > b.len())
            {
                best = Some((path.as_str(), pol.as_str()));
            }
        }
        let policy_str = best
            .map(|(_, p)| p)
            .unwrap_or(&self.config.secret_guard.policy);
        let policy = SecretGuardPolicy::parse(policy_str).unwrap_or(SecretGuardPolicy::Redact);
        SecretGuard::new(policy)
    }

    /// Scans `text` with `SecretGuard` for `entity_path`.
    /// Returns `Err(reason)` if policy is `block` and secrets were detected.
    pub fn scan_text(&self, entity_path: &str, text: &str) -> Result<(String, usize), String> {
        let guard = self.secret_guard_for_entity(entity_path);
        let outcome = guard.scan(text);
        if outcome.blocked {
            return Err(format!(
                "content blocked by SecretGuard ({} sensitive item(s) detected)",
                outcome.findings.len()
            ));
        }
        let redacted = outcome.redacted_count();
        if redacted > 0 {
            self.secret_guard_redactions_total
                .fetch_add(redacted as u64, Ordering::Relaxed);
        }
        Ok((outcome.output, redacted))
    }

    fn mail_domain(&self) -> &str {
        self.config
            .mail
            .smtp
            .as_ref()
            .map(|s| s.message_id_domain.as_str())
            .filter(|d| !d.is_empty())
            .unwrap_or("ferrum.local")
    }

    /// Sends an outbound email notification when a ticket is created (if SMTP is configured).
    pub async fn notify_ticket_created(&self, ticket: &Ticket) {
        let Some(sender) = &self.mail_sender else {
            return;
        };
        let Ok(Some(requester)) = self.db.get_user_by_id(ticket.requester_id).await else {
            return;
        };
        if !requester.email.contains('@') {
            return;
        }
        let domain = self.mail_domain();
        let raw_body = format!(
            "Ticket #{} has been created.\n\nTitle: {}\nPriority: {}\nStatus: {}\n\n{}\n",
            ticket.number, ticket.title, ticket.priority, ticket.status, ticket.description
        );
        let body = match self.scan_text(ticket.entity_path.as_str(), &raw_body) {
            Ok((clean, _)) => clean,
            Err(_) => return,
        };
        let email = OutboundEmail {
            to: requester.email,
            subject: format_ticket_subject(ticket.number, &ticket.title),
            body,
            message_id: format_ticket_message_id(ticket.id, domain),
            in_reply_to: None,
            references: Vec::new(),
        };
        if let Err(err) = sender.send(&email).await {
            warn!(ticket_id = %ticket.id, error = %err, "Failed to send ticket creation email");
        }
    }

    /// Sends an outbound email notification for a PUBLIC followup.
    /// Private technician notes are NEVER emailed to requesters.
    pub async fn notify_public_followup(&self, ticket: &Ticket, followup: &Followup) {
        if followup.is_private {
            return;
        }
        let Some(sender) = &self.mail_sender else {
            return;
        };
        let Ok(Some(requester)) = self.db.get_user_by_id(ticket.requester_id).await else {
            return;
        };
        if !requester.email.contains('@') {
            return;
        }
        let domain = self.mail_domain();
        let root_msg_id = format_ticket_message_id(ticket.id, domain);
        let raw_body = format!(
            "New reply on ticket #{} from {}:\n\n{}\n",
            ticket.number, followup.author_name, followup.body
        );
        let body = match self.scan_text(ticket.entity_path.as_str(), &raw_body) {
            Ok((clean, _)) => clean,
            Err(_) => return,
        };
        let email = OutboundEmail {
            to: requester.email,
            subject: format!(
                "Re: {}",
                format_ticket_subject(ticket.number, &ticket.title)
            ),
            body,
            message_id: format_followup_message_id(ticket.id, followup.id, domain),
            in_reply_to: Some(root_msg_id.clone()),
            references: vec![root_msg_id],
        };
        if let Err(err) = sender.send(&email).await {
            warn!(ticket_id = %ticket.id, error = %err, "Failed to send followup email");
        }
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
        let _ = self.drain_tx.send(draining);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub fn subscribe_drain(&self) -> watch::Receiver<bool> {
        self.drain_tx.subscribe()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.drain_tx.subscribe()
    }

    pub fn sign_session(&self, user_id: uuid::Uuid) -> Result<String, ferrum_core::AuthError> {
        let ttl = Duration::hours(self.config.auth.session_ttl_hours.max(1));
        SessionToken::sign(user_id, ttl, self.config.security.session_secret.as_bytes())
    }

    pub fn build_session_cookie(&self, token: &str) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/{}",
            self.cookie_attrs()
        )
    }

    pub fn clear_session_cookie(&self) -> String {
        format!(
            "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
            self.cookie_attrs()
        )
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

/// Precomputed RBAC visibility flags for the shared `base.html` navigation bar.
#[derive(Debug, Clone, Copy, Default)]
pub struct NavCaps {
    pub can_console: bool,
    pub can_cmdb: bool,
    pub can_workflows: bool,
    pub can_projects: bool,
    pub show_ops: bool,
    pub can_vault: bool,
    pub can_siem: bool,
    pub can_finops: bool,
    pub show_security: bool,
    pub can_entity_admin: bool,
    pub can_audit: bool,
    pub show_admin: bool,
}

impl NavCaps {
    pub fn from_ctx(ctx: &AuthorizedContext) -> Self {
        let can_console = is_technician(ctx);
        let can_cmdb = ctx.can_anywhere(Permission::CmdbRead);
        let can_workflows = ctx.can_anywhere(Permission::WorkflowRead)
            || ctx.can_anywhere(Permission::WorkflowManage)
            || ctx.can_anywhere(Permission::ChangeApprove);
        let can_projects = ctx.can_anywhere(Permission::WorkflowRead)
            || ctx.can_anywhere(Permission::WorkflowManage)
            || ctx.can_anywhere(Permission::ProjectManage);
        let show_ops = can_cmdb || can_workflows || can_projects;

        let can_vault = ctx.can_anywhere(Permission::VaultRead)
            || ctx.can_anywhere(Permission::VaultWrite)
            || ctx.can_anywhere(Permission::VaultApprove);
        let can_siem =
            ctx.can_anywhere(Permission::SiemRead) || ctx.can_anywhere(Permission::SiemManage);
        let can_finops = ctx.can_anywhere(Permission::AiFinopsRead);
        let show_security = can_vault || can_siem || can_finops;

        let can_entity_admin = ctx.can_anywhere(Permission::EntityAdmin);
        let can_audit = ctx.can_anywhere(Permission::AuditRead);
        let show_admin = can_entity_admin || can_audit;

        Self {
            can_console,
            can_cmdb,
            can_workflows,
            can_projects,
            show_ops,
            can_vault,
            can_siem,
            can_finops,
            show_security,
            can_entity_admin,
            can_audit,
            show_admin,
        }
    }
}
