#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrum_blobs::{SecretGuard, SecretGuardPolicy};

use crate::provider::{AiError, LlmProvider, LlmRequest, LlmResponse};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug)]
struct BreakerInner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

/// Thread-safe circuit breaker (`Closed` -> `Open` -> `HalfOpen`) guarding the local LLM.
#[derive(Debug)]
pub struct SovereignCircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    inner: Mutex<BreakerInner>,
}

impl SovereignCircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            inner: Mutex::new(BreakerInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
            }),
        }
    }

    pub fn state(&self) -> CircuitState {
        let mut g = self.inner.lock().unwrap();
        if g.state == CircuitState::Open
            && let Some(opened) = g.opened_at
            && opened.elapsed() >= self.cooldown
        {
            g.state = CircuitState::HalfOpen;
        }
        g.state
    }

    pub fn allow_local_attempt(&self) -> bool {
        !matches!(self.state(), CircuitState::Open)
    }

    pub fn record_success(&self) {
        let mut g = self.inner.lock().unwrap();
        g.state = CircuitState::Closed;
        g.consecutive_failures = 0;
        g.opened_at = None;
    }

    pub fn record_failure(&self) {
        let mut g = self.inner.lock().unwrap();
        g.consecutive_failures = g.consecutive_failures.saturating_add(1);
        if g.consecutive_failures >= self.failure_threshold || g.state == CircuitState::HalfOpen {
            g.state = CircuitState::Open;
            g.opened_at = Some(Instant::now());
        }
    }
}

/// Routes LLM calls through local sovereign provider first, enforcing `sovereign_only`
/// fail-closed invariant and `SecretGuard` redaction before any external cloud failover.
#[derive(Clone)]
pub struct SovereignRouter {
    local: Arc<dyn LlmProvider>,
    cloud: Option<Arc<dyn LlmProvider>>,
    breaker: Arc<SovereignCircuitBreaker>,
}

impl SovereignRouter {
    pub fn new(
        local: Arc<dyn LlmProvider>,
        cloud: Option<Arc<dyn LlmProvider>>,
        failure_threshold: u32,
        cooldown: Duration,
    ) -> Self {
        Self {
            local,
            cloud,
            breaker: Arc::new(SovereignCircuitBreaker::new(failure_threshold, cooldown)),
        }
    }

    pub fn local_model(&self) -> &str {
        self.local.model()
    }

    pub fn breaker_state(&self) -> CircuitState {
        self.breaker.state()
    }

    /// Executes `req` respecting `sovereign_only`.
    /// Returns `(LlmResponse, redacted_secrets_count)`.
    pub async fn route(
        &self,
        req: &LlmRequest,
        sovereign_only: bool,
        secret_guard_policy: SecretGuardPolicy,
    ) -> Result<(LlmResponse, usize), AiError> {
        if self.breaker.allow_local_attempt() {
            match self.local.complete(req).await {
                Ok(resp) => {
                    self.breaker.record_success();
                    return Ok((resp, 0));
                }
                Err(err) => {
                    self.breaker.record_failure();
                    if sovereign_only {
                        return Err(AiError::SovereignFailClosed);
                    }
                    tracing::warn!(error = %err, "Local LLM failed; evaluating cloud failover");
                }
            }
        } else if sovereign_only {
            return Err(AiError::SovereignFailClosed);
        }

        // Cloud failover path (ONLY reachable when sovereign_only == false!)
        let Some(cloud) = &self.cloud else {
            return Err(AiError::ProviderUnavailable(
                "local LLM unavailable and no cloud fallback configured".into(),
            ));
        };

        // Run SecretGuard on every prompt before sending to any external LLM!
        let guard = SecretGuard::new(secret_guard_policy);
        let sys_scan = guard.scan(&req.system_prompt);
        let user_scan = guard.scan(&req.user_prompt);
        if sys_scan.blocked || user_scan.blocked {
            return Err(AiError::SecretBlocked(format!(
                "{} sensitive item(s) detected before external LLM egress",
                sys_scan.findings.len() + user_scan.findings.len()
            )));
        }
        let redacted_count = sys_scan.redacted_count() + user_scan.redacted_count();
        let sanitized_req = LlmRequest {
            action: req.action.clone(),
            system_prompt: sys_scan.output,
            user_prompt: user_scan.output,
            max_tokens: req.max_tokens,
            temperature: req.temperature,
        };

        let resp = cloud.complete(&sanitized_req).await?;
        Ok((resp, redacted_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockLlmProvider;

    #[tokio::test]
    async fn sovereign_only_fails_closed_and_never_calls_cloud() {
        let local = Arc::new(MockLlmProvider::new(
            "ollama",
            "llama3.2:3b",
            true,
            "local ok",
        ));
        let cloud = Arc::new(MockLlmProvider::new("cloud", "gpt-4o", false, "cloud ok"));
        local.set_failing(true);

        let router = SovereignRouter::new(local, Some(cloud), 1, Duration::from_secs(60));
        let req = LlmRequest {
            action: "summarize_ticket".into(),
            system_prompt: "sys".into(),
            user_prompt: "user".into(),
            max_tokens: 256,
            temperature: 0.2,
        };

        let err = router
            .route(&req, true, SecretGuardPolicy::Redact)
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::SovereignFailClosed));
        assert_eq!(router.breaker_state(), CircuitState::Open);
    }

    #[tokio::test]
    async fn hybrid_mode_fails_over_with_secret_guard_redaction() {
        let local = Arc::new(MockLlmProvider::new(
            "ollama",
            "llama3.2:3b",
            true,
            "local ok",
        ));
        let cloud = Arc::new(MockLlmProvider::new("cloud", "gpt-4o", false, "cloud ok"));
        local.set_failing(true);

        let router = SovereignRouter::new(local, Some(cloud), 1, Duration::from_secs(60));
        let req = LlmRequest {
            action: "summarize_ticket".into(),
            system_prompt: "sys".into(),
            user_prompt: "Customer IBAN is FR76 3000 6000 0112 3456 7890 189".into(),
            max_tokens: 256,
            temperature: 0.2,
        };

        let (resp, redacted) = router
            .route(&req, false, SecretGuardPolicy::Redact)
            .await
            .unwrap();
        assert!(!resp.is_local);
        assert_eq!(resp.provider, "cloud");
        assert_eq!(redacted, 1);

        // Under Block policy, external egress is refused!
        let err = router
            .route(&req, false, SecretGuardPolicy::Block)
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::SecretBlocked(_)));
    }
}
