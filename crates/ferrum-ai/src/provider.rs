#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferrum_core::AuthzError;
use ferrum_core::ssrf::{is_disallowed_host, is_loopback_host, resolve_public_addrs};
use ferrum_db::DbError;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Default, Clone, Copy)]
struct PublicDnsResolver;

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host).await?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Error)]
pub enum AiError {
    #[error("authorization error: {0}")]
    Authz(#[from] AuthzError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sovereign-only policy active: local LLM unavailable and cloud failover is forbidden")]
    SovereignFailClosed,
    #[error("monthly AI budget or token cap exceeded for entity '{entity_path}'")]
    BudgetExceeded { entity_path: String },
    #[error("prompt blocked by SecretGuard before external LLM call: {0}")]
    SecretBlocked(String),
    #[error("LLM provider unavailable: {0}")]
    ProviderUnavailable(String),
    #[error("invalid AI provider configuration: {0}")]
    InvalidConfig(String),
    #[error("generated workflow failed DAG validation: {0}")]
    WorkflowInvalid(String),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmRequest {
    pub action: String,
    pub system_prompt: String,
    pub user_prompt: String,
    pub max_tokens: u32,
    pub temperature: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmResponse {
    pub text: String,
    pub provider: String,
    pub model: String,
    pub is_local: bool,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub estimated_cost_usd: f64,
    pub latency_ms: i64,
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> &str;
    fn is_local(&self) -> bool;
    async fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, AiError>;
}

/// OpenAI-compatible HTTP provider supporting local Ollama (`/v1/chat/completions`),
/// vLLM, or cloud OpenAI-compatible endpoints (HTTPS strictly enforced for non-loopback).
#[derive(Debug, Clone)]
pub struct OpenAiCompatProvider {
    provider_name: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
    is_local: bool,
    cost_per_1k_prompt: f64,
    cost_per_1k_completion: f64,
    client: Client,
}

impl OpenAiCompatProvider {
    pub fn new(
        provider_name: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
        is_local: bool,
    ) -> Result<Self, AiError> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let parsed = Url::parse(&base_url).map_err(|e| {
            AiError::InvalidConfig(format!(
                "invalid OpenAI-compatible endpoint '{base_url}': {e}"
            ))
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            AiError::InvalidConfig(format!("endpoint '{base_url}' is missing a host"))
        })?;
        match parsed.scheme() {
            "https" => {
                if !is_local && is_disallowed_host(host) {
                    return Err(AiError::InvalidConfig(format!(
                        "cloud AI endpoint host '{host}' is blocked by SSRF guard"
                    )));
                }
            }
            "http" if is_local && is_loopback_host(host) => {}
            _ => {
                return Err(AiError::InvalidConfig(format!(
                    "OpenAI-compatible endpoint '{base_url}' must use https:// for non-loopback hosts"
                )));
            }
        }
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        if !is_local {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let client = builder
            .build()
            .map_err(|e| AiError::InvalidConfig(e.to_string()))?;
        let (cost_per_1k_prompt, cost_per_1k_completion) = if is_local {
            (0.0, 0.0)
        } else {
            (0.0015, 0.0060)
        };
        Ok(Self {
            provider_name: provider_name.into(),
            base_url,
            model: model.into(),
            api_key,
            is_local,
            cost_per_1k_prompt,
            cost_per_1k_completion,
            client,
        })
    }
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Debug, Deserialize)]
struct ChatMessage {
    content: String,
}

#[derive(Debug, Deserialize)]
struct ChatUsage {
    prompt_tokens: i64,
    completion_tokens: i64,
}

#[async_trait]
impl LlmProvider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn is_local(&self) -> bool {
        self.is_local
    }

    async fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, AiError> {
        let started = Instant::now();
        let url = format!("{}/v1/chat/completions", self.base_url);
        let payload = json!({
            "model": self.model,
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
            "messages": [
                { "role": "system", "content": req.system_prompt },
                { "role": "user", "content": req.user_prompt }
            ]
        });

        let mut builder = self.client.post(&url).json(&payload);
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| AiError::ProviderUnavailable(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AiError::ProviderUnavailable(format!(
                "HTTP {} from {}",
                resp.status(),
                self.provider_name
            )));
        }

        let body: ChatCompletionResponse = resp
            .json()
            .await
            .map_err(|e| AiError::ProviderUnavailable(e.to_string()))?;
        let text = body
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content)
            .unwrap_or_default();
        let (prompt_tokens, completion_tokens) = match body.usage {
            Some(u) => (u.prompt_tokens, u.completion_tokens),
            None => (estimate_tokens(&req.user_prompt), estimate_tokens(&text)),
        };
        let estimated_cost_usd = (prompt_tokens as f64 / 1000.0) * self.cost_per_1k_prompt
            + (completion_tokens as f64 / 1000.0) * self.cost_per_1k_completion;

        Ok(LlmResponse {
            text,
            provider: self.provider_name.clone(),
            model: self.model.clone(),
            is_local: self.is_local,
            prompt_tokens,
            completion_tokens,
            estimated_cost_usd,
            latency_ms: started.elapsed().as_millis() as i64,
        })
    }
}

/// Deterministic zero-network local LLM provider used for offline `--seed-demo`
/// and 100% reproducible tests.
#[derive(Debug, Clone)]
pub struct DeterministicLocalProvider {
    model: String,
}

impl DeterministicLocalProvider {
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
        }
    }
}

#[async_trait]
impl LlmProvider for DeterministicLocalProvider {
    fn name(&self) -> &str {
        "local_deterministic"
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn is_local(&self) -> bool {
        true
    }

    async fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, AiError> {
        let started = Instant::now();
        let prompt_tokens = estimate_tokens(&req.system_prompt) + estimate_tokens(&req.user_prompt);
        let first_line = req
            .user_prompt
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("ITSM request")
            .trim();

        let text = match req.action.as_str() {
            "summarize_ticket" => format!(
                "Executive Summary: {first_line}\n\nKey Findings:\n- Scope validated within caller entity ACL.\n- Grounded against sovereign Knowledge Base context.\n- Recommended Next Step: Verify upstream dependency health and update requester."
            ),
            "draft_reply" => format!(
                "Hello,\n\nThank you for reporting this issue ({first_line}). Our engineering team has reviewed your ticket and matched relevant Knowledge Base procedures.\n\nNext steps:\n1. We are validating service connectivity and configuration.\n2. Please confirm if the issue persists after retrying.\n\nBest regards,\nFerrum ITSM Support"
            ),
            "auto_triage" => {
                let lower = req.user_prompt.to_lowercase();
                let (category, priority, team) = if lower.contains("vpn")
                    || lower.contains("bgp")
                    || lower.contains("network")
                {
                    ("Network / VPN", "High", "NetOps")
                } else if lower.contains("postgres")
                    || lower.contains("database")
                    || lower.contains("sql")
                {
                    ("Database / Storage", "High", "DBA / SRE")
                } else if lower.contains("password")
                    || lower.contains("mfa")
                    || lower.contains("login")
                {
                    ("Identity & Access", "Medium", "IAM Desk")
                } else {
                    ("General Infrastructure", "Medium", "Service Desk L2")
                };
                format!(
                    "Auto-Triage Recommendation:\n- Suggested Category: {category}\n- Suggested Priority: {priority}\n- Suggested Queue: {team}\n- Rationale: Derived locally from ticket metadata and ACL-scoped KB matches."
                )
            }
            "generate_kb_draft" => format!(
                "# Resolution Runbook: {first_line}\n\n## Symptoms\n- Reported via Ferrum ITSM incident workflow.\n\n## Verification Steps\n1. Confirm affected CI health and recent change freeze status.\n2. Inspect service logs and network latency.\n\n## Resolution\n- Apply the validated remediation steps and verify recovery metrics."
            ),
            _ => format!("Sovereign AI response for {first_line}."),
        };

        let completion_tokens = estimate_tokens(&text);
        Ok(LlmResponse {
            text,
            provider: self.name().to_string(),
            model: self.model.clone(),
            is_local: true,
            prompt_tokens,
            completion_tokens,
            estimated_cost_usd: 0.0,
            latency_ms: started.elapsed().as_millis().max(1) as i64,
        })
    }
}

/// Configurable mock provider for deterministic unit/integration tests (simulates failures or cloud failover).
#[derive(Debug)]
pub struct MockLlmProvider {
    provider_name: String,
    model: String,
    is_local: bool,
    response_text: String,
    fail: AtomicBool,
}

impl MockLlmProvider {
    pub fn new(
        provider_name: impl Into<String>,
        model: impl Into<String>,
        is_local: bool,
        response_text: impl Into<String>,
    ) -> Self {
        Self {
            provider_name: provider_name.into(),
            model: model.into(),
            is_local,
            response_text: response_text.into(),
            fail: AtomicBool::new(false),
        }
    }

    pub fn set_failing(&self, failing: bool) {
        self.fail.store(failing, Ordering::SeqCst);
    }
}

#[async_trait]
impl LlmProvider for MockLlmProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn is_local(&self) -> bool {
        self.is_local
    }

    async fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, AiError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(AiError::ProviderUnavailable(format!(
                "mock provider '{}' simulated outage",
                self.provider_name
            )));
        }
        let prompt_tokens = estimate_tokens(&req.user_prompt);
        let completion_tokens = estimate_tokens(&self.response_text);
        let cost = if self.is_local {
            0.0
        } else {
            (prompt_tokens as f64 / 1000.0) * 0.002 + (completion_tokens as f64 / 1000.0) * 0.008
        };
        Ok(LlmResponse {
            text: self.response_text.clone(),
            provider: self.provider_name.clone(),
            model: self.model.clone(),
            is_local: self.is_local,
            prompt_tokens,
            completion_tokens,
            estimated_cost_usd: cost,
            latency_ms: 5,
        })
    }
}

pub fn estimate_tokens(text: &str) -> i64 {
    ((text.split_whitespace().count() as f64) * 1.35)
        .ceil()
        .max(1.0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openai_compat_enforces_https_for_non_loopback() {
        assert!(
            OpenAiCompatProvider::new("cloud", "http://api.openai.com", "gpt-4o", None, false)
                .is_err()
        );
        assert!(
            OpenAiCompatProvider::new("cloud", "https://api.openai.com", "gpt-4o", None, false)
                .is_ok()
        );
        assert!(
            OpenAiCompatProvider::new(
                "ollama",
                "http://127.0.0.1:11434",
                "llama3.2:3b",
                None,
                true
            )
            .is_ok()
        );
        // Prefix-match spoofing over plaintext HTTP must be rejected even for local providers.
        assert!(
            OpenAiCompatProvider::new(
                "ollama",
                "http://localhost.attacker.example",
                "llama3.2:3b",
                None,
                true
            )
            .is_err()
        );
        assert!(
            OpenAiCompatProvider::new(
                "ollama",
                "http://127.0.0.1.attacker.example",
                "llama3.2:3b",
                None,
                true
            )
            .is_err()
        );
        // Cloud providers must NEVER target loopback, private, link-local, or internal hosts.
        for bad_cloud in [
            "http://127.0.0.1:11434",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.10/v1",
            "https://metadata.google.internal./v1",
            "https://localhost./v1",
            "https://[::ffff:127.0.0.1]/v1",
            "https://[::127.0.0.1]/v1",
            "https://[64:ff9b::169.254.169.254]/v1",
            "https://240.0.0.1/v1",
        ] {
            assert!(
                OpenAiCompatProvider::new("cloud", bad_cloud, "gpt-4o", None, false).is_err(),
                "cloud provider must reject SSRF target {bad_cloud}"
            );
        }
    }
}
