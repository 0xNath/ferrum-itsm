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
    #[error("validation error: {0}")]
    Validation(String),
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

        let lines: Vec<&str> = req
            .user_prompt
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let headline = lines.first().copied().unwrap_or("ITSM request");

        let mut description_lines = Vec::new();
        let mut public_notes = Vec::new();
        let mut private_notes = Vec::new();
        let mut in_kb_context = false;
        for line in lines.iter().skip(1) {
            if *line == "Authorized Knowledge Base Context:" {
                in_kb_context = true;
                continue;
            }
            if in_kb_context || line.starts_with("Additional instruction:") {
                continue;
            }
            if let Some(note) = line.strip_prefix("- [PRIVATE]") {
                private_notes.push(note.trim());
            } else if let Some(note) = line.strip_prefix("- ") {
                public_notes.push(note.trim());
            } else {
                description_lines.push(*line);
            }
        }

        let summary_fact = description_lines
            .first()
            .copied()
            .or_else(|| public_notes.last().copied())
            .unwrap_or("See ticket metadata for full details.");
        let latest_public_note = public_notes.last().copied();
        let total_notes = public_notes.len() + private_notes.len();

        let text = match req.action.as_str() {
            "summarize_ticket" => {
                let mut out = format!(
                    "Executive Summary: {headline}\n\nDetails: {summary_fact}\n\nKey Findings:\n- Timeline Notes Reviewed: {total_notes} ({} public, {} internal).",
                    public_notes.len(),
                    private_notes.len()
                );
                if let Some(note) = private_notes.last().copied().or(latest_public_note) {
                    out.push_str(&format!("\n- Latest Note: {note}"));
                }
                out.push_str(
                    "\n- Scope validated within caller entity ACL and grounded in sovereign KB context.",
                );
                out
            }
            "draft_reply" => {
                // Privacy invariant: NEVER include `[PRIVATE]` technician notes in requester-facing drafts.
                let mut out = format!(
                    "Hello,\n\nThank you for contacting IT support regarding: {headline}.\n\nWe reviewed your report ({summary_fact})."
                );
                if let Some(pub_note) = latest_public_note {
                    out.push_str(&format!(" Latest public update on file: \"{pub_note}\"."));
                }
                out.push_str(
                    "\n\nNext steps:\n1. Our engineering team is actively validating affected services and applying remediation.\n2. Please reply here if the symptom changes or you have additional screenshots.\n\nBest regards,\nFerrum ITSM Support",
                );
                out
            }
            "auto_triage" => {
                let lower = req.user_prompt.to_lowercase();
                let (category, impact, urgency, priority, team, cue) = if lower.contains("vpn")
                    || lower.contains("bgp")
                    || lower.contains("gateway")
                    || lower.contains("network")
                {
                    (
                        "Network / VPN",
                        "High",
                        "High",
                        "Critical",
                        "NetOps",
                        "Matched network/VPN gateway indicators in ticket context",
                    )
                } else if lower.contains("postgres")
                    || lower.contains("database")
                    || lower.contains("sql")
                {
                    (
                        "Database / Storage",
                        "High",
                        "Medium",
                        "High",
                        "DBA / SRE",
                        "Matched database/storage indicators in ticket context",
                    )
                } else if lower.contains("password")
                    || lower.contains("mfa")
                    || lower.contains("login")
                    || lower.contains("sso")
                {
                    (
                        "Identity & Access",
                        "Medium",
                        "Medium",
                        "Medium",
                        "IAM Desk",
                        "Matched authentication/identity indicators in ticket context",
                    )
                } else {
                    (
                        "General Infrastructure",
                        "Medium",
                        "Medium",
                        "Medium",
                        "Service Desk L2",
                        "Classified from full ticket description and timeline notes",
                    )
                };
                format!(
                    "Auto-Triage Recommendation for {headline}:\n- Suggested Category: {category}\n- Suggested Impact / Urgency: {impact} / {urgency}\n- Suggested Priority: {priority}\n- Suggested Queue: {team}\n- Rationale: {cue} ({summary_fact})."
                )
            }
            "generate_kb_draft" => {
                let verification = latest_public_note
                    .unwrap_or("Verify affected CI health and check active change freeze windows.");
                format!(
                    "# Resolution Runbook: {headline}\n\n## Symptoms\n- {summary_fact}\n\n## Investigation & Verification\n1. Confirm affected CI health and dependencies in CMDB.\n2. Review observed findings: {verification}\n\n## Resolution\n- Apply the remediation steps, verify recovery metrics, and close the incident."
                )
            }
            _ => format!("Sovereign AI response for {headline}: {summary_fact}"),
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

    #[tokio::test]
    async fn deterministic_provider_uses_context_and_never_leaks_private_notes_into_draft_reply() {
        let provider = DeterministicLocalProvider::new("local-test");
        let prompt = "Ticket #42 (Incident / High / InProgress): Office access failure\n\
                      Paris badge readers fail to authenticate after firmware upgrade.\n\
                      - User: Confirmed my badge still works at Lyon.\n\
                      - [PRIVATE] Tech: INTERNAL_KEY_TOKEN_XYZ rotation needed on HSM.\n";

        let summary = provider
            .complete(&LlmRequest {
                action: "summarize_ticket".into(),
                system_prompt: String::new(),
                user_prompt: prompt.into(),
                max_tokens: 256,
                temperature: 0.2,
            })
            .await
            .unwrap();
        assert!(summary.text.contains("Paris badge readers fail"));
        assert!(summary.text.contains("2 (1 public, 1 internal)"));

        let reply = provider
            .complete(&LlmRequest {
                action: "draft_reply".into(),
                system_prompt: String::new(),
                user_prompt: prompt.into(),
                max_tokens: 256,
                temperature: 0.2,
            })
            .await
            .unwrap();
        assert!(
            reply
                .text
                .contains("Confirmed my badge still works at Lyon")
        );
        assert!(!reply.text.contains("INTERNAL_KEY_TOKEN_XYZ"));
        assert!(!reply.text.contains("[PRIVATE]"));

        let triage =
            provider
                .complete(&LlmRequest {
                    action: "auto_triage".into(),
                    system_prompt: String::new(),
                    user_prompt:
                        "Ticket #99: Latency alert\nPostgres primary replication lag on EU node."
                            .into(),
                    max_tokens: 256,
                    temperature: 0.2,
                })
                .await
                .unwrap();
        assert!(triage.text.contains("Database / Storage"));
    }
}
