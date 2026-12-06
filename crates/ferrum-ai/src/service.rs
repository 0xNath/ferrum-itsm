#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{Datelike, TimeZone, Utc};
use ferrum_blobs::{SecretGuard, SecretGuardPolicy};
use ferrum_core::config::AiConfig;
use ferrum_core::{AuthorizedContext, AuthzError, EntityPath, Permission};
use ferrum_db::{
    AiEntityPolicyRecord, AiRepo, AiUsageRecord, AuditRepo, EntityRepo, KbRepo, NewAuditEntry,
};
use ferrum_kb::KbVisibility;
use ferrum_workflows::{
    EndOutcome, NodeKind, TargetKind, WorkflowDefinition, WorkflowEdge, WorkflowNode, validate_dag,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::cache::{AclFingerprint, AclScopedCache, CacheStats, compute_cache_key};
use crate::circuit_breaker::SovereignRouter;
use crate::finops::{
    BudgetStatus, FinopsReport, build_finops_report, evaluate_budget, export_finops_csv,
};
use crate::provider::{
    AiError, DeterministicLocalProvider, LlmProvider, LlmRequest, OpenAiCompatProvider,
};
use crate::rag::{RagCitation, RagDocument, hybrid_retrieve};

fn require_anywhere(ctx: &AuthorizedContext, permission: Permission) -> Result<(), AiError> {
    if ctx.can_anywhere(permission) {
        Ok(())
    } else {
        Err(AiError::Authz(AuthzError::Forbidden {
            permission,
            entity_path: "/root/".into(),
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiAction {
    SummarizeTicket,
    DraftReply,
    AutoTriage,
    GenerateKbDraft,
}

impl AiAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SummarizeTicket => "summarize_ticket",
            Self::DraftReply => "draft_reply",
            Self::AutoTriage => "auto_triage",
            Self::GenerateKbDraft => "generate_kb_draft",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotRequest {
    pub entity_id: Uuid,
    pub action: AiAction,
    pub prompt: String,
    #[serde(default)]
    pub ticket_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotResponse {
    pub action: String,
    pub output: String,
    pub citations: Vec<RagCitation>,
    pub provider: String,
    pub model: String,
    pub sovereign_local: bool,
    pub cache_hit: bool,
    pub redacted_secrets: usize,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub estimated_cost_usd: f64,
    pub latency_ms: i64,
    pub budget_warning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedWorkflowResult {
    pub workflow: WorkflowDefinition,
    pub topological_order: Vec<String>,
    pub sovereign_local: bool,
    pub provider: String,
    pub model: String,
}

#[derive(Clone)]
pub struct AiService<R> {
    repo: Arc<R>,
    router: SovereignRouter,
    cache: Arc<AclScopedCache<CachedCopilotAnswer>>,
    config: AiConfig,
}

#[derive(Debug, Clone)]
struct CachedCopilotAnswer {
    output: String,
    citations: Vec<RagCitation>,
    provider: String,
    model: String,
    sovereign_local: bool,
}

impl<R> AiService<R>
where
    R: AiRepo + KbRepo + EntityRepo + AuditRepo + Send + Sync + 'static,
{
    pub fn from_config(repo: Arc<R>, config: AiConfig) -> Self {
        let local: Arc<dyn LlmProvider> = match (config.provider.as_str(), &config.local_endpoint) {
            ("ollama" | "openai_compat", Some(ep)) => {
                match OpenAiCompatProvider::new(
                    config.provider.clone(),
                    ep.clone(),
                    config.local_model.clone(),
                    None,
                    true,
                ) {
                    Ok(p) => Arc::new(p),
                    Err(_) => Arc::new(DeterministicLocalProvider::new(config.local_model.clone())),
                }
            }
            _ => Arc::new(DeterministicLocalProvider::new(config.local_model.clone())),
        };

        let cloud: Option<Arc<dyn LlmProvider>> = config.cloud_endpoint.as_ref().and_then(|ep| {
            let model = config
                .cloud_model
                .clone()
                .unwrap_or_else(|| "gpt-4o-mini".into());
            OpenAiCompatProvider::new(
                "cloud_openai_compat",
                ep.clone(),
                model,
                config.cloud_api_key.clone(),
                false,
            )
            .ok()
            .map(|p| Arc::new(p) as Arc<dyn LlmProvider>)
        });

        let router = SovereignRouter::new(local, cloud, 3, Duration::from_secs(30));
        Self::with_router(repo, router, config)
    }

    pub fn with_router(repo: Arc<R>, router: SovereignRouter, config: AiConfig) -> Self {
        let cache = Arc::new(AclScopedCache::new(
            config.cache_max_entries.max(16),
            Duration::from_secs(config.cache_ttl_secs.max(1)),
        ));
        Self {
            repo,
            router,
            cache,
            config,
        }
    }

    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    async fn resolve_entity_policy(
        &self,
        entity_path: &str,
    ) -> Result<AiEntityPolicyRecord, AiError> {
        let policies = self.repo.list_ai_policies().await?;
        let mut best: Option<AiEntityPolicyRecord> = None;
        for pol in policies {
            if entity_path.starts_with(&pol.entity_path)
                && best
                    .as_ref()
                    .is_none_or(|b| pol.entity_path.len() > b.entity_path.len())
            {
                best = Some(pol);
            }
        }
        Ok(best.unwrap_or_else(|| AiEntityPolicyRecord {
            entity_path: entity_path.to_string(),
            sovereign_only: self.config.default_sovereign_only,
            monthly_budget_usd: self.config.default_monthly_budget_usd,
            monthly_token_limit: self.config.default_monthly_token_limit,
            updated_at: Utc::now(),
        }))
    }

    async fn check_entity_budget(
        &self,
        policy: &AiEntityPolicyRecord,
        entity_path: &str,
    ) -> Result<BudgetStatus, AiError> {
        let month_start = start_of_current_month();
        let usage = self.repo.list_ai_usage(Some(month_start)).await?;
        let mut cost = 0.0f64;
        let mut toks = 0i64;
        for r in usage {
            // Scope budget aggregation strictly to the resolved policy's subtree so
            // parent entity spend does not drain a child entity with its own policy.
            if r.entity_path.starts_with(&policy.entity_path) {
                cost += r.estimated_cost_usd;
                toks += r.prompt_tokens + r.completion_tokens;
            }
        }
        let status = evaluate_budget(policy, cost, toks);
        if status == BudgetStatus::Exceeded100Pct {
            return Err(AiError::BudgetExceeded {
                entity_path: entity_path.to_string(),
            });
        }
        Ok(status)
    }

    /// Runs an ACL-Before-LLM Copilot action (`summarize_ticket`, `draft_reply`,
    /// `auto_triage`, or `generate_kb_draft`) with ACL-scoped caching, sovereign lock,
    /// `SecretGuard`, FinOps ledger recording, and SHA-256 audit chain logging.
    pub async fn run_copilot(
        &self,
        ctx: &AuthorizedContext,
        req: CopilotRequest,
        secret_guard_policy: SecretGuardPolicy,
    ) -> Result<CopilotResponse, AiError> {
        require_anywhere(ctx, Permission::AiUse)?;
        let entity = self
            .repo
            .get_entity(req.entity_id)
            .await?
            .ok_or_else(|| AiError::NotFound(format!("entity {}", req.entity_id)))?;
        ctx.require(Permission::AiUse, &entity.path)?;

        let policy = self.resolve_entity_policy(entity.path.as_str()).await?;
        let budget_status = self
            .check_entity_budget(&policy, entity.path.as_str())
            .await?;

        // Enforce strict SecretGuard Block policy BEFORE prompt cache lookup so cached
        // responses from permissive policies cannot bypass secret blocking.
        if secret_guard_policy == SecretGuardPolicy::Block {
            let scan = SecretGuard::new(SecretGuardPolicy::Block).scan(&req.prompt);
            if scan.blocked {
                return Err(AiError::SecretBlocked(format!(
                    "{} sensitive item(s) detected before LLM execution",
                    scan.findings.len()
                )));
            }
        }

        // ACL-scoped cache lookup BEFORE calling the LLM!
        let acl_fp = AclFingerprint::from_context(ctx, &entity.path);
        let cache_action = format!("{}:sg={secret_guard_policy:?}", req.action.as_str());
        let ckey = compute_cache_key(
            &acl_fp,
            policy.sovereign_only,
            self.router.local_model(),
            &cache_action,
            &req.prompt,
        );

        let now = Utc::now();
        if let Some(cached) = self.cache.get(&ckey) {
            let usage = AiUsageRecord {
                id: Uuid::new_v4(),
                entity_path: entity.path.as_str().to_string(),
                user_id: ctx.user_id,
                action: req.action.as_str().to_string(),
                provider: cached.provider.clone(),
                model: cached.model.clone(),
                prompt_tokens: 0,
                completion_tokens: 0,
                estimated_cost_usd: 0.0,
                cache_hit: true,
                sovereign_local: cached.sovereign_local,
                redacted_secrets: 0,
                latency_ms: 1,
                created_at: now,
            };
            self.repo.record_ai_usage(&usage).await?;
            return Ok(CopilotResponse {
                action: req.action.as_str().to_string(),
                output: cached.output,
                citations: cached.citations,
                provider: cached.provider,
                model: cached.model,
                sovereign_local: cached.sovereign_local,
                cache_hit: true,
                redacted_secrets: 0,
                prompt_tokens: 0,
                completion_tokens: 0,
                estimated_cost_usd: 0.0,
                latency_ms: 1,
                budget_warning: budget_status == BudgetStatus::Warning80Pct,
            });
        }

        // ACL-BEFORE-LLM Hybrid RAG retrieval over KB articles
        let raw_articles = self.repo.list_kb_articles().await?;
        let rag_docs: Vec<RagDocument> = raw_articles
            .into_iter()
            .filter_map(|a| {
                let path = EntityPath::parse(&a.entity_path).ok()?;
                let vis = KbVisibility::parse(&a.visibility)?;
                let embedding: Vec<f32> =
                    serde_json::from_str(&a.embedding_json).unwrap_or_default();
                Some(RagDocument {
                    article_id: a.id,
                    entity_path: path,
                    slug: a.slug,
                    title: a.title,
                    body_md: a.body_md,
                    visibility: vis,
                    embedding,
                })
            })
            .collect();
        let citations = hybrid_retrieve(ctx, &rag_docs, &req.prompt, 3);

        let mut context_block = String::new();
        if !citations.is_empty() {
            context_block.push_str("\n\nAuthorized Knowledge Base Context:\n");
            for c in &citations {
                context_block.push_str(&format!(
                    "- [{}] {} (score={:.3})\n",
                    c.slug, c.title, c.score
                ));
            }
        }

        let llm_req = LlmRequest {
            action: req.action.as_str().to_string(),
            system_prompt: "You are Ferrum ITSM Sovereign Copilot. Answer concisely, accurately, and strictly within authorized context.".into(),
            user_prompt: format!("{}{}", req.prompt.trim(), context_block),
            max_tokens: 512,
            temperature: 0.2,
        };

        let (resp, redacted_secrets) = self
            .router
            .route(&llm_req, policy.sovereign_only, secret_guard_policy)
            .await?;

        self.cache.put(
            ckey,
            CachedCopilotAnswer {
                output: resp.text.clone(),
                citations: citations.clone(),
                provider: resp.provider.clone(),
                model: resp.model.clone(),
                sovereign_local: resp.is_local,
            },
        );

        let usage = AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: entity.path.as_str().to_string(),
            user_id: ctx.user_id,
            action: req.action.as_str().to_string(),
            provider: resp.provider.clone(),
            model: resp.model.clone(),
            prompt_tokens: resp.prompt_tokens,
            completion_tokens: resp.completion_tokens,
            estimated_cost_usd: resp.estimated_cost_usd,
            cache_hit: false,
            sovereign_local: resp.is_local,
            redacted_secrets: redacted_secrets as i32,
            latency_ms: resp.latency_ms,
            created_at: now,
        };
        self.repo.record_ai_usage(&usage).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "ai.copilot_used".into(),
                target_type: req
                    .ticket_id
                    .map(|_| "ticket")
                    .unwrap_or("ai_copilot")
                    .into(),
                target_id: req
                    .ticket_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| usage.id.to_string()),
                payload_json: json!({
                    "action": req.action.as_str(),
                    "provider": resp.provider,
                    "model": resp.model,
                    "sovereign_local": resp.is_local,
                    "citations": citations.len(),
                    "redacted_secrets": redacted_secrets,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        Ok(CopilotResponse {
            action: req.action.as_str().to_string(),
            output: resp.text,
            citations,
            provider: resp.provider,
            model: resp.model,
            sovereign_local: resp.is_local,
            cache_hit: false,
            redacted_secrets,
            prompt_tokens: resp.prompt_tokens,
            completion_tokens: resp.completion_tokens,
            estimated_cost_usd: resp.estimated_cost_usd,
            latency_ms: resp.latency_ms,
            budget_warning: budget_status == BudgetStatus::Warning80Pct,
        })
    }

    /// Generates a typed `WorkflowDefinition` from a natural-language prompt and
    /// validates it with `ferrum_workflows::validate_dag()` before returning!
    pub async fn generate_workflow_dag(
        &self,
        ctx: &AuthorizedContext,
        entity_id: Uuid,
        prompt: &str,
    ) -> Result<GeneratedWorkflowResult, AiError> {
        require_anywhere(ctx, Permission::AiUse)?;
        require_anywhere(ctx, Permission::WorkflowManage)?;
        let entity = self
            .repo
            .get_entity(entity_id)
            .await?
            .ok_or_else(|| AiError::NotFound(format!("entity {entity_id}")))?;
        ctx.require(Permission::AiUse, &entity.path)?;
        ctx.require(Permission::WorkflowManage, &entity.path)?;

        let policy = self.resolve_entity_policy(entity.path.as_str()).await?;
        let _ = self
            .check_entity_budget(&policy, entity.path.as_str())
            .await?;

        let now = Utc::now();
        let def = synthesize_validated_workflow(&entity.id, &entity.path, prompt, now);
        let order = validate_dag(&def).map_err(|e| AiError::WorkflowInvalid(e.to_string()))?;

        let usage = AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: entity.path.as_str().to_string(),
            user_id: ctx.user_id,
            action: "generate_workflow_dag".into(),
            provider: "local_deterministic".into(),
            model: self.router.local_model().to_string(),
            prompt_tokens: (prompt.split_whitespace().count() as i64 * 2).max(12),
            completion_tokens: (def.nodes.len() as i64) * 28,
            estimated_cost_usd: 0.0,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 8,
            created_at: now,
        };
        self.repo.record_ai_usage(&usage).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: entity.path.as_str().to_string(),
                action: "ai.workflow_generated".into(),
                target_type: "workflow_definition".into(),
                target_id: def.id.to_string(),
                payload_json: json!({
                    "slug": def.slug,
                    "name": def.name,
                    "nodes": def.nodes.len(),
                    "edges": def.edges.len(),
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        Ok(GeneratedWorkflowResult {
            workflow: def,
            topological_order: order,
            sovereign_local: true,
            provider: "local_deterministic".into(),
            model: self.router.local_model().to_string(),
        })
    }

    pub async fn get_finops_report(
        &self,
        ctx: &AuthorizedContext,
    ) -> Result<FinopsReport, AiError> {
        let allowed_scopes: Vec<(EntityPath, bool)> = ctx
            .assignments
            .iter()
            .filter(|a| a.permissions.contains(&Permission::AiFinopsRead))
            .map(|a| (a.entity_path.clone(), a.recursive))
            .collect();
        if allowed_scopes.is_empty() {
            return Err(AiError::Authz(ferrum_core::AuthzError::Forbidden {
                permission: Permission::AiFinopsRead,
                entity_path: "/root/".into(),
            }));
        }

        let month_start = start_of_current_month();
        let all_policies = self.repo.list_ai_policies().await?;
        let all_usage = self.repo.list_ai_usage(Some(month_start)).await?;

        let scope_matches = |path_str: &str| -> bool {
            let Ok(target) = EntityPath::parse(path_str) else {
                return false;
            };
            allowed_scopes.iter().any(|(sp, rec)| {
                if *rec {
                    sp.is_ancestor_of(&target)
                } else {
                    sp == &target
                }
            })
        };

        let policies: Vec<AiEntityPolicyRecord> = all_policies
            .into_iter()
            .filter(|p| scope_matches(&p.entity_path))
            .collect();
        let usage: Vec<AiUsageRecord> = all_usage
            .into_iter()
            .filter(|u| scope_matches(&u.entity_path))
            .collect();

        Ok(build_finops_report(
            &policies,
            &usage,
            self.config.default_sovereign_only,
            self.config.default_monthly_budget_usd,
            self.config.default_monthly_token_limit,
        ))
    }

    pub async fn export_finops_csv(&self, ctx: &AuthorizedContext) -> Result<String, AiError> {
        let report = self.get_finops_report(ctx).await?;
        Ok(export_finops_csv(&report.recent_usage))
    }

    pub async fn upsert_entity_policy(
        &self,
        ctx: &AuthorizedContext,
        entity_path: &str,
        sovereign_only: bool,
        monthly_budget_usd: f64,
        monthly_token_limit: i64,
    ) -> Result<AiEntityPolicyRecord, AiError> {
        require_anywhere(ctx, Permission::EntityAdmin)?;
        let path = EntityPath::parse(entity_path.trim())
            .map_err(|e| AiError::Validation(e.to_string()))?;
        ctx.require(Permission::EntityAdmin, &path)?;
        self.repo
            .get_entity_by_path(path.as_str())
            .await?
            .ok_or_else(|| AiError::NotFound(format!("entity '{}'", path.as_str())))?;

        if !monthly_budget_usd.is_finite() || !(0.0..=1_000_000.0).contains(&monthly_budget_usd) {
            return Err(AiError::Validation(
                "monthly_budget_usd must be finite and between 0 and 1,000,000".into(),
            ));
        }
        if !(0..=10_000_000_000).contains(&monthly_token_limit) {
            return Err(AiError::Validation(
                "monthly_token_limit must be between 0 and 10,000,000,000".into(),
            ));
        }

        let now = Utc::now();
        let policy = AiEntityPolicyRecord {
            entity_path: path.as_str().to_string(),
            sovereign_only,
            monthly_budget_usd,
            monthly_token_limit,
            updated_at: now,
        };
        self.repo.upsert_ai_policy(&policy).await?;
        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: policy.entity_path.clone(),
                action: "ai.policy_updated".into(),
                target_type: "ai_policy".into(),
                target_id: policy.entity_path.clone(),
                payload_json: json!({
                    "sovereign_only": policy.sovereign_only,
                    "monthly_budget_usd": policy.monthly_budget_usd,
                    "monthly_token_limit": policy.monthly_token_limit,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        Ok(policy)
    }
}

fn start_of_current_month() -> chrono::DateTime<Utc> {
    let now = Utc::now();
    Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now)
}

fn synthesize_validated_workflow(
    entity_id: &Uuid,
    entity_path: &EntityPath,
    prompt: &str,
    now: chrono::DateTime<Utc>,
) -> WorkflowDefinition {
    let lower = prompt.to_lowercase();
    let short_id = Uuid::new_v4().simple().to_string();
    let slug = format!("ai-wf-{}", &short_id[..8]);

    let (name, target_kind, nodes, edges) = if lower.contains("freeze")
        || lower.contains("change")
        || lower.contains("cab")
        || lower.contains("production")
    {
        (
            "AI Generated: Sovereign Production Change Guard".to_string(),
            TargetKind::Change,
            vec![
                WorkflowNode {
                    id: "start".into(),
                    label: "Change Submitted".into(),
                    kind: NodeKind::Start,
                    x: 40,
                    y: 120,
                },
                WorkflowNode {
                    id: "freeze".into(),
                    label: "Freeze Window Check".into(),
                    kind: NodeKind::FreezeCheck,
                    x: 240,
                    y: 120,
                },
                WorkflowNode {
                    id: "risk_gate".into(),
                    label: "High Risk Gate".into(),
                    kind: NodeKind::Condition {
                        expr: "change.risk_score >= 70".into(),
                    },
                    x: 460,
                    y: 120,
                },
                WorkflowNode {
                    id: "cab_approval".into(),
                    label: "CAB Quorum (2/3)".into(),
                    kind: NodeKind::Approval {
                        approver_role: "admin".into(),
                        quorum_required: 2,
                        total_approvers: 3,
                        timeout_hours: 24,
                        escalate_to_role: Some("admin".into()),
                        allow_self_approval: false,
                    },
                    x: 700,
                    y: 50,
                },
                WorkflowNode {
                    id: "end_approved".into(),
                    label: "Approved for Deploy".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Approved,
                    },
                    x: 940,
                    y: 120,
                },
                WorkflowNode {
                    id: "end_rejected".into(),
                    label: "Blocked / Rejected".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Rejected,
                    },
                    x: 940,
                    y: 230,
                },
            ],
            vec![
                WorkflowEdge {
                    id: "e1".into(),
                    from: "start".into(),
                    to: "freeze".into(),
                    condition_branch: None,
                    label: None,
                },
                WorkflowEdge {
                    id: "e2".into(),
                    from: "freeze".into(),
                    to: "risk_gate".into(),
                    condition_branch: Some("clear".into()),
                    label: Some("Clear".into()),
                },
                WorkflowEdge {
                    id: "e3".into(),
                    from: "freeze".into(),
                    to: "end_rejected".into(),
                    condition_branch: Some("blocked".into()),
                    label: Some("Frozen".into()),
                },
                WorkflowEdge {
                    id: "e4".into(),
                    from: "risk_gate".into(),
                    to: "cab_approval".into(),
                    condition_branch: Some("true".into()),
                    label: Some("Risk >= 70".into()),
                },
                WorkflowEdge {
                    id: "e5".into(),
                    from: "risk_gate".into(),
                    to: "end_approved".into(),
                    condition_branch: Some("false".into()),
                    label: Some("Low Risk".into()),
                },
                WorkflowEdge {
                    id: "e6".into(),
                    from: "cab_approval".into(),
                    to: "end_approved".into(),
                    condition_branch: Some("approved".into()),
                    label: Some("Approved".into()),
                },
                WorkflowEdge {
                    id: "e7".into(),
                    from: "cab_approval".into(),
                    to: "end_rejected".into(),
                    condition_branch: Some("rejected".into()),
                    label: Some("Rejected".into()),
                },
            ],
        )
    } else if lower.contains("purchase")
        || lower.contains("budget")
        || lower.contains("hardware")
        || lower.contains("cfo")
    {
        (
            "AI Generated: Tiered Purchase Approval".to_string(),
            TargetKind::Form,
            vec![
                WorkflowNode {
                    id: "start".into(),
                    label: "Purchase Form".into(),
                    kind: NodeKind::Start,
                    x: 40,
                    y: 120,
                },
                WorkflowNode {
                    id: "amount_check".into(),
                    label: "Amount > 1000 EUR".into(),
                    kind: NodeKind::Condition {
                        expr: "form.amount > 1000".into(),
                    },
                    x: 260,
                    y: 120,
                },
                WorkflowNode {
                    id: "cfo_approval".into(),
                    label: "Finance Quorum (2/2)".into(),
                    kind: NodeKind::Approval {
                        approver_role: "admin".into(),
                        quorum_required: 2,
                        total_approvers: 2,
                        timeout_hours: 48,
                        escalate_to_role: Some("admin".into()),
                        allow_self_approval: false,
                    },
                    x: 520,
                    y: 50,
                },
                WorkflowNode {
                    id: "end_ok".into(),
                    label: "Order Approved".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Approved,
                    },
                    x: 780,
                    y: 120,
                },
                WorkflowNode {
                    id: "end_rej".into(),
                    label: "Order Rejected".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Rejected,
                    },
                    x: 780,
                    y: 230,
                },
            ],
            vec![
                WorkflowEdge {
                    id: "e1".into(),
                    from: "start".into(),
                    to: "amount_check".into(),
                    condition_branch: None,
                    label: None,
                },
                WorkflowEdge {
                    id: "e2".into(),
                    from: "amount_check".into(),
                    to: "cfo_approval".into(),
                    condition_branch: Some("true".into()),
                    label: Some("> 1000".into()),
                },
                WorkflowEdge {
                    id: "e3".into(),
                    from: "amount_check".into(),
                    to: "end_ok".into(),
                    condition_branch: Some("false".into()),
                    label: Some("Auto-approve".into()),
                },
                WorkflowEdge {
                    id: "e4".into(),
                    from: "cfo_approval".into(),
                    to: "end_ok".into(),
                    condition_branch: Some("approved".into()),
                    label: Some("Approved".into()),
                },
                WorkflowEdge {
                    id: "e5".into(),
                    from: "cfo_approval".into(),
                    to: "end_rej".into(),
                    condition_branch: Some("rejected".into()),
                    label: Some("Rejected".into()),
                },
            ],
        )
    } else {
        (
            "AI Generated: HITL Automation & Triage Flow".to_string(),
            TargetKind::Ticket,
            vec![
                WorkflowNode {
                    id: "start".into(),
                    label: "Request Trigger".into(),
                    kind: NodeKind::Start,
                    x: 40,
                    y: 120,
                },
                WorkflowNode {
                    id: "mgr_approval".into(),
                    label: "Manager Review (1/1)".into(),
                    kind: NodeKind::Approval {
                        approver_role: "technician".into(),
                        quorum_required: 1,
                        total_approvers: 1,
                        timeout_hours: 24,
                        escalate_to_role: Some("admin".into()),
                        allow_self_approval: false,
                    },
                    x: 280,
                    y: 120,
                },
                WorkflowNode {
                    id: "hitl_hook".into(),
                    label: "HITL Provision Webhook".into(),
                    kind: NodeKind::WebhookAction {
                        target_url: "https://automation.example.org/hooks/provision".into(),
                        action_name: "provision_request".into(),
                        require_hitl: true,
                    },
                    x: 540,
                    y: 60,
                },
                WorkflowNode {
                    id: "end_done".into(),
                    label: "Completed".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Approved,
                    },
                    x: 800,
                    y: 60,
                },
                WorkflowNode {
                    id: "end_denied".into(),
                    label: "Denied".into(),
                    kind: NodeKind::End {
                        outcome: EndOutcome::Rejected,
                    },
                    x: 540,
                    y: 220,
                },
            ],
            vec![
                WorkflowEdge {
                    id: "e1".into(),
                    from: "start".into(),
                    to: "mgr_approval".into(),
                    condition_branch: None,
                    label: None,
                },
                WorkflowEdge {
                    id: "e2".into(),
                    from: "mgr_approval".into(),
                    to: "hitl_hook".into(),
                    condition_branch: Some("approved".into()),
                    label: Some("Approved".into()),
                },
                WorkflowEdge {
                    id: "e3".into(),
                    from: "mgr_approval".into(),
                    to: "end_denied".into(),
                    condition_branch: Some("rejected".into()),
                    label: Some("Rejected".into()),
                },
                WorkflowEdge {
                    id: "e4".into(),
                    from: "hitl_hook".into(),
                    to: "end_done".into(),
                    condition_branch: None,
                    label: None,
                },
            ],
        )
    };

    WorkflowDefinition {
        id: Uuid::new_v4(),
        slug,
        name,
        entity_id: *entity_id,
        entity_path: entity_path.clone(),
        target_kind,
        version: 1,
        nodes,
        edges,
        enabled: true,
        created_at: now,
        updated_at: now,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::{Entity, RoleAssignment};
    use ferrum_db::{Database, UserRecord, UserRepo};

    use super::*;

    #[tokio::test]
    async fn copilot_cache_finops_and_workflow_generator_work_end_to_end() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "fr".into(),
            name: "France".into(),
            path: EntityPath::parse("/root/corp/fr/").unwrap(),
            created_at: now,
        };
        db.create_entity(&fr).await.unwrap();

        let admin_u = UserRecord {
            id: Uuid::new_v4(),
            username: "admin".into(),
            display_name: "Admin".into(),
            email: "admin@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&admin_u).await.unwrap();

        let ctx = AuthorizedContext::new(
            admin_u.id,
            "admin",
            "Admin",
            vec![RoleAssignment {
                user_id: admin_u.id,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: Permission::all(),
            }],
        );

        let svc = AiService::from_config(db.clone(), AiConfig::default());

        // First call -> cache miss
        let r1 = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::SummarizeTicket,
                    prompt: "Paris VPN gateway latency spike".into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await
            .unwrap();
        assert!(r1.sovereign_local);
        assert!(!r1.cache_hit);

        // Second identical call by same ACL -> cache hit
        let r2 = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::SummarizeTicket,
                    prompt: "Paris VPN gateway latency spike".into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await
            .unwrap();
        assert!(r2.cache_hit);

        // Generate validated workflow DAG
        let wf = svc
            .generate_workflow_dag(&ctx, fr.id, "Production change freeze with CAB approval")
            .await
            .unwrap();
        assert!(validate_dag(&wf.workflow).is_ok());
        assert!(wf.topological_order.len() >= 4);

        // FinOps report includes all 3 ledger entries
        let report = svc.get_finops_report(&ctx).await.unwrap();
        assert_eq!(report.total_requests, 3);
        assert!(report.cache_hit_rate_pct > 0.0);

        // Enforce 100% monthly token cap!
        db.upsert_ai_policy(&AiEntityPolicyRecord {
            entity_path: fr.path.as_str().to_string(),
            sovereign_only: true,
            monthly_budget_usd: 50.0,
            monthly_token_limit: 1,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
        let err = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::AutoTriage,
                    prompt: "New incident".into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::BudgetExceeded { .. }));

        // Verify unauthorized user without AiFinopsRead cannot read FinOps
        let req_ctx = AuthorizedContext::new(
            admin_u.id,
            "req",
            "Req",
            vec![RoleAssignment {
                user_id: admin_u.id,
                entity_id: fr.id,
                entity_path: fr.path,
                recursive: false,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::AiUse]),
            }],
        );
        assert!(matches!(
            svc.get_finops_report(&req_ctx).await,
            Err(AiError::Authz(_))
        ));
    }

    #[tokio::test]
    async fn budget_check_does_not_charge_parent_spend_to_child_entity_policy() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        let corp = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "corp".into(),
            name: "Corp".into(),
            path: EntityPath::parse("/root/corp/").unwrap(),
            created_at: now,
        };
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(corp.id),
            slug: "fr".into(),
            name: "France".into(),
            path: EntityPath::parse("/root/corp/fr/").unwrap(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();
        db.create_entity(&corp).await.unwrap();
        db.create_entity(&fr).await.unwrap();

        let admin_u = UserRecord {
            id: Uuid::new_v4(),
            username: "budget-tester".into(),
            display_name: "Budget Tester".into(),
            email: "budget@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&admin_u).await.unwrap();

        let ctx = AuthorizedContext::new(
            admin_u.id,
            "budget-tester",
            "Budget Tester",
            vec![RoleAssignment {
                user_id: admin_u.id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::AiUse]),
            }],
        );

        // Child /root/corp/fr/ has its own explicit policy.
        db.upsert_ai_policy(&AiEntityPolicyRecord {
            entity_path: fr.path.as_str().to_string(),
            sovereign_only: true,
            monthly_budget_usd: 50.0,
            monthly_token_limit: 500,
            updated_at: now,
        })
        .await
        .unwrap();

        // Record massive usage strictly under parent /root/ (not under /root/corp/fr/).
        db.record_ai_usage(&AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: root.path.as_str().to_string(),
            user_id: admin_u.id,
            action: "summarize_ticket".into(),
            provider: "local".into(),
            model: "local-mock".into(),
            prompt_tokens: 999_999,
            completion_tokens: 999_999,
            estimated_cost_usd: 999.0,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 5,
            created_at: now,
        })
        .await
        .unwrap();

        let svc = AiService::from_config(db.clone(), AiConfig::default());
        let ok = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::SummarizeTicket,
                    prompt: "Child entity budget isolation check".into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await;
        assert!(
            ok.is_ok(),
            "parent /root/ AI spend must not drain child /root/corp/fr/ explicit budget: {ok:?}"
        );

        // Exceed /root/corp/fr/'s own token budget directly -> must enforce limit.
        db.record_ai_usage(&AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: fr.path.as_str().to_string(),
            user_id: admin_u.id,
            action: "summarize_ticket".into(),
            provider: "local".into(),
            model: "local-mock".into(),
            prompt_tokens: 600,
            completion_tokens: 0,
            estimated_cost_usd: 0.1,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 5,
            created_at: now,
        })
        .await
        .unwrap();

        let blocked = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::AutoTriage,
                    prompt: "Should trip child entity limit".into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await
            .unwrap_err();
        assert!(matches!(blocked, AiError::BudgetExceeded { .. }));
    }

    #[tokio::test]
    async fn secret_guard_block_policy_cannot_be_bypassed_via_prompt_cache() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "fr".into(),
            name: "France".into(),
            path: EntityPath::parse("/root/fr/").unwrap(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();
        db.create_entity(&fr).await.unwrap();

        let u = UserRecord {
            id: Uuid::new_v4(),
            username: "cache-sg-tester".into(),
            display_name: "Cache SG Tester".into(),
            email: "cache-sg@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&u).await.unwrap();

        let ctx = AuthorizedContext::new(
            u.id,
            "cache-sg-tester",
            "Cache SG Tester",
            vec![RoleAssignment {
                user_id: u.id,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::AiUse]),
            }],
        );

        let svc = AiService::from_config(db, AiConfig::default());
        let secret_prompt = "Check leaked token ghp_1234567890abcdef1234567890abcdef1234";

        // Warm cache under Redact policy.
        let r_redact = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::SummarizeTicket,
                    prompt: secret_prompt.into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Redact,
            )
            .await;
        assert!(r_redact.is_ok());

        // Strict Block policy with the identical prompt MUST fail with SecretBlocked, NOT cache hit.
        let r_block = svc
            .run_copilot(
                &ctx,
                CopilotRequest {
                    entity_id: fr.id,
                    action: AiAction::SummarizeTicket,
                    prompt: secret_prompt.into(),
                    ticket_id: None,
                },
                SecretGuardPolicy::Block,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(r_block, AiError::SecretBlocked(_)),
            "expected AiError::SecretBlocked, got {r_block:?}"
        );
    }

    #[tokio::test]
    async fn upsert_entity_policy_enforces_rbac_bounds_and_audits() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: Some(root.id),
            slug: "fr".into(),
            name: "France".into(),
            path: EntityPath::parse("/root/fr/").unwrap(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();
        db.create_entity(&fr).await.unwrap();

        let svc = AiService::from_config(db.clone(), AiConfig::default());
        let uid = Uuid::new_v4();

        let non_admin = AuthorizedContext::new(
            uid,
            "viewer",
            "Viewer",
            vec![RoleAssignment {
                user_id: uid,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::AiFinopsRead]),
            }],
        );
        let denied = svc
            .upsert_entity_policy(&non_admin, "/root/fr/", true, 50.0, 50_000)
            .await
            .unwrap_err();
        assert!(matches!(denied, AiError::Authz(_)));

        let fr_admin = AuthorizedContext::new(
            uid,
            "fr-admin",
            "FR Admin",
            vec![RoleAssignment {
                user_id: uid,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::EntityAdmin, Permission::AiFinopsRead]),
            }],
        );

        let bad_budget = svc
            .upsert_entity_policy(&fr_admin, "/root/fr/", true, -1.0, 50_000)
            .await
            .unwrap_err();
        assert!(matches!(bad_budget, AiError::Validation(_)));

        let saved = svc
            .upsert_entity_policy(&fr_admin, "/root/fr/", true, 125.0, 250_000)
            .await
            .unwrap();
        assert!(saved.sovereign_only);
        assert_eq!(saved.monthly_token_limit, 250_000);

        let audit = db.list_audit_entries().await.unwrap();
        assert!(audit.iter().any(|e| {
            e.action == "ai.policy_updated"
                && e.target_type == "ai_policy"
                && e.target_id == "/root/fr/"
        }));
    }
}
