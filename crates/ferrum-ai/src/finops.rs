#![forbid(unsafe_code)]

//! FinOps Ledger, per-entity monthly budget governance (80% warning / 100% cap),
//! and OWASP CSV formula-injection safe exporter.

use std::collections::BTreeMap;

use ferrum_db::{AiEntityPolicyRecord, AiUsageRecord};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetStatus {
    Ok,
    Warning80Pct,
    Exceeded100Pct,
}

impl BudgetStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning80Pct => "warning_80pct",
            Self::Exceeded100Pct => "exceeded_100pct",
        }
    }
}

pub fn evaluate_budget(
    policy: &AiEntityPolicyRecord,
    month_cost_usd: f64,
    month_tokens: i64,
) -> BudgetStatus {
    let cost_ratio = if policy.monthly_budget_usd > 0.0 {
        month_cost_usd / policy.monthly_budget_usd
    } else if month_cost_usd > 0.0 {
        1.0
    } else {
        0.0
    };
    let tok_ratio = if policy.monthly_token_limit > 0 {
        month_tokens as f64 / policy.monthly_token_limit as f64
    } else {
        1.0
    };
    let max_ratio = cost_ratio.max(tok_ratio);
    if max_ratio >= 1.0 {
        BudgetStatus::Exceeded100Pct
    } else if max_ratio >= 0.8 {
        BudgetStatus::Warning80Pct
    } else {
        BudgetStatus::Ok
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityFinopsSummary {
    pub entity_path: String,
    pub sovereign_only: bool,
    pub monthly_budget_usd: f64,
    pub monthly_token_limit: i64,
    pub month_cost_usd: f64,
    pub month_tokens: i64,
    pub request_count: u64,
    pub budget_pct: u8,
    pub status: BudgetStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinopsReport {
    pub total_requests: u64,
    pub total_cost_usd: f64,
    pub total_budget_usd: f64,
    pub total_tokens: i64,
    pub sovereign_local_ratio_pct: f64,
    pub cache_hit_rate_pct: f64,
    pub redacted_secrets_total: i64,
    pub entities: Vec<EntityFinopsSummary>,
    pub recent_usage: Vec<AiUsageRecord>,
}

pub fn build_finops_report(
    policies: &[AiEntityPolicyRecord],
    usage: &[AiUsageRecord],
    default_sovereign_only: bool,
    default_budget_usd: f64,
    default_token_limit: i64,
) -> FinopsReport {
    let mut policy_map: BTreeMap<String, AiEntityPolicyRecord> = policies
        .iter()
        .cloned()
        .map(|p| (p.entity_path.clone(), p))
        .collect();

    let mut per_entity: BTreeMap<String, (f64, i64, u64)> = BTreeMap::new();
    let mut total_requests = 0u64;
    let mut total_cost = 0.0f64;
    let mut total_tokens = 0i64;
    let mut local_count = 0u64;
    let mut cache_hits = 0u64;
    let mut redacted_total = 0i64;

    for rec in usage {
        total_requests += 1;
        total_cost += rec.estimated_cost_usd;
        let toks = rec.prompt_tokens + rec.completion_tokens;
        total_tokens += toks;
        if rec.sovereign_local {
            local_count += 1;
        }
        if rec.cache_hit {
            cache_hits += 1;
        }
        redacted_total += i64::from(rec.redacted_secrets);

        let entry = per_entity
            .entry(rec.entity_path.clone())
            .or_insert((0.0, 0, 0));
        entry.0 += rec.estimated_cost_usd;
        entry.1 += toks;
        entry.2 += 1;

        policy_map
            .entry(rec.entity_path.clone())
            .or_insert_with(|| AiEntityPolicyRecord {
                entity_path: rec.entity_path.clone(),
                sovereign_only: default_sovereign_only,
                monthly_budget_usd: default_budget_usd,
                monthly_token_limit: default_token_limit,
                updated_at: rec.created_at,
            });
    }

    let mut entities = Vec::new();
    let mut total_budget_usd = 0.0f64;
    for (path, pol) in policy_map {
        let (cost, toks, reqs) = per_entity.get(&path).copied().unwrap_or((0.0, 0, 0));
        total_budget_usd += pol.monthly_budget_usd;
        let cost_pct = if pol.monthly_budget_usd > 0.0 {
            (cost / pol.monthly_budget_usd) * 100.0
        } else {
            0.0
        };
        let tok_pct = if pol.monthly_token_limit > 0 {
            (toks as f64 / pol.monthly_token_limit as f64) * 100.0
        } else {
            0.0
        };
        let pct = cost_pct.max(tok_pct).clamp(0.0, 100.0).round() as u8;
        let status = evaluate_budget(&pol, cost, toks);
        entities.push(EntityFinopsSummary {
            entity_path: path,
            sovereign_only: pol.sovereign_only,
            monthly_budget_usd: pol.monthly_budget_usd,
            monthly_token_limit: pol.monthly_token_limit,
            month_cost_usd: (cost * 10000.0).round() / 10000.0,
            month_tokens: toks,
            request_count: reqs,
            budget_pct: pct,
            status,
        });
    }

    let sovereign_local_ratio_pct = if total_requests == 0 {
        100.0
    } else {
        ((local_count as f64 / total_requests as f64) * 1000.0).round() / 10.0
    };
    let cache_hit_rate_pct = if total_requests == 0 {
        0.0
    } else {
        ((cache_hits as f64 / total_requests as f64) * 1000.0).round() / 10.0
    };

    FinopsReport {
        total_requests,
        total_cost_usd: (total_cost * 10000.0).round() / 10000.0,
        total_budget_usd,
        total_tokens,
        sovereign_local_ratio_pct,
        cache_hit_rate_pct,
        redacted_secrets_total: redacted_total,
        entities,
        recent_usage: usage.iter().take(50).cloned().collect(),
    }
}

/// OWASP CSV formula-injection sanitizer: prefixes any cell starting with
/// `=`, `+`, `-`, `@`, `\t`, `\r`, or `\n` with a single quote `'`, and RFC-4180 quotes it.
pub fn sanitize_csv_cell(raw: &str) -> String {
    let needs_prefix = raw
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n'));
    let safe = if needs_prefix {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) || needs_prefix {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn export_finops_csv(records: &[AiUsageRecord]) -> String {
    let mut out = String::from(
        "id,created_at,entity_path,user_id,action,provider,model,prompt_tokens,completion_tokens,estimated_cost_usd,cache_hit,sovereign_local,redacted_secrets,latency_ms\n",
    );
    for r in records {
        let cols = [
            sanitize_csv_cell(&r.id.to_string()),
            sanitize_csv_cell(&r.created_at.to_rfc3339()),
            sanitize_csv_cell(&r.entity_path),
            sanitize_csv_cell(&r.user_id.to_string()),
            sanitize_csv_cell(&r.action),
            sanitize_csv_cell(&r.provider),
            sanitize_csv_cell(&r.model),
            r.prompt_tokens.to_string(),
            r.completion_tokens.to_string(),
            format!("{:.6}", r.estimated_cost_usd),
            r.cache_hit.to_string(),
            r.sovereign_local.to_string(),
            r.redacted_secrets.to_string(),
            r.latency_ms.to_string(),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn budget_thresholds_and_owasp_csv_sanitization() {
        let pol = AiEntityPolicyRecord {
            entity_path: "/root/corp/fr/".into(),
            sovereign_only: true,
            monthly_budget_usd: 100.0,
            monthly_token_limit: 100_000,
            updated_at: Utc::now(),
        };
        assert_eq!(evaluate_budget(&pol, 50.0, 10_000), BudgetStatus::Ok);
        assert_eq!(
            evaluate_budget(&pol, 80.0, 10_000),
            BudgetStatus::Warning80Pct
        );
        assert_eq!(
            evaluate_budget(&pol, 100.0, 10_000),
            BudgetStatus::Exceeded100Pct
        );
        assert_eq!(
            evaluate_budget(&pol, 0.0, 100_000),
            BudgetStatus::Exceeded100Pct
        );

        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "\"'=CMD|' /C calc'!A0\""
        );
        assert_eq!(sanitize_csv_cell("+SUM(A1:A2)"), "\"'+SUM(A1:A2)\"");
        assert_eq!(sanitize_csv_cell("-2+3"), "\"'-2+3\"");
        assert_eq!(sanitize_csv_cell("@SUM(1,2)"), "\"'@SUM(1,2)\"");
        assert_eq!(sanitize_csv_cell("\tcmd"), "\"'\tcmd\"");
        assert_eq!(sanitize_csv_cell("normal_action"), "normal_action");

        let csv = export_finops_csv(&[AiUsageRecord {
            id: Uuid::new_v4(),
            entity_path: "/root/corp/fr/".into(),
            user_id: Uuid::new_v4(),
            action: "=HYPERLINK(\"http://evil\")".into(),
            provider: "local".into(),
            model: "llama3.2:3b".into(),
            prompt_tokens: 10,
            completion_tokens: 20,
            estimated_cost_usd: 0.0,
            cache_hit: false,
            sovereign_local: true,
            redacted_secrets: 0,
            latency_ms: 5,
            created_at: Utc::now(),
        }]);
        assert!(csv.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""));
    }
}
