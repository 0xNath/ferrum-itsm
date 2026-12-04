#![forbid(unsafe_code)]

//! ACL-Before-LLM Hybrid RAG:
//! 1. Strictly filters every candidate document against `AuthorizedContext`
//!    (`entity_path` + `Public | Internal` visibility) BEFORE scoring!
//! 2. Computes pure-Rust BM25 (`k1=1.5, b=0.75`) and cosine vector similarity.
//! 3. Merges rankings via Reciprocal Rank Fusion (`1 / (60 + rank)`).

use std::collections::{HashMap, HashSet};

use ferrum_core::{AuthorizedContext, EntityPath, Permission};
use ferrum_kb::{KbVisibility, compute_text_embedding, cosine_similarity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RagDocument {
    pub article_id: Uuid,
    pub entity_path: EntityPath,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub visibility: KbVisibility,
    pub embedding: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagCitation {
    pub article_id: Uuid,
    pub title: String,
    pub slug: String,
    pub visibility: String,
    pub score: f64,
}

const RRF_K: f64 = 60.0;

/// ACL-BEFORE-LLM Hybrid Retrieval (BM25 + Cosine Vector + Reciprocal Rank Fusion).
pub fn hybrid_retrieve(
    ctx: &AuthorizedContext,
    docs: &[RagDocument],
    query: &str,
    top_k: usize,
) -> Vec<RagCitation> {
    if top_k == 0 || query.trim().is_empty() {
        return Vec::new();
    }

    // STEP 1: STRICT ACL FILTER BEFORE ANY SCORING OR PROMPT ASSEMBLY!
    let allowed: Vec<&RagDocument> = docs
        .iter()
        .filter(|doc| {
            if !ctx.can(Permission::KbRead, &doc.entity_path) {
                return false;
            }
            if doc.visibility == KbVisibility::Internal
                && !ctx.can(Permission::KbReadInternal, &doc.entity_path)
            {
                return false;
            }
            true
        })
        .collect();

    if allowed.is_empty() {
        return Vec::new();
    }

    // STEP 2: Pure-Rust BM25 scoring over ACL-filtered corpus
    let query_tokens = tokenize(query);
    if query_tokens.is_empty() {
        return Vec::new();
    }
    let tokenized_docs: Vec<Vec<String>> = allowed
        .iter()
        .map(|d| tokenize(&format!("{} {}", d.title, d.body_md)))
        .collect();

    let n = allowed.len() as f64;
    let avgdl = tokenized_docs.iter().map(|t| t.len() as f64).sum::<f64>() / n.max(1.0);

    let mut df: HashMap<&str, usize> = HashMap::new();
    for doc_toks in &tokenized_docs {
        let uniq: HashSet<&str> = doc_toks.iter().map(String::as_str).collect();
        for tok in uniq {
            *df.entry(tok).or_insert(0) += 1;
        }
    }

    let k1 = 1.5f64;
    let b = 0.75f64;
    let mut bm25_scores: Vec<(usize, f64)> = tokenized_docs
        .iter()
        .enumerate()
        .map(|(idx, doc_toks)| {
            let dl = doc_toks.len() as f64;
            let mut tf_map: HashMap<&str, usize> = HashMap::new();
            for t in doc_toks {
                *tf_map.entry(t.as_str()).or_insert(0) += 1;
            }
            let mut score = 0.0f64;
            for qt in &query_tokens {
                let tf = *tf_map.get(qt.as_str()).unwrap_or(&0) as f64;
                if tf > 0.0 {
                    let df_q = *df.get(qt.as_str()).unwrap_or(&0) as f64;
                    let idf = ((n - df_q + 0.5) / (df_q + 0.5) + 1.0).ln();
                    score += idf
                        * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgdl.max(1.0)))));
                }
            }
            (idx, score)
        })
        .collect();
    bm25_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

    // STEP 3: Pure-Rust Cosine Vector Similarity over ACL-filtered corpus
    let query_vec = compute_text_embedding(query);
    let mut vec_scores: Vec<(usize, f64)> = allowed
        .iter()
        .enumerate()
        .map(|(idx, doc)| {
            let doc_vec = if doc.embedding.is_empty() {
                compute_text_embedding(&format!("{} {}", doc.title, doc.body_md))
            } else {
                doc.embedding.clone()
            };
            (idx, f64::from(cosine_similarity(&query_vec, &doc_vec)))
        })
        .collect();
    vec_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

    // STEP 4: Reciprocal Rank Fusion (1 / (k + rank))
    let mut rrf: HashMap<usize, f64> = HashMap::new();
    for (rank, (idx, score)) in bm25_scores.iter().enumerate() {
        if *score > 0.0 {
            *rrf.entry(*idx).or_insert(0.0) += 1.0 / (RRF_K + (rank as f64) + 1.0);
        }
    }
    for (rank, (idx, score)) in vec_scores.iter().enumerate() {
        if *score > 0.05 {
            *rrf.entry(*idx).or_insert(0.0) += 1.0 / (RRF_K + (rank as f64) + 1.0);
        }
    }

    let mut ranked: Vec<(usize, f64)> = rrf.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    ranked.truncate(top_k);

    ranked
        .into_iter()
        .map(|(idx, score)| {
            let doc = allowed[idx];
            RagCitation {
                article_id: doc.article_id,
                title: doc.title.clone(),
                slug: doc.slug.clone(),
                visibility: doc.visibility.as_str().to_string(),
                score: (score * 10000.0).round() / 10000.0,
            }
        })
        .collect()
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::RoleAssignment;

    use super::*;

    #[test]
    fn rag_enforces_acl_before_scoring() {
        let fr = EntityPath::parse("/root/corp/fr/").unwrap();
        let de = EntityPath::parse("/root/corp/de/").unwrap();
        let docs = vec![
            RagDocument {
                article_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                slug: "vpn-public".into(),
                title: "WireGuard VPN Guide".into(),
                body_md: "Restart WireGuard tunnel for latency.".into(),
                visibility: KbVisibility::Public,
                embedding: compute_text_embedding("WireGuard VPN Guide Restart WireGuard tunnel"),
            },
            RagDocument {
                article_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                slug: "vpn-internal".into(),
                title: "WireGuard BGP Secret Key Runbook".into(),
                body_md: "WireGuard latency BGP internal peering secret.".into(),
                visibility: KbVisibility::Internal,
                embedding: compute_text_embedding("WireGuard BGP Secret Key Runbook latency"),
            },
            RagDocument {
                article_id: Uuid::new_v4(),
                entity_path: de,
                slug: "vpn-de".into(),
                title: "Germany WireGuard VPN".into(),
                body_md: "WireGuard latency in Berlin.".into(),
                visibility: KbVisibility::Public,
                embedding: compute_text_embedding("Germany WireGuard VPN latency Berlin"),
            },
        ];

        let req_ctx = AuthorizedContext::new(
            Uuid::new_v4(),
            "req",
            "Requester",
            vec![RoleAssignment {
                user_id: Uuid::new_v4(),
                entity_id: Uuid::new_v4(),
                entity_path: fr,
                recursive: false,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::KbRead]),
            }],
        );

        let hits = hybrid_retrieve(&req_ctx, &docs, "WireGuard latency BGP secret", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].slug, "vpn-public");
    }
}
