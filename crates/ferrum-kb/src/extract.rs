#![forbid(unsafe_code)]

//! Zero-egress local text extraction for text/markdown/log attachments and
//! deterministic pure-Rust feature-hashing embeddings for hybrid vector RAG.

use ferrum_blobs::is_scannable_text;

pub const EMBEDDING_DIM: usize = 64;
const MAX_EXTRACTED_CHARS: usize = 64 * 1024;

/// Extracts clean UTF-8 text locally (zero external calls) from supported text,
/// Markdown, config, or log attachments. Returns `None` for unsupported binary formats.
pub fn extract_text_from_attachment(
    filename: &str,
    content_type: &str,
    bytes: &[u8],
) -> Option<String> {
    if !is_scannable_text(filename, content_type) {
        return None;
    }
    let raw = String::from_utf8_lossy(bytes);
    let mut cleaned = String::with_capacity(raw.len().min(MAX_EXTRACTED_CHARS));
    for ch in raw.chars() {
        if cleaned.len() >= MAX_EXTRACTED_CHARS {
            break;
        }
        if ch == '\n' || ch == '\t' || (!ch.is_control()) {
            cleaned.push(ch);
        }
    }
    Some(cleaned.trim().to_string())
}

/// Computes a deterministic 64-dimensional L2-normalized feature-hashing embedding
/// from tokens and character trigrams (pure Rust, zero external model dependency).
pub fn compute_text_embedding(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; EMBEDDING_DIM];
    let lower = text.to_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
        .collect();

    if tokens.is_empty() {
        return vec;
    }

    for tok in &tokens {
        // Whole-token feature (higher weight)
        let h = fnv1a_64(tok.as_bytes());
        let idx = (h as usize) % EMBEDDING_DIM;
        let sign = if (h >> 63) == 0 { 1.0f32 } else { -1.0f32 };
        vec[idx] += 2.0 * sign;

        // Character trigram features for morphological / typo resilience
        let bytes = tok.as_bytes();
        if bytes.len() >= 3 {
            for win in bytes.windows(3) {
                let gh = fnv1a_64(win);
                let gidx = (gh as usize) % EMBEDDING_DIM;
                let gsign = if (gh >> 63) == 0 { 1.0f32 } else { -1.0f32 };
                vec[gidx] += 0.5 * gsign;
            }
        }
    }

    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

/// Computes cosine similarity in `[-1.0, 1.0]` between two embedding vectors.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-8 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_markdown_and_rejects_binary() {
        let md = extract_text_from_attachment(
            "runbook.md",
            "text/markdown",
            b"# VPN Reset\nRun `wg-quick up wg0`\0",
        )
        .unwrap();
        assert_eq!(md, "# VPN Reset\nRun `wg-quick up wg0`");

        assert!(
            extract_text_from_attachment("photo.png", "image/png", &[0x89, 0x50, 0x4E, 0x47])
                .is_none()
        );
    }

    #[test]
    fn embeddings_rank_related_text_higher() {
        let q = compute_text_embedding("wireguard vpn gateway latency");
        let rel = compute_text_embedding("WireGuard VPN troubleshooting and gateway latency fix");
        let unrel = compute_text_embedding("PostgreSQL 16 streaming replication backup");
        assert!(cosine_similarity(&q, &rel) > cosine_similarity(&q, &unrel));
    }
}
