#![forbid(unsafe_code)]

//! ACL-Scoped Bounded LRU + TTL Prompt Cache.
//! Cache keys hash `(user_id, sorted entity_scopes, can_read_private, sovereign_only, model, action, normalized_prompt)`
//! so cached LLM answers NEVER leak across users, entities, or visibility levels.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ferrum_core::{AuthorizedContext, EntityPath, Permission};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclFingerprint {
    pub user_id: String,
    pub entity_scopes: Vec<String>,
    pub can_read_private: bool,
    pub can_read_internal_kb: bool,
}

impl AclFingerprint {
    pub fn from_context(ctx: &AuthorizedContext, target_entity_path: &EntityPath) -> Self {
        let mut scopes: Vec<String> = ctx
            .assignments
            .iter()
            .map(|a| {
                let perms: Vec<&str> = a.permissions.iter().map(Permission::as_str).collect();
                format!(
                    "{}:{}:{}",
                    a.entity_path.as_str(),
                    if a.recursive { "R" } else { "E" },
                    perms.join(",")
                )
            })
            .collect();
        scopes.sort();
        scopes.dedup();

        Self {
            user_id: ctx.user_id.to_string(),
            entity_scopes: scopes,
            can_read_private: ctx.can(Permission::TicketReadPrivate, target_entity_path),
            can_read_internal_kb: ctx.can(Permission::KbReadInternal, target_entity_path),
        }
    }

    pub fn canonical_string(&self) -> String {
        format!(
            "u={}|p={}|i={}|s={}",
            self.user_id,
            self.can_read_private,
            self.can_read_internal_kb,
            self.entity_scopes.join(";")
        )
    }
}

pub fn compute_cache_key(
    acl: &AclFingerprint,
    sovereign_only: bool,
    model: &str,
    action: &str,
    prompt: &str,
) -> String {
    let normalized_prompt: String = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut hasher = Sha256::new();
    hasher.update(acl.canonical_string().as_bytes());
    hasher.update(b"|");
    hasher.update(if sovereign_only { b"sov=1" } else { b"sov=0" });
    hasher.update(b"|");
    hasher.update(model.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_prompt.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
}

impl CacheStats {
    pub fn hit_rate_pct(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry<V> {
    value: V,
    expires_at: Instant,
}

#[derive(Debug)]
struct CacheInner<V> {
    map: HashMap<String, CacheEntry<V>>,
    lru: VecDeque<String>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

#[derive(Debug)]
pub struct AclScopedCache<V> {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<CacheInner<V>>,
}

impl<V: Clone> AclScopedCache<V> {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                lru: VecDeque::new(),
                hits: 0,
                misses: 0,
                evictions: 0,
            }),
        }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(entry) = g.map.get(key) {
            if entry.expires_at > now {
                let val = entry.value.clone();
                g.hits += 1;
                if let Some(pos) = g.lru.iter().position(|k| k == key) {
                    g.lru.remove(pos);
                }
                g.lru.push_back(key.to_string());
                return Some(val);
            }
            // Expired
            g.map.remove(key);
            if let Some(pos) = g.lru.iter().position(|k| k == key) {
                g.lru.remove(pos);
            }
            g.evictions += 1;
        }
        g.misses += 1;
        None
    }

    pub fn put(&self, key: String, value: V) {
        let mut g = self.inner.lock().unwrap();
        if g.map.contains_key(&key) {
            if let Some(pos) = g.lru.iter().position(|k| k == &key) {
                g.lru.remove(pos);
            }
        } else if g.map.len() >= self.max_entries
            && let Some(oldest) = g.lru.pop_front()
        {
            g.map.remove(&oldest);
            g.evictions += 1;
        }
        g.lru.push_back(key.clone());
        g.map.insert(
            key,
            CacheEntry {
                value,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }

    pub fn stats(&self) -> CacheStats {
        let g = self.inner.lock().unwrap();
        CacheStats {
            hits: g.hits,
            misses: g.misses,
            evictions: g.evictions,
            entries: g.map.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::RoleAssignment;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn cache_prevents_cross_acl_and_cross_user_leakage() {
        let fr = EntityPath::parse("/root/corp/fr/").unwrap();
        let tech_ctx = AuthorizedContext::new(
            Uuid::new_v4(),
            "tech",
            "Tech",
            vec![RoleAssignment {
                user_id: Uuid::new_v4(),
                entity_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::KbRead,
                    Permission::KbReadInternal,
                    Permission::TicketReadPrivate,
                    Permission::AiUse,
                ]),
            }],
        );
        let req_ctx = AuthorizedContext::new(
            Uuid::new_v4(),
            "req",
            "Requester",
            vec![RoleAssignment {
                user_id: Uuid::new_v4(),
                entity_id: Uuid::new_v4(),
                entity_path: fr.clone(),
                recursive: false,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::KbRead, Permission::AiUse]),
            }],
        );

        let k_tech = compute_cache_key(
            &AclFingerprint::from_context(&tech_ctx, &fr),
            true,
            "llama3.2:3b",
            "summarize_ticket",
            "VPN latency spike",
        );
        let k_req = compute_cache_key(
            &AclFingerprint::from_context(&req_ctx, &fr),
            true,
            "llama3.2:3b",
            "summarize_ticket",
            "VPN latency spike",
        );
        let k_tech_hybrid = compute_cache_key(
            &AclFingerprint::from_context(&tech_ctx, &fr),
            false,
            "llama3.2:3b",
            "summarize_ticket",
            "VPN latency spike",
        );

        assert_ne!(k_tech, k_req);
        assert_ne!(k_tech, k_tech_hybrid);

        let cache = AclScopedCache::new(2, Duration::from_secs(60));
        cache.put(k_tech.clone(), "INTERNAL BGP ANSWER".to_string());

        // Requester MUST get a cache miss and NEVER receive the technician's cached answer!
        assert_eq!(cache.get(&k_req), None);
        assert_eq!(cache.get(&k_tech).as_deref(), Some("INTERNAL BGP ANSWER"));
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }
}
