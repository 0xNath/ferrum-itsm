#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditError {
    #[error("audit chain broken at entry {entry_id}: expected prev_hash {expected}, got {actual}")]
    BrokenPrevHash {
        entry_id: Uuid,
        expected: String,
        actual: String,
    },
    #[error("audit entry {entry_id} hash mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        entry_id: Uuid,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: Uuid,
    pub seq: i64,
    pub actor_id: Option<Uuid>,
    pub entity_path: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub payload_json: String,
    pub created_at: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub struct HashChain;

impl HashChain {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        id: Uuid,
        seq: i64,
        actor_id: Option<Uuid>,
        entity_path: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        payload_json: &str,
        created_at: DateTime<Utc>,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(id.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(seq.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(
            actor_id
                .map(|u| u.to_string())
                .unwrap_or_default()
                .as_bytes(),
        );
        hasher.update(b"|");
        hasher.update(entity_path.as_bytes());
        hasher.update(b"|");
        hasher.update(action.as_bytes());
        hasher.update(b"|");
        hasher.update(target_type.as_bytes());
        hasher.update(b"|");
        hasher.update(target_id.as_bytes());
        hasher.update(b"|");
        hasher.update(payload_json.as_bytes());
        hasher.update(b"|");
        // Use microsecond precision so SHA-256 hashes round-trip identically
        // across SQLite TEXT and PostgreSQL TIMESTAMPTZ (6 fractional digits).
        hasher.update(created_at.timestamp_micros().to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(prev_hash.as_bytes());
        hex::encode(hasher.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        seq: i64,
        prev_hash: &str,
        actor_id: Option<Uuid>,
        entity_path: impl Into<String>,
        action: impl Into<String>,
        target_type: impl Into<String>,
        target_id: impl Into<String>,
        payload_json: impl Into<String>,
        created_at: DateTime<Utc>,
    ) -> AuditEntry {
        let id = Uuid::new_v4();
        let entity_path = entity_path.into();
        let action = action.into();
        let target_type = target_type.into();
        let target_id = target_id.into();
        let payload_json = payload_json.into();
        let entry_hash = Self::compute_hash(
            id,
            seq,
            actor_id,
            &entity_path,
            &action,
            &target_type,
            &target_id,
            &payload_json,
            created_at,
            prev_hash,
        );
        AuditEntry {
            id,
            seq,
            actor_id,
            entity_path,
            action,
            target_type,
            target_id,
            payload_json,
            created_at,
            prev_hash: prev_hash.to_string(),
            entry_hash,
        }
    }

    pub fn verify(entries: &[AuditEntry]) -> Result<(), AuditError> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for entry in entries {
            if entry.prev_hash != expected_prev {
                return Err(AuditError::BrokenPrevHash {
                    entry_id: entry.id,
                    expected: expected_prev,
                    actual: entry.prev_hash.clone(),
                });
            }
            let computed = Self::compute_hash(
                entry.id,
                entry.seq,
                entry.actor_id,
                &entry.entity_path,
                &entry.action,
                &entry.target_type,
                &entry.target_id,
                &entry.payload_json,
                entry.created_at,
                &entry.prev_hash,
            );
            if entry.entry_hash != computed {
                return Err(AuditError::HashMismatch {
                    entry_id: entry.id,
                    expected: computed,
                    actual: entry.entry_hash.clone(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_valid_and_detects_tampering() {
        let e1 = HashChain::append(
            1,
            GENESIS_HASH,
            None,
            "/root/",
            "ticket.create",
            "ticket",
            "t1",
            "{}",
            Utc::now(),
        );
        let e2 = HashChain::append(
            2,
            &e1.entry_hash,
            None,
            "/root/",
            "ticket.update",
            "ticket",
            "t1",
            "{\"status\":\"Assigned\"}",
            Utc::now(),
        );
        assert!(HashChain::verify(&[e1.clone(), e2.clone()]).is_ok());

        let mut tampered = e1.clone();
        tampered.payload_json = "{\"tampered\":true}".to_string();
        assert!(matches!(
            HashChain::verify(&[tampered, e2.clone()]),
            Err(AuditError::HashMismatch { .. })
        ));

        // PostgreSQL TIMESTAMPTZ truncates timestamps to microsecond precision;
        // verify hash chain remains valid after sub-microsecond truncation.
        let mut pg_roundtrip = e1;
        pg_roundtrip.created_at =
            DateTime::<Utc>::from_timestamp_micros(pg_roundtrip.created_at.timestamp_micros())
                .unwrap();
        assert!(HashChain::verify(&[pg_roundtrip, e2]).is_ok());
    }
}
