#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use chrono::Utc;
use ferrum_blobs::store::sha256_hex;
use ferrum_core::audit::GENESIS_HASH;
use ferrum_core::{AppConfig, HashChain};
use ferrum_db::{AuditRepo, Database};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifySummary {
    pub entries: usize,
    pub tip_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: String,
    pub created_at: String,
    pub backend: String,
    pub audit_entries: usize,
    pub audit_tip_hash: String,
    pub database_file: Option<String>,
    pub database_sha256: Option<String>,
    pub blob_count: usize,
    pub blobs_sha256: Option<String>,
}

/// Loads the full `audit_log` and verifies sequential SHA-256 hash-chain integrity.
pub async fn verify_audit_chain(db: &Database) -> Result<AuditVerifySummary, String> {
    let entries = db
        .list_audit_entries()
        .await
        .map_err(|e| format!("failed to load audit_log: {e}"))?;
    HashChain::verify(&entries).map_err(|e| format!("audit hash chain invalid: {e}"))?;
    let tip_hash = entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    Ok(AuditVerifySummary {
        entries: entries.len(),
        tip_hash,
    })
}

fn collect_files_sorted(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn copy_local_blobs(src: &Path, dst: &Path) -> Result<(usize, Option<String>), String> {
    if !src.exists() {
        return Ok((0, None));
    }
    let files = collect_files_sorted(src)?;
    if files.is_empty() {
        std::fs::create_dir_all(dst)
            .map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
        return Ok((0, None));
    }
    std::fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;

    let mut digest_input = String::new();
    for file_path in &files {
        let rel = file_path
            .strip_prefix(src)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        let target = dst.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let bytes = std::fs::read(file_path)
            .map_err(|e| format!("failed to read blob {}: {e}", file_path.display()))?;
        std::fs::write(&target, &bytes)
            .map_err(|e| format!("failed to write blob {}: {e}", target.display()))?;
        digest_input.push_str(&rel.to_string_lossy());
        digest_input.push(':');
        digest_input.push_str(&sha256_hex(&bytes));
        digest_input.push('\n');
    }
    Ok((files.len(), Some(sha256_hex(digest_input.as_bytes()))))
}

/// Verifies the audit chain, snapshots SQLite (via `VACUUM INTO`) and local `BlobStore`,
/// and writes a deterministic `MANIFEST.json` into `output_dir`.
pub async fn run_backup(
    config: &AppConfig,
    db: &Database,
    output_dir: &Path,
) -> Result<BackupManifest, String> {
    let audit = verify_audit_chain(db).await?;
    std::fs::create_dir_all(output_dir)
        .map_err(|e| format!("failed to create backup directory: {e}"))?;

    let (database_file, database_sha256) = if db.backend_name() == "sqlite" {
        let db_filename = "ferrum-itsm.db".to_string();
        let db_dest = output_dir.join(&db_filename);
        db.sqlite_backup_to(&db_dest)
            .await
            .map_err(|e| format!("SQLite backup failed: {e}"))?;
        let db_bytes =
            std::fs::read(&db_dest).map_err(|e| format!("failed to read backed-up DB: {e}"))?;
        (Some(db_filename), Some(sha256_hex(&db_bytes)))
    } else {
        (None, None)
    };

    let (blob_count, blobs_sha256) = if config.storage.backend == "local" {
        copy_local_blobs(
            Path::new(&config.storage.local_path),
            &output_dir.join("blobs"),
        )?
    } else {
        (0, None)
    };

    let manifest = BackupManifest {
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: Utc::now().to_rfc3339(),
        backend: db.backend_name().to_string(),
        audit_entries: audit.entries,
        audit_tip_hash: audit.tip_hash,
        database_file,
        database_sha256,
        blob_count,
        blobs_sha256,
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("failed to serialize MANIFEST.json: {e}"))?;
    std::fs::write(
        output_dir.join("MANIFEST.json"),
        format!("{manifest_json}\n"),
    )
    .map_err(|e| format!("failed to write MANIFEST.json: {e}"))?;

    Ok(manifest)
}
