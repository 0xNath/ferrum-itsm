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
            // Use lstat-backed file_type() and explicitly skip symlinks so an attacker-planted
            // symlink in the blob directory can never exfiltrate host files or cause loops.
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type error for {}: {e}", entry.path().display()))?;
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn process_local_blobs(src: &Path, dst: Option<&Path>) -> Result<(usize, Option<String>), String> {
    if !src.exists() {
        return Ok((0, None));
    }
    let files = collect_files_sorted(src)?;
    if files.is_empty() {
        if let Some(dst_dir) = dst {
            std::fs::create_dir_all(dst_dir)
                .map_err(|e| format!("failed to create {}: {e}", dst_dir.display()))?;
        }
        return Ok((0, None));
    }
    if let Some(dst_dir) = dst {
        std::fs::create_dir_all(dst_dir)
            .map_err(|e| format!("failed to create {}: {e}", dst_dir.display()))?;
    }

    let mut digest_input = String::new();
    for file_path in &files {
        let rel = file_path
            .strip_prefix(src)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        let bytes = std::fs::read(file_path)
            .map_err(|e| format!("failed to read blob {}: {e}", file_path.display()))?;
        if let Some(dst_dir) = dst {
            let target = dst_dir.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
            std::fs::write(&target, &bytes)
                .map_err(|e| format!("failed to write blob {}: {e}", target.display()))?;
        }
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        digest_input.push_str(&rel_norm);
        digest_input.push(':');
        digest_input.push_str(&sha256_hex(&bytes));
        digest_input.push('\n');
    }
    Ok((files.len(), Some(sha256_hex(digest_input.as_bytes()))))
}

/// Verifies the audit chain, snapshots SQLite (via `VACUUM INTO`) and local `BlobStore`,
/// and writes a deterministic `MANIFEST.json` atomically into `output_dir`.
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
        process_local_blobs(
            Path::new(&config.storage.local_path),
            Some(&output_dir.join("blobs")),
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
    let tmp_manifest = output_dir.join(".MANIFEST.json.tmp");
    let final_manifest = output_dir.join("MANIFEST.json");
    std::fs::write(&tmp_manifest, format!("{manifest_json}\n"))
        .map_err(|e| format!("failed to write temporary manifest: {e}"))?;
    if let Err(err) = std::fs::rename(&tmp_manifest, &final_manifest) {
        let _ = std::fs::remove_file(&tmp_manifest);
        return Err(format!("failed to finalize MANIFEST.json: {err}"));
    }

    Ok(manifest)
}

/// Verifies a backup snapshot directory end-to-end: parses `MANIFEST.json`, validates the
/// database SHA-256 and audit hash chain (on a temporary copy so the snapshot is untouched),
/// and verifies blob count and aggregate SHA-256 digest.
pub async fn verify_backup(backup_dir: &Path) -> Result<BackupManifest, String> {
    let manifest_raw = std::fs::read_to_string(backup_dir.join("MANIFEST.json"))
        .map_err(|e| format!("failed to read MANIFEST.json: {e}"))?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| format!("failed to parse MANIFEST.json: {e}"))?;

    if let Some(ref db_file) = manifest.database_file {
        if db_file.is_empty()
            || db_file.contains('/')
            || db_file.contains('\\')
            || db_file.contains("..")
        {
            return Err(format!("invalid manifest database_file '{db_file}'"));
        }
        let db_path = backup_dir.join(db_file);
        let db_bytes = std::fs::read(&db_path)
            .map_err(|e| format!("failed to read backup database {}: {e}", db_path.display()))?;
        let actual_db_sha = sha256_hex(&db_bytes);
        if manifest.database_sha256.as_deref() != Some(actual_db_sha.as_str()) {
            return Err(format!(
                "backup database SHA-256 mismatch (expected {:?}, got {actual_db_sha})",
                manifest.database_sha256
            ));
        }

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let tmp_dir = std::env::temp_dir().join(format!("ferrum-verify-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("failed to create temp dir for DB verification: {e}"))?;
        let _guard = TempDirGuard(tmp_dir.clone());
        let tmp_db = tmp_dir.join("verify.db");
        std::fs::write(&tmp_db, &db_bytes)
            .map_err(|e| format!("failed to stage backup DB for verification: {e}"))?;
        let db = Database::connect(&format!("sqlite://{}?mode=rw", tmp_db.display()), 1)
            .await
            .map_err(|e| format!("failed to open backup database: {e}"))?;
        let audit = verify_audit_chain(&db).await?;
        if audit.entries != manifest.audit_entries || audit.tip_hash != manifest.audit_tip_hash {
            return Err(format!(
                "audit chain metadata mismatch: manifest=({}, {}), actual=({}, {})",
                manifest.audit_entries, manifest.audit_tip_hash, audit.entries, audit.tip_hash
            ));
        }
    }

    if let Some(ref expected_blobs_sha) = manifest.blobs_sha256 {
        let blobs_dir = backup_dir.join("blobs");
        if !blobs_dir.is_dir() {
            return Err(format!(
                "backup blobs directory {} missing",
                blobs_dir.display()
            ));
        }
        let (actual_count, actual_blobs_sha) = process_local_blobs(&blobs_dir, None)?;
        if actual_count != manifest.blob_count
            || actual_blobs_sha.as_deref() != Some(expected_blobs_sha.as_str())
        {
            return Err(format!(
                "backup blobs mismatch: manifest=({}, {expected_blobs_sha}), actual=({actual_count}, {:?})",
                manifest.blob_count, actual_blobs_sha
            ));
        }
    } else if manifest.blob_count != 0 {
        return Err("manifest has non-zero blob_count without blobs_sha256".into());
    }

    Ok(manifest)
}
