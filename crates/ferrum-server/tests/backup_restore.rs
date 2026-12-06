#![forbid(unsafe_code)]

use ferrum_blobs::BlobStore;
use ferrum_blobs::store::sha256_hex;
use ferrum_core::AppConfig;
use ferrum_db::{Database, EntityScope, TicketRepo, TicketSearchFilter};
use ferrum_server::backup::{BackupManifest, run_backup, verify_audit_chain, verify_backup};
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;

#[tokio::test]
async fn backup_restore_roundtrip_preserves_db_blobs_and_audit_chain() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("live.db");
    let blobs_dir = dir.path().join("blobs");
    let backup_dir = dir.path().join("backup-snapshot");

    let mut cfg = AppConfig::default();
    cfg.database.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.storage.backend = "local".into();
    cfg.storage.local_path = blobs_dir.to_string_lossy().into_owned();

    let db = Database::connect(&cfg.database.url, 2).await.unwrap();
    let state = AppState::new(cfg.clone(), db);
    seed_demo(&state).await.unwrap();

    // Persist a test blob alongside seeded tickets + audit trail.
    let blob_meta = state
        .blobs
        .put(b"ferrum-backup-test-attachment")
        .await
        .unwrap();

    let pre_summary = verify_audit_chain(&state.db).await.unwrap();
    assert!(pre_summary.entries > 0);

    // Execute verified backup snapshot.
    let manifest = run_backup(&cfg, &state.db, &backup_dir).await.unwrap();
    assert_eq!(manifest.backend, "sqlite");
    assert_eq!(manifest.audit_entries, pre_summary.entries);
    assert_eq!(manifest.audit_tip_hash, pre_summary.tip_hash);
    assert_eq!(manifest.blob_count, 1);
    assert!(manifest.blobs_sha256.is_some());

    // Verify MANIFEST.json on disk and DB SHA-256 integrity.
    let raw_manifest = std::fs::read_to_string(backup_dir.join("MANIFEST.json")).unwrap();
    let disk_manifest: BackupManifest = serde_json::from_str(&raw_manifest).unwrap();
    assert_eq!(disk_manifest, manifest);

    let backed_up_db_path = backup_dir.join(manifest.database_file.as_ref().unwrap());
    let backed_up_db_bytes = std::fs::read(&backed_up_db_path).unwrap();
    assert_eq!(
        Some(sha256_hex(&backed_up_db_bytes)),
        manifest.database_sha256
    );

    // Restore into a fresh directory and verify audit chain, tickets, and blobs.
    let restore_dir = tempfile::tempdir().unwrap();
    let restored_db_path = restore_dir.path().join("restored.db");
    std::fs::copy(&backed_up_db_path, &restored_db_path).unwrap();

    let restored_db = Database::connect(
        &format!("sqlite://{}?mode=rw", restored_db_path.display()),
        1,
    )
    .await
    .unwrap();
    let post_summary = verify_audit_chain(&restored_db).await.unwrap();
    assert_eq!(post_summary, pre_summary);

    let restored_tickets = restored_db
        .search_tickets(&TicketSearchFilter {
            scopes: vec![EntityScope {
                path: "/root/".into(),
                recursive: true,
            }],
            limit: Some(50),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !restored_tickets.is_empty(),
        "restored DB must retain all tickets"
    );

    let restored_blob_store =
        ferrum_blobs::LocalFsBlobStore::new(backup_dir.join("blobs"), 1024 * 1024);
    let restored_blob = restored_blob_store.get(&blob_meta.sha256).await.unwrap();
    assert_eq!(restored_blob, b"ferrum-backup-test-attachment");

    // End-to-end backup verification passes on intact snapshot.
    let verified = verify_backup(&backup_dir).await.unwrap();
    assert_eq!(verified, manifest);
}

#[tokio::test]
async fn backup_skips_symlinks_and_verify_backup_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("live.db");
    let blobs_dir = dir.path().join("blobs");
    let backup_dir = dir.path().join("backup-snapshot");
    let external_secret = dir.path().join("host-secret.txt");
    std::fs::write(&external_secret, b"TOP_SECRET_OUTSIDE_BLOB_ROOT").unwrap();

    let mut cfg = AppConfig::default();
    cfg.database.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.storage.backend = "local".into();
    cfg.storage.local_path = blobs_dir.to_string_lossy().into_owned();

    let db = Database::connect(&cfg.database.url, 2).await.unwrap();
    let state = AppState::new(cfg.clone(), db);
    seed_demo(&state).await.unwrap();
    let blob_meta = state.blobs.put(b"legitimate-blob").await.unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&external_secret, blobs_dir.join("exfil-link.txt")).unwrap();

    let manifest = run_backup(&cfg, &state.db, &backup_dir).await.unwrap();
    assert_eq!(manifest.blob_count, 1);
    assert!(!backup_dir.join("blobs/exfil-link.txt").exists());
    verify_backup(&backup_dir).await.unwrap();

    // Tampering a backed-up blob must fail verify_backup.
    let backed_up_blob = backup_dir
        .join("blobs")
        .join(&blob_meta.sha256[0..2])
        .join(&blob_meta.sha256[2..4])
        .join(&blob_meta.sha256);
    let original_blob = std::fs::read(&backed_up_blob).unwrap();
    std::fs::write(&backed_up_blob, b"tampered-blob").unwrap();
    let err = verify_backup(&backup_dir).await.unwrap_err();
    assert!(
        err.contains("blobs mismatch"),
        "expected blobs mismatch error, got {err}"
    );
    std::fs::write(&backed_up_blob, original_blob).unwrap();

    // Tampering backed-up database must fail verify_backup.
    let backed_up_db = backup_dir.join(manifest.database_file.as_ref().unwrap());
    std::fs::write(&backed_up_db, b"not-a-sqlite-db").unwrap();
    let err = verify_backup(&backup_dir).await.unwrap_err();
    assert!(
        err.contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got {err}"
    );
}
