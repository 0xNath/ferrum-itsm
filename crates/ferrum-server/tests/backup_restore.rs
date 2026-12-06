#![forbid(unsafe_code)]

use ferrum_blobs::BlobStore;
use ferrum_blobs::store::sha256_hex;
use ferrum_core::AppConfig;
use ferrum_db::{Database, EntityScope, TicketRepo, TicketSearchFilter};
use ferrum_server::backup::{BackupManifest, run_backup, verify_audit_chain};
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
}
