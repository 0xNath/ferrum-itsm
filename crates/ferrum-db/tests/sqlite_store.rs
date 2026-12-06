#![forbid(unsafe_code)]

mod common;

use ferrum_db::Database;

#[tokio::test]
async fn sqlite_fts_search_is_acl_first_and_never_indexes_private_followups() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::search_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_oidc_jit_upsert_and_role_resync() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::oidc_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_attachments_and_mail_lookups() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::attachments_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_cmdb_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::cmdb_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_workflows_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::workflows_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_kb_ai_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::kb_ai_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_vault_siem_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::vault_siem_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_entity_rename_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::entity_rename_scenario(&db).await;
}

#[tokio::test]
async fn sqlite_iam_repo_roundtrip() {
    let db = Database::connect("sqlite::memory:", 1).await.unwrap();
    common::iam_repo_scenario(&db).await;
}
