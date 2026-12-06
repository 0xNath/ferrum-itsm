#![forbid(unsafe_code)]

use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrum_core::audit::{GENESIS_HASH, HashChain};
use ferrum_core::{AuditEntry, Entity, EntityPath, Role, RoleAssignment};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use uuid::Uuid;

use crate::repo::{
    AiEntityPolicyRecord, AiRepo, AiUsageRecord, AttachmentRecord, AttachmentRepo, AuditRepo,
    CiItemRecord, CiRelationRecord, CiTypeRecord, CmdbRepo, DbError, DriftFindingRecord,
    EntityRepo, EntityScope, FollowupRecord, FormDefinitionRecord, FreezeWindowRecord,
    KbArticleRecord, KbRepo, KbRevisionRecord, KbSearchFilter, NewAuditEntry, OidcAssignmentInput,
    OidcUpsertOutcome, OidcUserUpsert, ProjectRecord, QuickView, RoleAssignmentRecord,
    SSO_PASSWORD_MARKER, SiemLegalHoldRecord, SiemRepo, TERMINAL_STATUSES, TicketRecord,
    TicketRepo, TicketSearchFilter, UserRecord, UserRepo, VaultRepo, VaultSecretRecord,
    WorkflowApprovalRecord, WorkflowDefinitionRecord, WorkflowInstanceRecord, WorkflowRepo,
    parse_permissions_json, sanitize_username, search_tokens, serialize_permissions_json,
};

static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, DbError> {
        let opts = SqliteConnectOptions::from_str(url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .synchronous(SqliteSynchronous::Normal)
            .pragma("cache_size", "-32000")
            .pragma("temp_store", "MEMORY");
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections.max(1))
            .acquire_timeout(Duration::from_secs(10))
            .idle_timeout(Duration::from_secs(300))
            .connect_with(opts)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    pub async fn connect_in_memory() -> Result<Self, DbError> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub async fn migrate(&self) -> Result<(), DbError> {
        SQLITE_MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Creates an atomic, self-contained SQLite backup snapshot at `dest` via `VACUUM INTO`.
    pub async fn backup_to(&self, dest: &std::path::Path) -> Result<(), DbError> {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| DbError::Integrity(format!("create backup dir: {e}")))?;
        }
        if dest.exists() {
            std::fs::remove_file(dest)
                .map_err(|e| DbError::Integrity(format!("remove existing backup file: {e}")))?;
        }
        let dest_str = dest
            .to_str()
            .ok_or_else(|| DbError::Integrity("backup path is not valid UTF-8".into()))?;
        sqlx::query("VACUUM INTO ?")
            .bind(dest_str)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn parse_uuid(s: &str) -> Result<Uuid, DbError> {
    Uuid::parse_str(s).map_err(|e| DbError::Integrity(format!("invalid uuid '{s}': {e}")))
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>, DbError> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| DbError::Integrity(format!("invalid timestamp '{s}': {e}")))
}

#[async_trait]
impl EntityRepo for SqliteStore {
    async fn create_entity(&self, entity: &Entity) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO entities (id, parent_id, slug, name, path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(entity.id.to_string())
        .bind(entity.parent_id.map(|u| u.to_string()))
        .bind(&entity.slug)
        .bind(&entity.name)
        .bind(entity.path.as_str())
        .bind(entity.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_entity(&self, id: Uuid) -> Result<Option<Entity>, DbError> {
        let row = sqlx::query(
            "SELECT id, parent_id, slug, name, path, created_at FROM entities WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_entity).transpose()
    }

    async fn get_entity_by_path(&self, path: &str) -> Result<Option<Entity>, DbError> {
        let row = sqlx::query(
            "SELECT id, parent_id, slug, name, path, created_at FROM entities WHERE path = ?1",
        )
        .bind(path)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_entity).transpose()
    }

    async fn list_entities(&self) -> Result<Vec<Entity>, DbError> {
        let rows = sqlx::query(
            "SELECT id, parent_id, slug, name, path, created_at FROM entities ORDER BY path ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_entity).collect()
    }

    async fn update_entity_name(&self, id: Uuid, name: &str) -> Result<bool, DbError> {
        let res = sqlx::query("UPDATE entities SET name = ?1 WHERE id = ?2")
            .bind(name)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}

fn row_to_entity(row: sqlx::sqlite::SqliteRow) -> Result<Entity, DbError> {
    let id = parse_uuid(row.try_get::<String, _>("id")?.as_str())?;
    let parent_id = row
        .try_get::<Option<String>, _>("parent_id")?
        .map(|s| parse_uuid(&s))
        .transpose()?;
    let path_str: String = row.try_get("path")?;
    let path = EntityPath::parse(&path_str).map_err(|e| DbError::Integrity(e.to_string()))?;
    Ok(Entity {
        id,
        parent_id,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        path,
        created_at: parse_dt(row.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl UserRepo for SqliteStore {
    async fn upsert_oidc_user(&self, input: &OidcUserUpsert) -> Result<OidcUpsertOutcome, DbError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = Utc::now();
        let now_s = now.to_rfc3339();

        let existing: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM user_identities WHERE provider = ?1 AND subject = ?2",
        )
        .bind(&input.provider)
        .bind(&input.subject)
        .fetch_optional(&mut *tx)
        .await?;

        let (user_id, created) = if let Some(uid) = existing {
            let user_id = parse_uuid(&uid)?;
            sqlx::query("UPDATE users SET display_name = ?2, email = ?3 WHERE id = ?1")
                .bind(&uid)
                .bind(&input.display_name)
                .bind(&input.email)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE user_identities SET last_login_at = ?3 WHERE provider = ?1 AND subject = ?2",
            )
            .bind(&input.provider)
            .bind(&input.subject)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            (user_id, false)
        } else {
            let base = sanitize_username(&input.username_hint);
            let mut username = base.clone();
            while sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE username = ?1")
                .bind(&username)
                .fetch_one(&mut *tx)
                .await?
                > 0
            {
                username = format!("{base}-{}", &Uuid::new_v4().simple().to_string()[..6]);
            }
            let user_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, display_name, email, password_hash, active, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            )
            .bind(user_id.to_string())
            .bind(&username)
            .bind(&input.display_name)
            .bind(&input.email)
            .bind(SSO_PASSWORD_MARKER)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO user_identities (provider, subject, user_id, created_at, last_login_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
            )
            .bind(&input.provider)
            .bind(&input.subject)
            .bind(user_id.to_string())
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            (user_id, true)
        };

        // Resolve the desired SSO-managed grants.
        let mut desired: Vec<(String, String, bool, OidcAssignmentInput)> = Vec::new();
        let mut skipped = Vec::new();
        for a in &input.assignments {
            let entity: Option<String> =
                sqlx::query_scalar("SELECT id FROM entities WHERE path = ?1")
                    .bind(&a.entity_path)
                    .fetch_optional(&mut *tx)
                    .await?;
            let role: Option<String> = sqlx::query_scalar("SELECT id FROM roles WHERE name = ?1")
                .bind(&a.role_name)
                .fetch_optional(&mut *tx)
                .await?;
            match (entity, role) {
                (Some(e), Some(r)) => desired.push((e, r, a.recursive, a.clone())),
                (None, _) => skipped.push(format!("unknown entity '{}'", a.entity_path)),
                (_, None) => skipped.push(format!("unknown role '{}'", a.role_name)),
            }
        }

        let current_rows = sqlx::query(
            "SELECT entity_id, role_id, recursive FROM role_assignments
             WHERE user_id = ?1 AND source = 'oidc'",
        )
        .bind(user_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
        let mut current: Vec<(String, String, bool)> = Vec::new();
        for r in current_rows {
            current.push((
                r.try_get("entity_id")?,
                r.try_get("role_id")?,
                r.try_get::<i64, _>("recursive")? != 0,
            ));
        }
        current.sort();
        let mut wanted: Vec<(String, String, bool)> = desired
            .iter()
            .map(|(e, r, rec, _)| (e.clone(), r.clone(), *rec))
            .collect();
        wanted.sort();
        wanted.dedup();
        let assignments_changed = current != wanted;

        if assignments_changed {
            sqlx::query("DELETE FROM role_assignments WHERE user_id = ?1 AND source = 'oidc'")
                .bind(user_id.to_string())
                .execute(&mut *tx)
                .await?;
            for (e, r, rec, _) in &desired {
                sqlx::query(
                    "INSERT INTO role_assignments (id, user_id, entity_id, recursive, role_id, source)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'oidc')
                     ON CONFLICT (user_id, entity_id, role_id) DO NOTHING",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(user_id.to_string())
                .bind(e)
                .bind(if *rec { 1i64 } else { 0i64 })
                .bind(r)
                .execute(&mut *tx)
                .await?;
            }
        }

        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        let user = row_to_user(row)?;
        tx.commit().await?;

        Ok(OidcUpsertOutcome {
            user,
            created,
            assignments_changed,
            applied: desired.into_iter().map(|d| d.3).collect(),
            skipped,
        })
    }

    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO users (id, username, display_name, email, password_hash, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(user.id.to_string())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(if user.active { 1i64 } else { 0i64 })
        .bind(user.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    async fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE username = ?1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE lower(email) = lower(?1)",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    async fn list_users(&self) -> Result<Vec<UserRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users ORDER BY username ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_user).collect()
    }

    async fn update_user_profile(
        &self,
        id: Uuid,
        display_name: &str,
        email: &str,
        active: bool,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE users SET display_name = ?1, email = ?2, active = ?3 WHERE id = ?4",
        )
        .bind(display_name)
        .bind(email)
        .bind(if active { 1i64 } else { 0i64 })
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn update_user_password(&self, id: Uuid, password_hash: &str) -> Result<bool, DbError> {
        let res = sqlx::query("UPDATE users SET password_hash = ?1 WHERE id = ?2")
            .bind(password_hash)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_role(&self, role: &Role) -> Result<(), DbError> {
        let perms_json = serialize_permissions_json(&role.permissions)?;
        sqlx::query("INSERT INTO roles (id, name, permissions_json) VALUES (?1, ?2, ?3)")
            .bind(role.id.to_string())
            .bind(&role.name)
            .bind(perms_json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_role_by_name(&self, name: &str) -> Result<Option<Role>, DbError> {
        let row = sqlx::query("SELECT id, name, permissions_json FROM roles WHERE name = ?1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_role).transpose()
    }

    async fn get_role_by_id(&self, id: Uuid) -> Result<Option<Role>, DbError> {
        let row = sqlx::query("SELECT id, name, permissions_json FROM roles WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_role).transpose()
    }

    async fn list_roles(&self) -> Result<Vec<Role>, DbError> {
        let rows = sqlx::query("SELECT id, name, permissions_json FROM roles ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_role).collect()
    }

    async fn assign_role(
        &self,
        user_id: Uuid,
        entity_id: Uuid,
        role_id: Uuid,
        recursive: bool,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO role_assignments (id, user_id, entity_id, recursive, role_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(user_id.to_string())
        .bind(entity_id.to_string())
        .bind(if recursive { 1i64 } else { 0i64 })
        .bind(role_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_role_assignments(&self, user_id: Uuid) -> Result<Vec<RoleAssignment>, DbError> {
        let rows = sqlx::query(
            "SELECT ra.user_id, ra.entity_id, e.path AS entity_path, ra.recursive, ra.role_id, r.permissions_json
             FROM role_assignments ra
             JOIN entities e ON e.id = ra.entity_id
             JOIN roles r ON r.id = ra.role_id
             WHERE ra.user_id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let path_str: String = row.try_get("entity_path")?;
            let entity_path =
                EntityPath::parse(&path_str).map_err(|e| DbError::Integrity(e.to_string()))?;
            let perms =
                parse_permissions_json(row.try_get::<String, _>("permissions_json")?.as_str())?;
            out.push(RoleAssignment {
                user_id: parse_uuid(row.try_get::<String, _>("user_id")?.as_str())?,
                entity_id: parse_uuid(row.try_get::<String, _>("entity_id")?.as_str())?,
                entity_path,
                recursive: row.try_get::<i64, _>("recursive")? != 0,
                role_id: parse_uuid(row.try_get::<String, _>("role_id")?.as_str())?,
                permissions: perms,
            });
        }
        Ok(out)
    }

    async fn list_all_role_assignments(&self) -> Result<Vec<RoleAssignmentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT ra.id, ra.user_id, ra.entity_id, e.path AS entity_path,
                    ra.role_id, r.name AS role_name, ra.recursive, ra.source
             FROM role_assignments ra
             JOIN entities e ON e.id = ra.entity_id
             JOIN roles r ON r.id = ra.role_id
             ORDER BY e.path ASC, r.name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(row_to_role_assignment_record)
            .collect()
    }

    async fn get_role_assignment(&self, id: Uuid) -> Result<Option<RoleAssignmentRecord>, DbError> {
        let row = sqlx::query(
            "SELECT ra.id, ra.user_id, ra.entity_id, e.path AS entity_path,
                    ra.role_id, r.name AS role_name, ra.recursive, ra.source
             FROM role_assignments ra
             JOIN entities e ON e.id = ra.entity_id
             JOIN roles r ON r.id = ra.role_id
             WHERE ra.id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_role_assignment_record).transpose()
    }

    async fn delete_role_assignment(&self, id: Uuid) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM role_assignments WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}

fn row_to_role(r: sqlx::sqlite::SqliteRow) -> Result<Role, DbError> {
    let id = parse_uuid(r.try_get::<String, _>("id")?.as_str())?;
    let perms = parse_permissions_json(r.try_get::<String, _>("permissions_json")?.as_str())?;
    Ok(Role {
        id,
        name: r.try_get("name")?,
        permissions: perms,
    })
}

fn row_to_role_assignment_record(
    r: sqlx::sqlite::SqliteRow,
) -> Result<RoleAssignmentRecord, DbError> {
    Ok(RoleAssignmentRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        user_id: parse_uuid(r.try_get::<String, _>("user_id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        role_id: parse_uuid(r.try_get::<String, _>("role_id")?.as_str())?,
        role_name: r.try_get("role_name")?,
        recursive: r.try_get::<i64, _>("recursive")? != 0,
        source: r.try_get("source")?,
    })
}

fn row_to_user(row: sqlx::sqlite::SqliteRow) -> Result<UserRecord, DbError> {
    Ok(UserRecord {
        id: parse_uuid(row.try_get::<String, _>("id")?.as_str())?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        email: row.try_get("email")?,
        password_hash: row.try_get("password_hash")?,
        active: row.try_get::<i64, _>("active")? != 0,
        created_at: parse_dt(row.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl TicketRepo for SqliteStore {
    async fn search_tickets(&self, f: &TicketSearchFilter) -> Result<Vec<TicketRecord>, DbError> {
        if f.scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new("SELECT t.* FROM tickets t WHERE (");
        for (i, scope) in f.scopes.iter().enumerate() {
            if i > 0 {
                qb.push(" OR ");
            }
            if scope.recursive {
                qb.push("substr(t.entity_path, 1, ")
                    .push_bind(scope.path.len() as i64)
                    .push(") = ")
                    .push_bind(scope.path.clone());
            } else {
                qb.push("t.entity_path = ").push_bind(scope.path.clone());
            }
        }
        qb.push(")");

        if let Some(q) = f.q.as_deref().filter(|q| !q.trim().is_empty()) {
            let tokens = search_tokens(q);
            if tokens.is_empty() {
                return Ok(Vec::new());
            }
            let expr = tokens
                .iter()
                .map(|t| format!("\"{t}\"*"))
                .collect::<Vec<_>>()
                .join(" ");
            qb.push(" AND t.id IN (SELECT ticket_id FROM tickets_fts WHERE tickets_fts MATCH ")
                .push_bind(expr)
                .push(")");
        }
        if let Some(v) = &f.status {
            qb.push(" AND t.status = ").push_bind(v.clone());
        }
        if let Some(v) = &f.priority {
            qb.push(" AND t.priority = ").push_bind(v.clone());
        }
        if let Some(v) = &f.kind {
            qb.push(" AND t.kind = ").push_bind(v.clone());
        }
        if let Some(v) = f.requester_id {
            qb.push(" AND t.requester_id = ").push_bind(v.to_string());
        }
        match f.quick_view {
            QuickView::All => {}
            QuickView::Mine => {
                let Some(viewer) = f.viewer_id else {
                    return Ok(Vec::new());
                };
                qb.push(" AND (t.requester_id = ")
                    .push_bind(viewer.to_string())
                    .push(" OR t.assignee_id = ")
                    .push_bind(viewer.to_string())
                    .push(")");
            }
            QuickView::Unassigned => {
                qb.push(" AND t.assignee_id IS NULL");
                push_open_only(&mut qb);
            }
            QuickView::SlaRisk => push_open_only(&mut qb),
        }
        qb.push(" ORDER BY t.number DESC");
        if let Some(limit) = f.limit {
            qb.push(" LIMIT ").push_bind(limit.max(1));
        }
        let rows = qb.build().fetch_all(&self.pool).await?;
        rows.into_iter().map(row_to_ticket).collect()
    }

    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let next_num: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(number), 0) + 1 FROM tickets")
            .fetch_one(&mut *tx)
            .await?;
        ticket.number = next_num;

        sqlx::query(
            "INSERT INTO tickets (
                id, number, entity_id, entity_path, kind, status, priority, impact, urgency,
                title, description, requester_id, assignee_id, tto_due_at, ttr_due_at,
                pending_started_at, pending_total_secs, created_at, updated_at, resolved_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19, ?20
             )",
        )
        .bind(ticket.id.to_string())
        .bind(ticket.number)
        .bind(ticket.entity_id.to_string())
        .bind(&ticket.entity_path)
        .bind(&ticket.kind)
        .bind(&ticket.status)
        .bind(&ticket.priority)
        .bind(&ticket.impact)
        .bind(&ticket.urgency)
        .bind(&ticket.title)
        .bind(&ticket.description)
        .bind(ticket.requester_id.to_string())
        .bind(ticket.assignee_id.map(|u| u.to_string()))
        .bind(ticket.tto_due_at.to_rfc3339())
        .bind(ticket.ttr_due_at.to_rfc3339())
        .bind(ticket.pending_started_at.map(|d| d.to_rfc3339()))
        .bind(ticket.pending_total_secs)
        .bind(ticket.created_at.to_rfc3339())
        .bind(ticket.updated_at.to_rfc3339())
        .bind(ticket.resolved_at.map(|d| d.to_rfc3339()))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn get_ticket(&self, id: Uuid) -> Result<Option<TicketRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM tickets WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_ticket).transpose()
    }

    async fn get_ticket_by_number(&self, number: i64) -> Result<Option<TicketRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM tickets WHERE number = ?1")
            .bind(number)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_ticket).transpose()
    }

    async fn list_tickets(&self) -> Result<Vec<TicketRecord>, DbError> {
        let rows = sqlx::query("SELECT * FROM tickets ORDER BY number DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_ticket).collect()
    }

    async fn update_ticket(&self, ticket: &TicketRecord) -> Result<(), DbError> {
        let res = sqlx::query(
            "UPDATE tickets SET
                kind = ?2,
                status = ?3,
                priority = ?4,
                impact = ?5,
                urgency = ?6,
                title = ?7,
                description = ?8,
                assignee_id = ?9,
                tto_due_at = ?10,
                ttr_due_at = ?11,
                pending_started_at = ?12,
                pending_total_secs = ?13,
                updated_at = ?14,
                resolved_at = ?15
             WHERE id = ?1",
        )
        .bind(ticket.id.to_string())
        .bind(&ticket.kind)
        .bind(&ticket.status)
        .bind(&ticket.priority)
        .bind(&ticket.impact)
        .bind(&ticket.urgency)
        .bind(&ticket.title)
        .bind(&ticket.description)
        .bind(ticket.assignee_id.map(|u| u.to_string()))
        .bind(ticket.tto_due_at.to_rfc3339())
        .bind(ticket.ttr_due_at.to_rfc3339())
        .bind(ticket.pending_started_at.map(|d| d.to_rfc3339()))
        .bind(ticket.pending_total_secs)
        .bind(ticket.updated_at.to_rfc3339())
        .bind(ticket.resolved_at.map(|d| d.to_rfc3339()))
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(ticket.id.to_string()));
        }
        Ok(())
    }

    async fn add_followup(&self, followup: &FollowupRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ticket_followups (id, ticket_id, author_id, author_name, body, is_private, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(followup.id.to_string())
        .bind(followup.ticket_id.to_string())
        .bind(followup.author_id.to_string())
        .bind(&followup.author_name)
        .bind(&followup.body)
        .bind(if followup.is_private { 1i64 } else { 0i64 })
        .bind(followup.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_followups(&self, ticket_id: Uuid) -> Result<Vec<FollowupRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, ticket_id, author_id, author_name, body, is_private, created_at
             FROM ticket_followups WHERE ticket_id = ?1 ORDER BY created_at ASC",
        )
        .bind(ticket_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(FollowupRecord {
                    id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
                    ticket_id: parse_uuid(r.try_get::<String, _>("ticket_id")?.as_str())?,
                    author_id: parse_uuid(r.try_get::<String, _>("author_id")?.as_str())?,
                    author_name: r.try_get("author_name")?,
                    body: r.try_get("body")?,
                    is_private: r.try_get::<i64, _>("is_private")? != 0,
                    created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
                })
            })
            .collect()
    }
}

fn push_open_only(qb: &mut QueryBuilder<'_, Sqlite>) {
    qb.push(" AND t.status NOT IN (");
    for (i, st) in TERMINAL_STATUSES.iter().enumerate() {
        if i > 0 {
            qb.push(", ");
        }
        qb.push_bind(*st);
    }
    qb.push(")");
}

fn row_to_ticket(row: sqlx::sqlite::SqliteRow) -> Result<TicketRecord, DbError> {
    Ok(TicketRecord {
        id: parse_uuid(row.try_get::<String, _>("id")?.as_str())?,
        number: row.try_get("number")?,
        entity_id: parse_uuid(row.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: row.try_get("entity_path")?,
        kind: row.try_get("kind")?,
        status: row.try_get("status")?,
        priority: row.try_get("priority")?,
        impact: row.try_get("impact")?,
        urgency: row.try_get("urgency")?,
        title: row.try_get("title")?,
        description: row.try_get("description")?,
        requester_id: parse_uuid(row.try_get::<String, _>("requester_id")?.as_str())?,
        assignee_id: row
            .try_get::<Option<String>, _>("assignee_id")?
            .map(|s| parse_uuid(&s))
            .transpose()?,
        tto_due_at: parse_dt(row.try_get::<String, _>("tto_due_at")?.as_str())?,
        ttr_due_at: parse_dt(row.try_get::<String, _>("ttr_due_at")?.as_str())?,
        pending_started_at: row
            .try_get::<Option<String>, _>("pending_started_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
        pending_total_secs: row.try_get("pending_total_secs")?,
        created_at: parse_dt(row.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(row.try_get::<String, _>("updated_at")?.as_str())?,
        resolved_at: row
            .try_get::<Option<String>, _>("resolved_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
    })
}

#[async_trait]
impl AuditRepo for SqliteStore {
    async fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry, DbError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let last = sqlx::query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?;

        let (next_seq, prev_hash) = match last {
            Some(row) => (
                row.try_get::<i64, _>("seq")? + 1,
                row.try_get::<String, _>("entry_hash")?,
            ),
            None => (1i64, GENESIS_HASH.to_string()),
        };

        let built = HashChain::append(
            next_seq,
            &prev_hash,
            entry.actor_id,
            entry.entity_path,
            entry.action,
            entry.target_type,
            entry.target_id,
            entry.payload_json,
            entry.created_at,
        );

        sqlx::query(
            "INSERT INTO audit_log (
                seq, id, actor_id, entity_path, action, target_type, target_id,
                payload_json, created_at, prev_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(built.seq)
        .bind(built.id.to_string())
        .bind(built.actor_id.map(|u| u.to_string()))
        .bind(&built.entity_path)
        .bind(&built.action)
        .bind(&built.target_type)
        .bind(&built.target_id)
        .bind(&built.payload_json)
        .bind(built.created_at.to_rfc3339())
        .bind(&built.prev_hash)
        .bind(&built.entry_hash)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(built)
    }

    async fn list_audit_entries(&self) -> Result<Vec<AuditEntry>, DbError> {
        let rows = sqlx::query(
            "SELECT seq, id, actor_id, entity_path, action, target_type, target_id,
                    payload_json, created_at, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(AuditEntry {
                    id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
                    seq: r.try_get("seq")?,
                    actor_id: r
                        .try_get::<Option<String>, _>("actor_id")?
                        .map(|s| parse_uuid(&s))
                        .transpose()?,
                    entity_path: r.try_get("entity_path")?,
                    action: r.try_get("action")?,
                    target_type: r.try_get("target_type")?,
                    target_id: r.try_get("target_id")?,
                    payload_json: r.try_get("payload_json")?,
                    created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
                    prev_hash: r.try_get("prev_hash")?,
                    entry_hash: r.try_get("entry_hash")?,
                })
            })
            .collect()
    }
}

#[async_trait]
impl AttachmentRepo for SqliteStore {
    async fn create_attachment(&self, att: &AttachmentRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO attachments (
                id, ticket_id, entity_id, uploaded_by, filename, content_type,
                size_bytes, sha256, is_private, redacted_count, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(att.id.to_string())
        .bind(att.ticket_id.to_string())
        .bind(att.entity_id.to_string())
        .bind(att.uploaded_by.to_string())
        .bind(&att.filename)
        .bind(&att.content_type)
        .bind(att.size_bytes)
        .bind(&att.sha256)
        .bind(if att.is_private { 1i64 } else { 0i64 })
        .bind(i64::from(att.redacted_count))
        .bind(att.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_attachment(&self, id: Uuid) -> Result<Option<AttachmentRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, ticket_id, entity_id, uploaded_by, filename, content_type,
                    size_bytes, sha256, is_private, redacted_count, created_at
             FROM attachments WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_attachment).transpose()
    }

    async fn list_attachments_for_ticket(
        &self,
        ticket_id: Uuid,
    ) -> Result<Vec<AttachmentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, ticket_id, entity_id, uploaded_by, filename, content_type,
                    size_bytes, sha256, is_private, redacted_count, created_at
             FROM attachments WHERE ticket_id = ?1 ORDER BY created_at ASC",
        )
        .bind(ticket_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_attachment).collect()
    }
}

fn row_to_attachment(r: sqlx::sqlite::SqliteRow) -> Result<AttachmentRecord, DbError> {
    Ok(AttachmentRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        ticket_id: parse_uuid(r.try_get::<String, _>("ticket_id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        uploaded_by: parse_uuid(r.try_get::<String, _>("uploaded_by")?.as_str())?,
        filename: r.try_get("filename")?,
        content_type: r.try_get("content_type")?,
        size_bytes: r.try_get("size_bytes")?,
        sha256: r.try_get("sha256")?,
        is_private: r.try_get::<i64, _>("is_private")? != 0,
        redacted_count: r.try_get::<i64, _>("redacted_count")? as i32,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl CmdbRepo for SqliteStore {
    async fn upsert_ci_type(&self, ci_type: &CiTypeRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ci_types (slug, name, icon, attribute_schema_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                icon = excluded.icon,
                attribute_schema_json = excluded.attribute_schema_json",
        )
        .bind(&ci_type.slug)
        .bind(&ci_type.name)
        .bind(&ci_type.icon)
        .bind(&ci_type.attribute_schema_json)
        .bind(ci_type.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ci_type(&self, slug: &str) -> Result<Option<CiTypeRecord>, DbError> {
        let row = sqlx::query(
            "SELECT slug, name, icon, attribute_schema_json, created_at
             FROM ci_types WHERE slug = ?1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_ci_type).transpose()
    }

    async fn list_ci_types(&self) -> Result<Vec<CiTypeRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT slug, name, icon, attribute_schema_json, created_at
             FROM ci_types ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_ci_type).collect()
    }

    async fn create_ci(&self, ci: &CiItemRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ci_items (
                id, entity_id, entity_path, ci_type_slug, name, external_key,
                status, criticality, attributes_json, last_seen_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(ci.id.to_string())
        .bind(ci.entity_id.to_string())
        .bind(&ci.entity_path)
        .bind(&ci.ci_type_slug)
        .bind(&ci.name)
        .bind(&ci.external_key)
        .bind(&ci.status)
        .bind(&ci.criticality)
        .bind(&ci.attributes_json)
        .bind(ci.last_seen_at.map(|d| d.to_rfc3339()))
        .bind(ci.created_at.to_rfc3339())
        .bind(ci.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ci(&self, id: Uuid) -> Result<Option<CiItemRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_type_slug, name, external_key,
                    status, criticality, attributes_json, last_seen_at, created_at, updated_at
             FROM ci_items WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_ci_item).transpose()
    }

    async fn get_ci_by_external_key(
        &self,
        entity_id: Uuid,
        external_key: &str,
    ) -> Result<Option<CiItemRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_type_slug, name, external_key,
                    status, criticality, attributes_json, last_seen_at, created_at, updated_at
             FROM ci_items WHERE entity_id = ?1 AND external_key = ?2",
        )
        .bind(entity_id.to_string())
        .bind(external_key)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_ci_item).transpose()
    }

    async fn list_cis(&self) -> Result<Vec<CiItemRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_type_slug, name, external_key,
                    status, criticality, attributes_json, last_seen_at, created_at, updated_at
             FROM ci_items ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_ci_item).collect()
    }

    async fn update_ci(&self, ci: &CiItemRecord) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE ci_items
             SET name = ?1, status = ?2, criticality = ?3, attributes_json = ?4,
                 last_seen_at = ?5, updated_at = ?6
             WHERE id = ?7",
        )
        .bind(&ci.name)
        .bind(&ci.status)
        .bind(&ci.criticality)
        .bind(&ci.attributes_json)
        .bind(ci.last_seen_at.map(|d| d.to_rfc3339()))
        .bind(ci.updated_at.to_rfc3339())
        .bind(ci.id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_ci_relation(&self, rel: &CiRelationRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ci_relations (id, source_ci_id, target_ci_id, relation_kind, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(source_ci_id, target_ci_id, relation_kind) DO NOTHING",
        )
        .bind(rel.id.to_string())
        .bind(rel.source_ci_id.to_string())
        .bind(rel.target_ci_id.to_string())
        .bind(&rel.relation_kind)
        .bind(rel.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ci_relation(&self, id: Uuid) -> Result<Option<CiRelationRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, source_ci_id, target_ci_id, relation_kind, created_at
             FROM ci_relations WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_ci_relation).transpose()
    }

    async fn list_ci_relations(&self) -> Result<Vec<CiRelationRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, source_ci_id, target_ci_id, relation_kind, created_at
             FROM ci_relations ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_ci_relation).collect()
    }

    async fn delete_ci_relation(&self, id: Uuid) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM ci_relations WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn link_ticket_ci(
        &self,
        ticket_id: Uuid,
        ci_id: Uuid,
        linked_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ticket_cis (ticket_id, ci_id, linked_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(ticket_id, ci_id) DO NOTHING",
        )
        .bind(ticket_id.to_string())
        .bind(ci_id.to_string())
        .bind(linked_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn unlink_ticket_ci(&self, ticket_id: Uuid, ci_id: Uuid) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM ticket_cis WHERE ticket_id = ?1 AND ci_id = ?2")
            .bind(ticket_id.to_string())
            .bind(ci_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_cis_for_ticket(&self, ticket_id: Uuid) -> Result<Vec<CiItemRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT c.id, c.entity_id, c.entity_path, c.ci_type_slug, c.name, c.external_key,
                    c.status, c.criticality, c.attributes_json, c.last_seen_at, c.created_at,
                    c.updated_at
             FROM ci_items c
             INNER JOIN ticket_cis tc ON tc.ci_id = c.id
             WHERE tc.ticket_id = ?1
             ORDER BY c.name ASC",
        )
        .bind(ticket_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_ci_item).collect()
    }

    async fn list_ticket_ids_for_ci(&self, ci_id: Uuid) -> Result<Vec<Uuid>, DbError> {
        let rows = sqlx::query(
            "SELECT ticket_id FROM ticket_cis WHERE ci_id = ?1 ORDER BY linked_at DESC",
        )
        .bind(ci_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| parse_uuid(r.try_get::<String, _>("ticket_id")?.as_str()))
            .collect()
    }

    async fn create_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO cmdb_drift_findings (
                id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                source, drift_kind, proposed_action, diff_json, status,
                detected_at, resolved_at, resolved_by
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .bind(finding.id.to_string())
        .bind(finding.entity_id.to_string())
        .bind(&finding.entity_path)
        .bind(finding.ci_id.map(|u| u.to_string()))
        .bind(&finding.external_key)
        .bind(&finding.ci_name)
        .bind(&finding.ci_type_slug)
        .bind(&finding.source)
        .bind(&finding.drift_kind)
        .bind(&finding.proposed_action)
        .bind(&finding.diff_json)
        .bind(&finding.status)
        .bind(finding.detected_at.to_rfc3339())
        .bind(finding.resolved_at.map(|d| d.to_rfc3339()))
        .bind(finding.resolved_by.map(|u| u.to_string()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_drift_finding(&self, id: Uuid) -> Result<Option<DriftFindingRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                    source, drift_kind, proposed_action, diff_json, status,
                    detected_at, resolved_at, resolved_by
             FROM cmdb_drift_findings WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_drift_finding).transpose()
    }

    async fn list_drift_findings(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<DriftFindingRecord>, DbError> {
        let rows = if let Some(st) = status {
            sqlx::query(
                "SELECT id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                        source, drift_kind, proposed_action, diff_json, status,
                        detected_at, resolved_at, resolved_by
                 FROM cmdb_drift_findings WHERE status = ?1 ORDER BY detected_at DESC",
            )
            .bind(st)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                        source, drift_kind, proposed_action, diff_json, status,
                        detected_at, resolved_at, resolved_by
                 FROM cmdb_drift_findings ORDER BY detected_at DESC",
            )
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter().map(row_to_drift_finding).collect()
    }

    async fn update_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE cmdb_drift_findings
             SET ci_id = ?1, status = ?2, resolved_at = ?3, resolved_by = ?4
             WHERE id = ?5",
        )
        .bind(finding.ci_id.map(|u| u.to_string()))
        .bind(&finding.status)
        .bind(finding.resolved_at.map(|d| d.to_rfc3339()))
        .bind(finding.resolved_by.map(|u| u.to_string()))
        .bind(finding.id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn row_to_ci_type(r: sqlx::sqlite::SqliteRow) -> Result<CiTypeRecord, DbError> {
    Ok(CiTypeRecord {
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        icon: r.try_get("icon")?,
        attribute_schema_json: r.try_get("attribute_schema_json")?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

fn row_to_ci_item(r: sqlx::sqlite::SqliteRow) -> Result<CiItemRecord, DbError> {
    Ok(CiItemRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        ci_type_slug: r.try_get("ci_type_slug")?,
        name: r.try_get("name")?,
        external_key: r.try_get("external_key")?,
        status: r.try_get("status")?,
        criticality: r.try_get("criticality")?,
        attributes_json: r.try_get("attributes_json")?,
        last_seen_at: r
            .try_get::<Option<String>, _>("last_seen_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_ci_relation(r: sqlx::sqlite::SqliteRow) -> Result<CiRelationRecord, DbError> {
    Ok(CiRelationRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        source_ci_id: parse_uuid(r.try_get::<String, _>("source_ci_id")?.as_str())?,
        target_ci_id: parse_uuid(r.try_get::<String, _>("target_ci_id")?.as_str())?,
        relation_kind: r.try_get("relation_kind")?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

fn row_to_drift_finding(r: sqlx::sqlite::SqliteRow) -> Result<DriftFindingRecord, DbError> {
    Ok(DriftFindingRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        ci_id: r
            .try_get::<Option<String>, _>("ci_id")?
            .map(|s| parse_uuid(&s))
            .transpose()?,
        external_key: r.try_get("external_key")?,
        ci_name: r.try_get("ci_name")?,
        ci_type_slug: r.try_get("ci_type_slug")?,
        source: r.try_get("source")?,
        drift_kind: r.try_get("drift_kind")?,
        proposed_action: r.try_get("proposed_action")?,
        diff_json: r.try_get("diff_json")?,
        status: r.try_get("status")?,
        detected_at: parse_dt(r.try_get::<String, _>("detected_at")?.as_str())?,
        resolved_at: r
            .try_get::<Option<String>, _>("resolved_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
        resolved_by: r
            .try_get::<Option<String>, _>("resolved_by")?
            .map(|s| parse_uuid(&s))
            .transpose()?,
    })
}

#[async_trait]
impl WorkflowRepo for SqliteStore {
    async fn upsert_workflow_definition(
        &self,
        def: &WorkflowDefinitionRecord,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO workflow_definitions (
                id, slug, name, entity_id, entity_path, target_kind, version,
                nodes_json, edges_json, enabled, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                target_kind = excluded.target_kind,
                version = excluded.version,
                nodes_json = excluded.nodes_json,
                edges_json = excluded.edges_json,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at",
        )
        .bind(def.id.to_string())
        .bind(&def.slug)
        .bind(&def.name)
        .bind(def.entity_id.to_string())
        .bind(&def.entity_path)
        .bind(&def.target_kind)
        .bind(def.version)
        .bind(&def.nodes_json)
        .bind(&def.edges_json)
        .bind(if def.enabled { 1 } else { 0 })
        .bind(def.created_at.to_rfc3339())
        .bind(def.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_workflow_definition(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, slug, name, entity_id, entity_path, target_kind, version,
                    nodes_json, edges_json, enabled, created_at, updated_at
             FROM workflow_definitions WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_workflow_def).transpose()
    }

    async fn get_workflow_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<WorkflowDefinitionRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, slug, name, entity_id, entity_path, target_kind, version,
                    nodes_json, edges_json, enabled, created_at, updated_at
             FROM workflow_definitions WHERE slug = ?1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_workflow_def).transpose()
    }

    async fn list_workflow_definitions(&self) -> Result<Vec<WorkflowDefinitionRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, slug, name, entity_id, entity_path, target_kind, version,
                    nodes_json, edges_json, enabled, created_at, updated_at
             FROM workflow_definitions ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_workflow_def).collect()
    }

    async fn create_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO workflow_instances (
                id, definition_id, definition_slug, entity_id, entity_path,
                target_type, target_id, status, current_node_id, context_json,
                trace_json, requester_id, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )
        .bind(inst.id.to_string())
        .bind(inst.definition_id.to_string())
        .bind(&inst.definition_slug)
        .bind(inst.entity_id.to_string())
        .bind(&inst.entity_path)
        .bind(&inst.target_type)
        .bind(&inst.target_id)
        .bind(&inst.status)
        .bind(&inst.current_node_id)
        .bind(&inst.context_json)
        .bind(&inst.trace_json)
        .bind(inst.requester_id.to_string())
        .bind(inst.created_at.to_rfc3339())
        .bind(inst.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_workflow_instance(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowInstanceRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, definition_id, definition_slug, entity_id, entity_path,
                    target_type, target_id, status, current_node_id, context_json,
                    trace_json, requester_id, created_at, updated_at
             FROM workflow_instances WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_workflow_inst).transpose()
    }

    async fn list_workflow_instances(&self) -> Result<Vec<WorkflowInstanceRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, definition_id, definition_slug, entity_id, entity_path,
                    target_type, target_id, status, current_node_id, context_json,
                    trace_json, requester_id, created_at, updated_at
             FROM workflow_instances ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_workflow_inst).collect()
    }

    async fn update_workflow_instance(&self, inst: &WorkflowInstanceRecord) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE workflow_instances
             SET status = ?1, current_node_id = ?2, context_json = ?3, trace_json = ?4, updated_at = ?5
             WHERE id = ?6",
        )
        .bind(&inst.status)
        .bind(&inst.current_node_id)
        .bind(&inst.context_json)
        .bind(&inst.trace_json)
        .bind(inst.updated_at.to_rfc3339())
        .bind(inst.id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO workflow_approvals (
                id, instance_id, node_id, approver_role, quorum_required, total_approvers,
                allow_self_approval, status, decisions_json, escalate_to_role,
                due_at, decided_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .bind(appr.id.to_string())
        .bind(appr.instance_id.to_string())
        .bind(&appr.node_id)
        .bind(&appr.approver_role)
        .bind(appr.quorum_required)
        .bind(appr.total_approvers)
        .bind(if appr.allow_self_approval { 1 } else { 0 })
        .bind(&appr.status)
        .bind(&appr.decisions_json)
        .bind(&appr.escalate_to_role)
        .bind(appr.due_at.map(|d| d.to_rfc3339()))
        .bind(appr.decided_at.map(|d| d.to_rfc3339()))
        .bind(appr.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_workflow_approval(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkflowApprovalRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, instance_id, node_id, approver_role, quorum_required, total_approvers,
                    allow_self_approval, status, decisions_json, escalate_to_role,
                    due_at, decided_at, created_at
             FROM workflow_approvals WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_workflow_appr).transpose()
    }

    async fn list_workflow_approvals(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError> {
        let rows = if let Some(st) = status {
            sqlx::query(
                "SELECT id, instance_id, node_id, approver_role, quorum_required, total_approvers,
                        allow_self_approval, status, decisions_json, escalate_to_role,
                        due_at, decided_at, created_at
                 FROM workflow_approvals WHERE status = ?1 ORDER BY created_at DESC",
            )
            .bind(st)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT id, instance_id, node_id, approver_role, quorum_required, total_approvers,
                        allow_self_approval, status, decisions_json, escalate_to_role,
                        due_at, decided_at, created_at
                 FROM workflow_approvals ORDER BY created_at DESC",
            )
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter().map(row_to_workflow_appr).collect()
    }

    async fn list_approvals_for_instance(
        &self,
        instance_id: Uuid,
    ) -> Result<Vec<WorkflowApprovalRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, instance_id, node_id, approver_role, quorum_required, total_approvers,
                    allow_self_approval, status, decisions_json, escalate_to_role,
                    due_at, decided_at, created_at
             FROM workflow_approvals WHERE instance_id = ?1 ORDER BY created_at ASC",
        )
        .bind(instance_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_workflow_appr).collect()
    }

    async fn update_workflow_approval(&self, appr: &WorkflowApprovalRecord) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE workflow_approvals
             SET status = ?1, decisions_json = ?2, decided_at = ?3
             WHERE id = ?4",
        )
        .bind(&appr.status)
        .bind(&appr.decisions_json)
        .bind(appr.decided_at.map(|d| d.to_rfc3339()))
        .bind(appr.id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn upsert_form_definition(&self, form: &FormDefinitionRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO form_definitions (
                id, slug, name, description, entity_id, entity_path, target_kind,
                workflow_definition_id, questions_json, enabled, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                target_kind = excluded.target_kind,
                workflow_definition_id = excluded.workflow_definition_id,
                questions_json = excluded.questions_json,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at",
        )
        .bind(form.id.to_string())
        .bind(&form.slug)
        .bind(&form.name)
        .bind(&form.description)
        .bind(form.entity_id.to_string())
        .bind(&form.entity_path)
        .bind(&form.target_kind)
        .bind(form.workflow_definition_id.map(|u| u.to_string()))
        .bind(&form.questions_json)
        .bind(if form.enabled { 1 } else { 0 })
        .bind(form.created_at.to_rfc3339())
        .bind(form.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_form_definition_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<FormDefinitionRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, slug, name, description, entity_id, entity_path, target_kind,
                    workflow_definition_id, questions_json, enabled, created_at, updated_at
             FROM form_definitions WHERE slug = ?1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_form_def).transpose()
    }

    async fn list_form_definitions(&self) -> Result<Vec<FormDefinitionRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, slug, name, description, entity_id, entity_path, target_kind,
                    workflow_definition_id, questions_json, enabled, created_at, updated_at
             FROM form_definitions ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_form_def).collect()
    }

    async fn create_freeze_window(&self, fw: &FreezeWindowRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO freeze_windows (
                id, entity_id, entity_path, name, reason, starts_at, ends_at, enforcement, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(fw.id.to_string())
        .bind(fw.entity_id.to_string())
        .bind(&fw.entity_path)
        .bind(&fw.name)
        .bind(&fw.reason)
        .bind(fw.starts_at.to_rfc3339())
        .bind(fw.ends_at.to_rfc3339())
        .bind(&fw.enforcement)
        .bind(fw.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_freeze_window(&self, id: Uuid) -> Result<Option<FreezeWindowRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, name, reason, starts_at, ends_at, enforcement, created_at
             FROM freeze_windows WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_freeze_window).transpose()
    }

    async fn list_freeze_windows(&self) -> Result<Vec<FreezeWindowRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, entity_id, entity_path, name, reason, starts_at, ends_at, enforcement, created_at
             FROM freeze_windows ORDER BY starts_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_freeze_window).collect()
    }

    async fn delete_freeze_window(&self, id: Uuid) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM freeze_windows WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_project(&self, proj: &ProjectRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO projects (
                id, entity_id, entity_path, name, description, stage, budget,
                owner_id, linked_workflow_instance_id, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(proj.id.to_string())
        .bind(proj.entity_id.to_string())
        .bind(&proj.entity_path)
        .bind(&proj.name)
        .bind(&proj.description)
        .bind(&proj.stage)
        .bind(proj.budget)
        .bind(proj.owner_id.to_string())
        .bind(proj.linked_workflow_instance_id.map(|u| u.to_string()))
        .bind(proj.created_at.to_rfc3339())
        .bind(proj.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_project(&self, id: Uuid) -> Result<Option<ProjectRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, name, description, stage, budget,
                    owner_id, linked_workflow_instance_id, created_at, updated_at
             FROM projects WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_project).transpose()
    }

    async fn list_projects(&self) -> Result<Vec<ProjectRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, entity_id, entity_path, name, description, stage, budget,
                    owner_id, linked_workflow_instance_id, created_at, updated_at
             FROM projects ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_project).collect()
    }

    async fn update_project(&self, proj: &ProjectRecord) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE projects
             SET name = ?1, description = ?2, stage = ?3, budget = ?4,
                 linked_workflow_instance_id = ?5, updated_at = ?6
             WHERE id = ?7",
        )
        .bind(&proj.name)
        .bind(&proj.description)
        .bind(&proj.stage)
        .bind(proj.budget)
        .bind(proj.linked_workflow_instance_id.map(|u| u.to_string()))
        .bind(proj.updated_at.to_rfc3339())
        .bind(proj.id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn row_to_workflow_def(r: sqlx::sqlite::SqliteRow) -> Result<WorkflowDefinitionRecord, DbError> {
    Ok(WorkflowDefinitionRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        target_kind: r.try_get("target_kind")?,
        version: r.try_get("version")?,
        nodes_json: r.try_get("nodes_json")?,
        edges_json: r.try_get("edges_json")?,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_workflow_inst(r: sqlx::sqlite::SqliteRow) -> Result<WorkflowInstanceRecord, DbError> {
    Ok(WorkflowInstanceRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        definition_id: parse_uuid(r.try_get::<String, _>("definition_id")?.as_str())?,
        definition_slug: r.try_get("definition_slug")?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        target_type: r.try_get("target_type")?,
        target_id: r.try_get("target_id")?,
        status: r.try_get("status")?,
        current_node_id: r.try_get("current_node_id")?,
        context_json: r.try_get("context_json")?,
        trace_json: r.try_get("trace_json")?,
        requester_id: parse_uuid(r.try_get::<String, _>("requester_id")?.as_str())?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_workflow_appr(r: sqlx::sqlite::SqliteRow) -> Result<WorkflowApprovalRecord, DbError> {
    Ok(WorkflowApprovalRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        instance_id: parse_uuid(r.try_get::<String, _>("instance_id")?.as_str())?,
        node_id: r.try_get("node_id")?,
        approver_role: r.try_get("approver_role")?,
        quorum_required: r.try_get("quorum_required")?,
        total_approvers: r.try_get("total_approvers")?,
        allow_self_approval: r.try_get::<i64, _>("allow_self_approval")? != 0,
        status: r.try_get("status")?,
        decisions_json: r.try_get("decisions_json")?,
        escalate_to_role: r.try_get("escalate_to_role")?,
        due_at: r
            .try_get::<Option<String>, _>("due_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
        decided_at: r
            .try_get::<Option<String>, _>("decided_at")?
            .map(|s| parse_dt(&s))
            .transpose()?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

fn row_to_form_def(r: sqlx::sqlite::SqliteRow) -> Result<FormDefinitionRecord, DbError> {
    Ok(FormDefinitionRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        target_kind: r.try_get("target_kind")?,
        workflow_definition_id: r
            .try_get::<Option<String>, _>("workflow_definition_id")?
            .map(|s| parse_uuid(&s))
            .transpose()?,
        questions_json: r.try_get("questions_json")?,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_freeze_window(r: sqlx::sqlite::SqliteRow) -> Result<FreezeWindowRecord, DbError> {
    Ok(FreezeWindowRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        name: r.try_get("name")?,
        reason: r.try_get("reason")?,
        starts_at: parse_dt(r.try_get::<String, _>("starts_at")?.as_str())?,
        ends_at: parse_dt(r.try_get::<String, _>("ends_at")?.as_str())?,
        enforcement: r.try_get("enforcement")?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

fn row_to_project(r: sqlx::sqlite::SqliteRow) -> Result<ProjectRecord, DbError> {
    Ok(ProjectRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        stage: r.try_get("stage")?,
        budget: r.try_get("budget")?,
        owner_id: parse_uuid(r.try_get::<String, _>("owner_id")?.as_str())?,
        linked_workflow_instance_id: r
            .try_get::<Option<String>, _>("linked_workflow_instance_id")?
            .map(|s| parse_uuid(&s))
            .transpose()?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn push_sqlite_scope_clause<'a>(qb: &mut QueryBuilder<'a, Sqlite>, scopes: &'a [EntityScope]) {
    qb.push("(");
    for (i, scope) in scopes.iter().enumerate() {
        if i > 0 {
            qb.push(" OR ");
        }
        if scope.recursive {
            qb.push("a.entity_path LIKE ");
            qb.push_bind(format!("{}%", scope.path));
        } else {
            qb.push("a.entity_path = ");
            qb.push_bind(scope.path.as_str());
        }
    }
    qb.push(")");
}

fn row_to_kb_article(r: sqlx::sqlite::SqliteRow) -> Result<KbArticleRecord, DbError> {
    Ok(KbArticleRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        slug: r.try_get("slug")?,
        title: r.try_get("title")?,
        body_md: r.try_get("body_md")?,
        tags_json: r.try_get("tags_json")?,
        visibility: r.try_get("visibility")?,
        version: r.try_get("version")?,
        embedding_json: r.try_get("embedding_json")?,
        author_id: parse_uuid(r.try_get::<String, _>("author_id")?.as_str())?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_kb_revision(r: sqlx::sqlite::SqliteRow) -> Result<KbRevisionRecord, DbError> {
    Ok(KbRevisionRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        article_id: parse_uuid(r.try_get::<String, _>("article_id")?.as_str())?,
        version: r.try_get("version")?,
        title: r.try_get("title")?,
        body_md: r.try_get("body_md")?,
        tags_json: r.try_get("tags_json")?,
        visibility: r.try_get("visibility")?,
        author_id: parse_uuid(r.try_get::<String, _>("author_id")?.as_str())?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl KbRepo for SqliteStore {
    async fn create_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO kb_articles (
                id, entity_id, entity_path, slug, title, body_md, tags_json,
                visibility, version, embedding_json, author_id, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .bind(article.id.to_string())
        .bind(article.entity_id.to_string())
        .bind(&article.entity_path)
        .bind(&article.slug)
        .bind(&article.title)
        .bind(&article.body_md)
        .bind(&article.tags_json)
        .bind(&article.visibility)
        .bind(article.version)
        .bind(&article.embedding_json)
        .bind(article.author_id.to_string())
        .bind(article.created_at.to_rfc3339())
        .bind(article.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_kb_article(&self, article: &KbArticleRecord) -> Result<(), DbError> {
        let res = sqlx::query(
            "UPDATE kb_articles SET
                title = ?2,
                body_md = ?3,
                tags_json = ?4,
                visibility = ?5,
                version = ?6,
                embedding_json = ?7,
                updated_at = ?8
             WHERE id = ?1",
        )
        .bind(article.id.to_string())
        .bind(&article.title)
        .bind(&article.body_md)
        .bind(&article.tags_json)
        .bind(&article.visibility)
        .bind(article.version)
        .bind(&article.embedding_json)
        .bind(article.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(article.id.to_string()));
        }
        Ok(())
    }

    async fn get_kb_article(&self, id: Uuid) -> Result<Option<KbArticleRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM kb_articles WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_kb_article).transpose()
    }

    async fn get_kb_article_by_slug(&self, slug: &str) -> Result<Option<KbArticleRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM kb_articles WHERE slug = ?1")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_kb_article).transpose()
    }

    async fn list_kb_articles(&self) -> Result<Vec<KbArticleRecord>, DbError> {
        let rows = sqlx::query("SELECT * FROM kb_articles ORDER BY updated_at DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_kb_article).collect()
    }

    async fn search_kb_articles(
        &self,
        filter: &KbSearchFilter,
    ) -> Result<Vec<KbArticleRecord>, DbError> {
        if filter.public_scopes.is_empty() && filter.internal_scopes.is_empty() {
            return Ok(Vec::new());
        }
        let tokens = filter.q.as_deref().map(search_tokens).unwrap_or_default();

        let mut qb = QueryBuilder::<Sqlite>::new("SELECT a.* FROM kb_articles a");
        if !tokens.is_empty() {
            qb.push(" INNER JOIN kb_fts f ON f.article_id = a.id");
        }
        qb.push(" WHERE (");
        let mut has_clause = false;
        if !filter.public_scopes.is_empty() {
            qb.push("(a.visibility = 'Public' AND ");
            push_sqlite_scope_clause(&mut qb, &filter.public_scopes);
            qb.push(")");
            has_clause = true;
        }
        if !filter.internal_scopes.is_empty() {
            if has_clause {
                qb.push(" OR ");
            }
            qb.push("(a.visibility = 'Internal' AND ");
            push_sqlite_scope_clause(&mut qb, &filter.internal_scopes);
            qb.push(")");
        }
        qb.push(")");

        if !tokens.is_empty() {
            let fts_query = tokens
                .iter()
                .map(|t| format!("\"{t}\"*"))
                .collect::<Vec<_>>()
                .join(" OR ");
            qb.push(" AND kb_fts MATCH ");
            qb.push_bind(fts_query);
            qb.push(" ORDER BY bm25(kb_fts), a.updated_at DESC");
        } else {
            qb.push(" ORDER BY a.updated_at DESC");
        }

        if let Some(limit) = filter.limit {
            qb.push(" LIMIT ");
            qb.push_bind(limit.max(1));
        }

        let rows = qb.build().fetch_all(&self.pool).await?;
        rows.into_iter().map(row_to_kb_article).collect()
    }

    async fn create_kb_revision(&self, rev: &KbRevisionRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO kb_revisions (
                id, article_id, version, title, body_md, tags_json, visibility, author_id, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(rev.id.to_string())
        .bind(rev.article_id.to_string())
        .bind(rev.version)
        .bind(&rev.title)
        .bind(&rev.body_md)
        .bind(&rev.tags_json)
        .bind(&rev.visibility)
        .bind(rev.author_id.to_string())
        .bind(rev.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_kb_revisions(&self, article_id: Uuid) -> Result<Vec<KbRevisionRecord>, DbError> {
        let rows =
            sqlx::query("SELECT * FROM kb_revisions WHERE article_id = ?1 ORDER BY version DESC")
                .bind(article_id.to_string())
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(row_to_kb_revision).collect()
    }
}

fn row_to_ai_policy(r: sqlx::sqlite::SqliteRow) -> Result<AiEntityPolicyRecord, DbError> {
    Ok(AiEntityPolicyRecord {
        entity_path: r.try_get("entity_path")?,
        sovereign_only: r.try_get::<i64, _>("sovereign_only")? != 0,
        monthly_budget_usd: r.try_get("monthly_budget_usd")?,
        monthly_token_limit: r.try_get("monthly_token_limit")?,
        updated_at: parse_dt(r.try_get::<String, _>("updated_at")?.as_str())?,
    })
}

fn row_to_ai_usage(r: sqlx::sqlite::SqliteRow) -> Result<AiUsageRecord, DbError> {
    Ok(AiUsageRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        user_id: parse_uuid(r.try_get::<String, _>("user_id")?.as_str())?,
        action: r.try_get("action")?,
        provider: r.try_get("provider")?,
        model: r.try_get("model")?,
        prompt_tokens: r.try_get("prompt_tokens")?,
        completion_tokens: r.try_get("completion_tokens")?,
        estimated_cost_usd: r.try_get("estimated_cost_usd")?,
        cache_hit: r.try_get::<i64, _>("cache_hit")? != 0,
        sovereign_local: r.try_get::<i64, _>("sovereign_local")? != 0,
        redacted_secrets: r.try_get("redacted_secrets")?,
        latency_ms: r.try_get("latency_ms")?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl AiRepo for SqliteStore {
    async fn upsert_ai_policy(&self, policy: &AiEntityPolicyRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ai_entity_policies (
                entity_path, sovereign_only, monthly_budget_usd, monthly_token_limit, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(entity_path) DO UPDATE SET
                sovereign_only = excluded.sovereign_only,
                monthly_budget_usd = excluded.monthly_budget_usd,
                monthly_token_limit = excluded.monthly_token_limit,
                updated_at = excluded.updated_at",
        )
        .bind(&policy.entity_path)
        .bind(if policy.sovereign_only { 1i64 } else { 0i64 })
        .bind(policy.monthly_budget_usd)
        .bind(policy.monthly_token_limit)
        .bind(policy.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ai_policy(
        &self,
        entity_path: &str,
    ) -> Result<Option<AiEntityPolicyRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM ai_entity_policies WHERE entity_path = ?1")
            .bind(entity_path)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_ai_policy).transpose()
    }

    async fn list_ai_policies(&self) -> Result<Vec<AiEntityPolicyRecord>, DbError> {
        let rows = sqlx::query("SELECT * FROM ai_entity_policies ORDER BY entity_path ASC")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_ai_policy).collect()
    }

    async fn record_ai_usage(&self, usage: &AiUsageRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ai_usage_ledger (
                id, entity_path, user_id, action, provider, model,
                prompt_tokens, completion_tokens, estimated_cost_usd,
                cache_hit, sovereign_local, redacted_secrets, latency_ms, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )
        .bind(usage.id.to_string())
        .bind(&usage.entity_path)
        .bind(usage.user_id.to_string())
        .bind(&usage.action)
        .bind(&usage.provider)
        .bind(&usage.model)
        .bind(usage.prompt_tokens)
        .bind(usage.completion_tokens)
        .bind(usage.estimated_cost_usd)
        .bind(if usage.cache_hit { 1i64 } else { 0i64 })
        .bind(if usage.sovereign_local { 1i64 } else { 0i64 })
        .bind(usage.redacted_secrets)
        .bind(usage.latency_ms)
        .bind(usage.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_ai_usage(
        &self,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<AiUsageRecord>, DbError> {
        let rows = if let Some(since_dt) = since {
            sqlx::query(
                "SELECT * FROM ai_usage_ledger WHERE created_at >= ?1 ORDER BY created_at DESC",
            )
            .bind(since_dt.to_rfc3339())
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query("SELECT * FROM ai_usage_ledger ORDER BY created_at DESC")
                .fetch_all(&self.pool)
                .await?
        };
        rows.into_iter().map(row_to_ai_usage).collect()
    }
}

fn row_to_vault_secret(r: sqlx::sqlite::SqliteRow) -> Result<VaultSecretRecord, DbError> {
    let linked_ticket_id: Option<String> = r.try_get("linked_ticket_id")?;
    let linked_ci_id: Option<String> = r.try_get("linked_ci_id")?;
    let approved_by: Option<String> = r.try_get("approved_by")?;
    let approved_at: Option<String> = r.try_get("approved_at")?;
    let burned_by: Option<String> = r.try_get("burned_by")?;
    let burned_at: Option<String> = r.try_get("burned_at")?;
    let rotation_due_at: Option<String> = r.try_get("rotation_due_at")?;
    Ok(VaultSecretRecord {
        id: parse_uuid(r.try_get::<String, _>("id")?.as_str())?,
        entity_id: parse_uuid(r.try_get::<String, _>("entity_id")?.as_str())?,
        entity_path: r.try_get("entity_path")?,
        label: r.try_get("label")?,
        linked_ticket_id: linked_ticket_id.as_deref().map(parse_uuid).transpose()?,
        linked_ci_id: linked_ci_id.as_deref().map(parse_uuid).transpose()?,
        owner_id: parse_uuid(r.try_get::<String, _>("owner_id")?.as_str())?,
        ciphertext: r.try_get("ciphertext")?,
        nonce: r.try_get("nonce")?,
        require_second_approver: r.try_get::<i64, _>("require_second_approver")? != 0,
        approved_by: approved_by.as_deref().map(parse_uuid).transpose()?,
        approved_at: approved_at.as_deref().map(parse_dt).transpose()?,
        burned_by: burned_by.as_deref().map(parse_uuid).transpose()?,
        burned_at: burned_at.as_deref().map(parse_dt).transpose()?,
        expires_at: parse_dt(r.try_get::<String, _>("expires_at")?.as_str())?,
        rotation_due_at: rotation_due_at.as_deref().map(parse_dt).transpose()?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

fn row_to_legal_hold(r: sqlx::sqlite::SqliteRow) -> Result<SiemLegalHoldRecord, DbError> {
    Ok(SiemLegalHoldRecord {
        audit_seq: r.try_get("audit_seq")?,
        entity_path: r.try_get("entity_path")?,
        reason: r.try_get("reason")?,
        placed_by: parse_uuid(r.try_get::<String, _>("placed_by")?.as_str())?,
        created_at: parse_dt(r.try_get::<String, _>("created_at")?.as_str())?,
    })
}

#[async_trait]
impl VaultRepo for SqliteStore {
    async fn create_vault_secret(&self, rec: &VaultSecretRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO vault_secrets (
                id, entity_id, entity_path, label, linked_ticket_id, linked_ci_id,
                owner_id, ciphertext, nonce, require_second_approver,
                approved_by, approved_at, burned_by, burned_at,
                expires_at, rotation_due_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .bind(rec.id.to_string())
        .bind(rec.entity_id.to_string())
        .bind(&rec.entity_path)
        .bind(&rec.label)
        .bind(rec.linked_ticket_id.map(|u| u.to_string()))
        .bind(rec.linked_ci_id.map(|u| u.to_string()))
        .bind(rec.owner_id.to_string())
        .bind(&rec.ciphertext)
        .bind(&rec.nonce)
        .bind(if rec.require_second_approver {
            1i64
        } else {
            0i64
        })
        .bind(rec.approved_by.map(|u| u.to_string()))
        .bind(rec.approved_at.map(|d| d.to_rfc3339()))
        .bind(rec.burned_by.map(|u| u.to_string()))
        .bind(rec.burned_at.map(|d| d.to_rfc3339()))
        .bind(rec.expires_at.to_rfc3339())
        .bind(rec.rotation_due_at.map(|d| d.to_rfc3339()))
        .bind(rec.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_vault_secret(&self, id: Uuid) -> Result<Option<VaultSecretRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM vault_secrets WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_vault_secret).transpose()
    }

    async fn list_vault_secrets(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<VaultSecretRecord>, DbError> {
        if scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut qb = QueryBuilder::<Sqlite>::new("SELECT a.* FROM vault_secrets a WHERE ");
        push_sqlite_scope_clause(&mut qb, scopes);
        qb.push(" ORDER BY a.created_at DESC");
        let rows = qb.build().fetch_all(&self.pool).await?;
        rows.into_iter().map(row_to_vault_secret).collect()
    }

    async fn approve_vault_secret(
        &self,
        id: Uuid,
        approver_id: Uuid,
        approved_at: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE vault_secrets
                SET approved_by = ?1, approved_at = ?2
              WHERE id = ?3
                AND require_second_approver = 1
                AND approved_by IS NULL
                AND burned_at IS NULL
                AND owner_id != ?1",
        )
        .bind(approver_id.to_string())
        .bind(approved_at.to_rfc3339())
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn burn_vault_secret(
        &self,
        id: Uuid,
        burned_by: Uuid,
        burned_at: DateTime<Utc>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, DbError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT ciphertext, nonce FROM vault_secrets
              WHERE id = ?1
                AND burned_at IS NULL
                AND ciphertext IS NOT NULL
                AND nonce IS NOT NULL",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?;

        let Some(r) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let ct: Vec<u8> = r.try_get("ciphertext")?;
        let nonce: Vec<u8> = r.try_get("nonce")?;

        let res = sqlx::query(
            "UPDATE vault_secrets
                SET ciphertext = NULL, nonce = NULL, burned_by = ?1, burned_at = ?2
              WHERE id = ?3 AND burned_at IS NULL",
        )
        .bind(burned_by.to_string())
        .bind(burned_at.to_rfc3339())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 1 {
            tx.commit().await?;
            Ok(Some((ct, nonce)))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }
}

#[async_trait]
impl SiemRepo for SqliteStore {
    async fn place_legal_hold(&self, hold: &SiemLegalHoldRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO siem_legal_holds (audit_seq, entity_path, reason, placed_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(audit_seq) DO UPDATE SET
                reason = excluded.reason,
                placed_by = excluded.placed_by,
                created_at = excluded.created_at",
        )
        .bind(hold.audit_seq)
        .bind(&hold.entity_path)
        .bind(&hold.reason)
        .bind(hold.placed_by.to_string())
        .bind(hold.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn remove_legal_hold(&self, audit_seq: i64) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM siem_legal_holds WHERE audit_seq = ?1")
            .bind(audit_seq)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_legal_hold(&self, audit_seq: i64) -> Result<Option<SiemLegalHoldRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM siem_legal_holds WHERE audit_seq = ?1")
            .bind(audit_seq)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_legal_hold).transpose()
    }

    async fn list_legal_holds(
        &self,
        scopes: &[EntityScope],
    ) -> Result<Vec<SiemLegalHoldRecord>, DbError> {
        if scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut qb = QueryBuilder::<Sqlite>::new("SELECT a.* FROM siem_legal_holds a WHERE ");
        push_sqlite_scope_clause(&mut qb, scopes);
        qb.push(" ORDER BY a.audit_seq DESC");
        let rows = qb.build().fetch_all(&self.pool).await?;
        rows.into_iter().map(row_to_legal_hold).collect()
    }
}
