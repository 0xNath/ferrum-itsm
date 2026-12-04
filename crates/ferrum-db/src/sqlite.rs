#![forbid(unsafe_code)]

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrum_core::audit::{GENESIS_HASH, HashChain};
use ferrum_core::{AuditEntry, Entity, EntityPath, Role, RoleAssignment};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::repo::{
    AuditRepo, DbError, EntityRepo, FollowupRecord, NewAuditEntry, TicketRecord, TicketRepo,
    UserRecord, UserRepo, parse_permissions_json, serialize_permissions_json,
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
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections.max(1))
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

    pub async fn migrate(&self) -> Result<(), DbError> {
        SQLITE_MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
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

    async fn list_users(&self) -> Result<Vec<UserRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users ORDER BY username ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_user).collect()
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
        row.map(|r| {
            let id = parse_uuid(r.try_get::<String, _>("id")?.as_str())?;
            let perms =
                parse_permissions_json(r.try_get::<String, _>("permissions_json")?.as_str())?;
            Ok(Role {
                id,
                name: r.try_get("name")?,
                permissions: perms,
            })
        })
        .transpose()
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
    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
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

    async fn list_tickets(&self) -> Result<Vec<TicketRecord>, DbError> {
        let rows = sqlx::query("SELECT * FROM tickets ORDER BY number DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_ticket).collect()
    }

    async fn update_ticket(&self, ticket: &TicketRecord) -> Result<(), DbError> {
        let res = sqlx::query(
            "UPDATE tickets SET
                status = ?2,
                priority = ?3,
                assignee_id = ?4,
                ttr_due_at = ?5,
                pending_started_at = ?6,
                pending_total_secs = ?7,
                updated_at = ?8,
                resolved_at = ?9
             WHERE id = ?1",
        )
        .bind(ticket.id.to_string())
        .bind(&ticket.status)
        .bind(&ticket.priority)
        .bind(ticket.assignee_id.map(|u| u.to_string()))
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
        let mut tx = self.pool.begin().await?;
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
