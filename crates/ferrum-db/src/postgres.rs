#![forbid(unsafe_code)]

use async_trait::async_trait;
use ferrum_core::audit::{GENESIS_HASH, HashChain};
use ferrum_core::{AuditEntry, Entity, EntityPath, Role, RoleAssignment};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::repo::{
    AuditRepo, DbError, EntityRepo, FollowupRecord, NewAuditEntry, TicketRecord, TicketRepo,
    UserRecord, UserRepo, parse_permissions_json, serialize_permissions_json,
};

static POSTGRES_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, DbError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect(url)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    pub async fn migrate(&self) -> Result<(), DbError> {
        POSTGRES_MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

#[async_trait]
impl EntityRepo for PostgresStore {
    async fn create_entity(&self, entity: &Entity) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO entities (id, parent_id, slug, name, path, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(entity.id)
        .bind(entity.parent_id)
        .bind(&entity.slug)
        .bind(&entity.name)
        .bind(entity.path.as_str())
        .bind(entity.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_entity(&self, id: Uuid) -> Result<Option<Entity>, DbError> {
        let row = sqlx::query(
            "SELECT id, parent_id, slug, name, path, created_at FROM entities WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_entity).transpose()
    }

    async fn get_entity_by_path(&self, path: &str) -> Result<Option<Entity>, DbError> {
        let row = sqlx::query(
            "SELECT id, parent_id, slug, name, path, created_at FROM entities WHERE path = $1",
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

fn row_to_entity(row: sqlx::postgres::PgRow) -> Result<Entity, DbError> {
    let path_str: String = row.try_get("path")?;
    let path = EntityPath::parse(&path_str).map_err(|e| DbError::Integrity(e.to_string()))?;
    Ok(Entity {
        id: row.try_get("id")?,
        parent_id: row.try_get("parent_id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        path,
        created_at: row.try_get("created_at")?,
    })
}

#[async_trait]
impl UserRepo for PostgresStore {
    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO users (id, username, display_name, email, password_hash, active, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(user.id)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.active)
        .bind(user.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    async fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE username = $1",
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
        sqlx::query("INSERT INTO roles (id, name, permissions_json) VALUES ($1, $2, $3)")
            .bind(role.id)
            .bind(&role.name)
            .bind(perms_json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_role_by_name(&self, name: &str) -> Result<Option<Role>, DbError> {
        let row = sqlx::query("SELECT id, name, permissions_json FROM roles WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| {
            let perms =
                parse_permissions_json(r.try_get::<String, _>("permissions_json")?.as_str())?;
            Ok(Role {
                id: r.try_get("id")?,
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
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(entity_id)
        .bind(recursive)
        .bind(role_id)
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
             WHERE ra.user_id = $1",
        )
        .bind(user_id)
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
                user_id: row.try_get("user_id")?,
                entity_id: row.try_get("entity_id")?,
                entity_path,
                recursive: row.try_get("recursive")?,
                role_id: row.try_get("role_id")?,
                permissions: perms,
            });
        }
        Ok(out)
    }
}

fn row_to_user(row: sqlx::postgres::PgRow) -> Result<UserRecord, DbError> {
    Ok(UserRecord {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        email: row.try_get("email")?,
        password_hash: row.try_get("password_hash")?,
        active: row.try_get("active")?,
        created_at: row.try_get("created_at")?,
    })
}

#[async_trait]
impl TicketRepo for PostgresStore {
    async fn create_ticket(&self, ticket: &mut TicketRecord) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE tickets IN EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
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
                $1, $2, $3, $4, $5, $6, $7, $8, $9,
                $10, $11, $12, $13, $14, $15,
                $16, $17, $18, $19, $20
             )",
        )
        .bind(ticket.id)
        .bind(ticket.number)
        .bind(ticket.entity_id)
        .bind(&ticket.entity_path)
        .bind(&ticket.kind)
        .bind(&ticket.status)
        .bind(&ticket.priority)
        .bind(&ticket.impact)
        .bind(&ticket.urgency)
        .bind(&ticket.title)
        .bind(&ticket.description)
        .bind(ticket.requester_id)
        .bind(ticket.assignee_id)
        .bind(ticket.tto_due_at)
        .bind(ticket.ttr_due_at)
        .bind(ticket.pending_started_at)
        .bind(ticket.pending_total_secs)
        .bind(ticket.created_at)
        .bind(ticket.updated_at)
        .bind(ticket.resolved_at)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn get_ticket(&self, id: Uuid) -> Result<Option<TicketRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM tickets WHERE id = $1")
            .bind(id)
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
                status = $2,
                priority = $3,
                assignee_id = $4,
                ttr_due_at = $5,
                pending_started_at = $6,
                pending_total_secs = $7,
                updated_at = $8,
                resolved_at = $9
             WHERE id = $1",
        )
        .bind(ticket.id)
        .bind(&ticket.status)
        .bind(&ticket.priority)
        .bind(ticket.assignee_id)
        .bind(ticket.ttr_due_at)
        .bind(ticket.pending_started_at)
        .bind(ticket.pending_total_secs)
        .bind(ticket.updated_at)
        .bind(ticket.resolved_at)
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
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(followup.id)
        .bind(followup.ticket_id)
        .bind(followup.author_id)
        .bind(&followup.author_name)
        .bind(&followup.body)
        .bind(followup.is_private)
        .bind(followup.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_followups(&self, ticket_id: Uuid) -> Result<Vec<FollowupRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, ticket_id, author_id, author_name, body, is_private, created_at
             FROM ticket_followups WHERE ticket_id = $1 ORDER BY created_at ASC",
        )
        .bind(ticket_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(FollowupRecord {
                    id: r.try_get("id")?,
                    ticket_id: r.try_get("ticket_id")?,
                    author_id: r.try_get("author_id")?,
                    author_name: r.try_get("author_name")?,
                    body: r.try_get("body")?,
                    is_private: r.try_get("is_private")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect()
    }
}

fn row_to_ticket(row: sqlx::postgres::PgRow) -> Result<TicketRecord, DbError> {
    Ok(TicketRecord {
        id: row.try_get("id")?,
        number: row.try_get("number")?,
        entity_id: row.try_get("entity_id")?,
        entity_path: row.try_get("entity_path")?,
        kind: row.try_get("kind")?,
        status: row.try_get("status")?,
        priority: row.try_get("priority")?,
        impact: row.try_get("impact")?,
        urgency: row.try_get("urgency")?,
        title: row.try_get("title")?,
        description: row.try_get("description")?,
        requester_id: row.try_get("requester_id")?,
        assignee_id: row.try_get("assignee_id")?,
        tto_due_at: row.try_get("tto_due_at")?,
        ttr_due_at: row.try_get("ttr_due_at")?,
        pending_started_at: row.try_get("pending_started_at")?,
        pending_total_secs: row.try_get("pending_total_secs")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        resolved_at: row.try_get("resolved_at")?,
    })
}

#[async_trait]
impl AuditRepo for PostgresStore {
    async fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry, DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE audit_log IN EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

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
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(built.seq)
        .bind(built.id)
        .bind(built.actor_id)
        .bind(&built.entity_path)
        .bind(&built.action)
        .bind(&built.target_type)
        .bind(&built.target_id)
        .bind(&built.payload_json)
        .bind(built.created_at)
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
                    id: r.try_get("id")?,
                    seq: r.try_get("seq")?,
                    actor_id: r.try_get("actor_id")?,
                    entity_path: r.try_get("entity_path")?,
                    action: r.try_get("action")?,
                    target_type: r.try_get("target_type")?,
                    target_id: r.try_get("target_id")?,
                    payload_json: r.try_get("payload_json")?,
                    created_at: r.try_get("created_at")?,
                    prev_hash: r.try_get("prev_hash")?,
                    entry_hash: r.try_get("entry_hash")?,
                })
            })
            .collect()
    }
}
