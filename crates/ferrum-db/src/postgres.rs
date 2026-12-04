#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrum_core::audit::{GENESIS_HASH, HashChain};
use ferrum_core::{AuditEntry, Entity, EntityPath, Role, RoleAssignment};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::repo::{
    AttachmentRecord, AttachmentRepo, AuditRepo, CiItemRecord, CiRelationRecord, CiTypeRecord,
    CmdbRepo, DbError, DriftFindingRecord, EntityRepo, FollowupRecord, NewAuditEntry,
    OidcAssignmentInput, OidcUpsertOutcome, OidcUserUpsert, QuickView, SSO_PASSWORD_MARKER,
    TERMINAL_STATUSES, TicketRecord, TicketRepo, TicketSearchFilter, UserRecord, UserRepo,
    parse_permissions_json, sanitize_username, search_tokens, serialize_permissions_json,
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
    async fn upsert_oidc_user(&self, input: &OidcUserUpsert) -> Result<OidcUpsertOutcome, DbError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM user_identities WHERE provider = $1 AND subject = $2",
        )
        .bind(&input.provider)
        .bind(&input.subject)
        .fetch_optional(&mut *tx)
        .await?;

        let (user_id, created) = if let Some(user_id) = existing {
            sqlx::query("UPDATE users SET display_name = $2, email = $3 WHERE id = $1")
                .bind(user_id)
                .bind(&input.display_name)
                .bind(&input.email)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE user_identities SET last_login_at = $3 WHERE provider = $1 AND subject = $2",
            )
            .bind(&input.provider)
            .bind(&input.subject)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (user_id, false)
        } else {
            let base = sanitize_username(&input.username_hint);
            let mut username = base.clone();
            while sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE username = $1")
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
                 VALUES ($1, $2, $3, $4, $5, TRUE, $6)",
            )
            .bind(user_id)
            .bind(&username)
            .bind(&input.display_name)
            .bind(&input.email)
            .bind(SSO_PASSWORD_MARKER)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO user_identities (provider, subject, user_id, created_at, last_login_at)
                 VALUES ($1, $2, $3, $4, $4)",
            )
            .bind(&input.provider)
            .bind(&input.subject)
            .bind(user_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (user_id, true)
        };

        let mut desired: Vec<(Uuid, Uuid, bool, OidcAssignmentInput)> = Vec::new();
        let mut skipped = Vec::new();
        for a in &input.assignments {
            let entity: Option<Uuid> =
                sqlx::query_scalar("SELECT id FROM entities WHERE path = $1")
                    .bind(&a.entity_path)
                    .fetch_optional(&mut *tx)
                    .await?;
            let role: Option<Uuid> = sqlx::query_scalar("SELECT id FROM roles WHERE name = $1")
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
             WHERE user_id = $1 AND source = 'oidc'",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut current: Vec<(Uuid, Uuid, bool)> = Vec::new();
        for r in current_rows {
            current.push((
                r.try_get("entity_id")?,
                r.try_get("role_id")?,
                r.try_get("recursive")?,
            ));
        }
        current.sort();
        let mut wanted: Vec<(Uuid, Uuid, bool)> = desired
            .iter()
            .map(|(e, r, rec, _)| (*e, *r, *rec))
            .collect();
        wanted.sort();
        wanted.dedup();
        let assignments_changed = current != wanted;

        if assignments_changed {
            sqlx::query("DELETE FROM role_assignments WHERE user_id = $1 AND source = 'oidc'")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            for (e, r, rec, _) in &desired {
                sqlx::query(
                    "INSERT INTO role_assignments (id, user_id, entity_id, recursive, role_id, source)
                     VALUES ($1, $2, $3, $4, $5, 'oidc')
                     ON CONFLICT (user_id, entity_id, role_id) DO NOTHING",
                )
                .bind(Uuid::new_v4())
                .bind(user_id)
                .bind(e)
                .bind(rec)
                .bind(r)
                .execute(&mut *tx)
                .await?;
            }
        }

        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE id = $1",
        )
        .bind(user_id)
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

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, password_hash, active, created_at
             FROM users WHERE lower(email) = lower($1)",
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
    async fn search_tickets(&self, f: &TicketSearchFilter) -> Result<Vec<TicketRecord>, DbError> {
        if f.scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("SELECT t.* FROM tickets t WHERE (");
        for (i, scope) in f.scopes.iter().enumerate() {
            if i > 0 {
                qb.push(" OR ");
            }
            if scope.recursive {
                qb.push("left(t.entity_path, ")
                    .push_bind(scope.path.len() as i32)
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
                .map(|t| format!("{t}:*"))
                .collect::<Vec<_>>()
                .join(" & ");
            qb.push(" AND t.id IN (SELECT ticket_id FROM ticket_search WHERE doc @@ to_tsquery('simple', ")
                .push_bind(expr)
                .push("))");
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
            qb.push(" AND t.requester_id = ").push_bind(v);
        }
        match f.quick_view {
            QuickView::All => {}
            QuickView::Mine => {
                let Some(viewer) = f.viewer_id else {
                    return Ok(Vec::new());
                };
                qb.push(" AND (t.requester_id = ")
                    .push_bind(viewer)
                    .push(" OR t.assignee_id = ")
                    .push_bind(viewer)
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

    async fn get_ticket_by_number(&self, number: i64) -> Result<Option<TicketRecord>, DbError> {
        let row = sqlx::query("SELECT * FROM tickets WHERE number = $1")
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

fn push_open_only(qb: &mut QueryBuilder<'_, Postgres>) {
    qb.push(" AND t.status NOT IN (");
    for (i, st) in TERMINAL_STATUSES.iter().enumerate() {
        if i > 0 {
            qb.push(", ");
        }
        qb.push_bind(*st);
    }
    qb.push(")");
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

#[async_trait]
impl AttachmentRepo for PostgresStore {
    async fn create_attachment(&self, att: &AttachmentRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO attachments (
                id, ticket_id, entity_id, uploaded_by, filename, content_type,
                size_bytes, sha256, is_private, redacted_count, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(att.id)
        .bind(att.ticket_id)
        .bind(att.entity_id)
        .bind(att.uploaded_by)
        .bind(&att.filename)
        .bind(&att.content_type)
        .bind(att.size_bytes)
        .bind(&att.sha256)
        .bind(att.is_private)
        .bind(att.redacted_count)
        .bind(att.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_attachment(&self, id: Uuid) -> Result<Option<AttachmentRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, ticket_id, entity_id, uploaded_by, filename, content_type,
                    size_bytes, sha256, is_private, redacted_count, created_at
             FROM attachments WHERE id = $1",
        )
        .bind(id)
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
             FROM attachments WHERE ticket_id = $1 ORDER BY created_at ASC",
        )
        .bind(ticket_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_attachment).collect()
    }
}

fn row_to_attachment(r: sqlx::postgres::PgRow) -> Result<AttachmentRecord, DbError> {
    Ok(AttachmentRecord {
        id: r.try_get("id")?,
        ticket_id: r.try_get("ticket_id")?,
        entity_id: r.try_get("entity_id")?,
        uploaded_by: r.try_get("uploaded_by")?,
        filename: r.try_get("filename")?,
        content_type: r.try_get("content_type")?,
        size_bytes: r.try_get("size_bytes")?,
        sha256: r.try_get("sha256")?,
        is_private: r.try_get("is_private")?,
        redacted_count: r.try_get("redacted_count")?,
        created_at: r.try_get("created_at")?,
    })
}

#[async_trait]
impl CmdbRepo for PostgresStore {
    async fn upsert_ci_type(&self, ci_type: &CiTypeRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ci_types (slug, name, icon, attribute_schema_json, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (slug) DO UPDATE SET
                name = EXCLUDED.name,
                icon = EXCLUDED.icon,
                attribute_schema_json = EXCLUDED.attribute_schema_json",
        )
        .bind(&ci_type.slug)
        .bind(&ci_type.name)
        .bind(&ci_type.icon)
        .bind(&ci_type.attribute_schema_json)
        .bind(ci_type.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ci_type(&self, slug: &str) -> Result<Option<CiTypeRecord>, DbError> {
        let row = sqlx::query(
            "SELECT slug, name, icon, attribute_schema_json, created_at
             FROM ci_types WHERE slug = $1",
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
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(ci.id)
        .bind(ci.entity_id)
        .bind(&ci.entity_path)
        .bind(&ci.ci_type_slug)
        .bind(&ci.name)
        .bind(&ci.external_key)
        .bind(&ci.status)
        .bind(&ci.criticality)
        .bind(&ci.attributes_json)
        .bind(ci.last_seen_at)
        .bind(ci.created_at)
        .bind(ci.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ci(&self, id: Uuid) -> Result<Option<CiItemRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_type_slug, name, external_key,
                    status, criticality, attributes_json, last_seen_at, created_at, updated_at
             FROM ci_items WHERE id = $1",
        )
        .bind(id)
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
             FROM ci_items WHERE entity_id = $1 AND external_key = $2",
        )
        .bind(entity_id)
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
             SET name = $1, status = $2, criticality = $3, attributes_json = $4,
                 last_seen_at = $5, updated_at = $6
             WHERE id = $7",
        )
        .bind(&ci.name)
        .bind(&ci.status)
        .bind(&ci.criticality)
        .bind(&ci.attributes_json)
        .bind(ci.last_seen_at)
        .bind(ci.updated_at)
        .bind(ci.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_ci_relation(&self, rel: &CiRelationRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ci_relations (id, source_ci_id, target_ci_id, relation_kind, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (source_ci_id, target_ci_id, relation_kind) DO NOTHING",
        )
        .bind(rel.id)
        .bind(rel.source_ci_id)
        .bind(rel.target_ci_id)
        .bind(&rel.relation_kind)
        .bind(rel.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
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

    async fn link_ticket_ci(
        &self,
        ticket_id: Uuid,
        ci_id: Uuid,
        linked_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO ticket_cis (ticket_id, ci_id, linked_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (ticket_id, ci_id) DO NOTHING",
        )
        .bind(ticket_id)
        .bind(ci_id)
        .bind(linked_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_cis_for_ticket(&self, ticket_id: Uuid) -> Result<Vec<CiItemRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT c.id, c.entity_id, c.entity_path, c.ci_type_slug, c.name, c.external_key,
                    c.status, c.criticality, c.attributes_json, c.last_seen_at, c.created_at,
                    c.updated_at
             FROM ci_items c
             INNER JOIN ticket_cis tc ON tc.ci_id = c.id
             WHERE tc.ticket_id = $1
             ORDER BY c.name ASC",
        )
        .bind(ticket_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_ci_item).collect()
    }

    async fn list_ticket_ids_for_ci(&self, ci_id: Uuid) -> Result<Vec<Uuid>, DbError> {
        let rows = sqlx::query(
            "SELECT ticket_id FROM ticket_cis WHERE ci_id = $1 ORDER BY linked_at DESC",
        )
        .bind(ci_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| Ok(r.try_get("ticket_id")?))
            .collect()
    }

    async fn create_drift_finding(&self, finding: &DriftFindingRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO cmdb_drift_findings (
                id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                source, drift_kind, proposed_action, diff_json, status,
                detected_at, resolved_at, resolved_by
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(finding.id)
        .bind(finding.entity_id)
        .bind(&finding.entity_path)
        .bind(finding.ci_id)
        .bind(&finding.external_key)
        .bind(&finding.ci_name)
        .bind(&finding.ci_type_slug)
        .bind(&finding.source)
        .bind(&finding.drift_kind)
        .bind(&finding.proposed_action)
        .bind(&finding.diff_json)
        .bind(&finding.status)
        .bind(finding.detected_at)
        .bind(finding.resolved_at)
        .bind(finding.resolved_by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_drift_finding(&self, id: Uuid) -> Result<Option<DriftFindingRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, entity_id, entity_path, ci_id, external_key, ci_name, ci_type_slug,
                    source, drift_kind, proposed_action, diff_json, status,
                    detected_at, resolved_at, resolved_by
             FROM cmdb_drift_findings WHERE id = $1",
        )
        .bind(id)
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
                 FROM cmdb_drift_findings WHERE status = $1 ORDER BY detected_at DESC",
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
             SET ci_id = $1, status = $2, resolved_at = $3, resolved_by = $4
             WHERE id = $5",
        )
        .bind(finding.ci_id)
        .bind(&finding.status)
        .bind(finding.resolved_at)
        .bind(finding.resolved_by)
        .bind(finding.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn row_to_ci_type(r: sqlx::postgres::PgRow) -> Result<CiTypeRecord, DbError> {
    Ok(CiTypeRecord {
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        icon: r.try_get("icon")?,
        attribute_schema_json: r.try_get("attribute_schema_json")?,
        created_at: r.try_get("created_at")?,
    })
}

fn row_to_ci_item(r: sqlx::postgres::PgRow) -> Result<CiItemRecord, DbError> {
    Ok(CiItemRecord {
        id: r.try_get("id")?,
        entity_id: r.try_get("entity_id")?,
        entity_path: r.try_get("entity_path")?,
        ci_type_slug: r.try_get("ci_type_slug")?,
        name: r.try_get("name")?,
        external_key: r.try_get("external_key")?,
        status: r.try_get("status")?,
        criticality: r.try_get("criticality")?,
        attributes_json: r.try_get("attributes_json")?,
        last_seen_at: r.try_get("last_seen_at")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn row_to_ci_relation(r: sqlx::postgres::PgRow) -> Result<CiRelationRecord, DbError> {
    Ok(CiRelationRecord {
        id: r.try_get("id")?,
        source_ci_id: r.try_get("source_ci_id")?,
        target_ci_id: r.try_get("target_ci_id")?,
        relation_kind: r.try_get("relation_kind")?,
        created_at: r.try_get("created_at")?,
    })
}

fn row_to_drift_finding(r: sqlx::postgres::PgRow) -> Result<DriftFindingRecord, DbError> {
    Ok(DriftFindingRecord {
        id: r.try_get("id")?,
        entity_id: r.try_get("entity_id")?,
        entity_path: r.try_get("entity_path")?,
        ci_id: r.try_get("ci_id")?,
        external_key: r.try_get("external_key")?,
        ci_name: r.try_get("ci_name")?,
        ci_type_slug: r.try_get("ci_type_slug")?,
        source: r.try_get("source")?,
        drift_kind: r.try_get("drift_kind")?,
        proposed_action: r.try_get("proposed_action")?,
        diff_json: r.try_get("diff_json")?,
        status: r.try_get("status")?,
        detected_at: r.try_get("detected_at")?,
        resolved_at: r.try_get("resolved_at")?,
        resolved_by: r.try_get("resolved_by")?,
    })
}
