-- Performance indexes for hot ITSM query paths (SQLite).
-- Strictly mirrored in migrations/postgres/0009_perf_indexes.sql.

-- Tickets: requester portal, assignee/unassigned views, SLA risk, priority/status filters, recency.
CREATE INDEX IF NOT EXISTS idx_tickets_requester_updated
    ON tickets(requester_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tickets_assignee_status
    ON tickets(assignee_id, status);
CREATE INDEX IF NOT EXISTS idx_tickets_status_ttr
    ON tickets(status, ttr_due_at);
CREATE INDEX IF NOT EXISTS idx_tickets_priority_status
    ON tickets(priority, status);
CREATE INDEX IF NOT EXISTS idx_tickets_updated_at
    ON tickets(updated_at DESC);

-- Ticket followups: ordered timeline lookup per ticket (avoids temp B-tree sort).
CREATE INDEX IF NOT EXISTS idx_followups_ticket_created
    ON ticket_followups(ticket_id, created_at);

-- Audit log: per-target trail lookups and chronological SIEM/export scans.
CREATE INDEX IF NOT EXISTS idx_audit_target
    ON audit_log(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at
    ON audit_log(created_at DESC);

-- Users: case-insensitive email lookup (inbound mail & OIDC JIT).
CREATE INDEX IF NOT EXISTS idx_users_lower_email
    ON users(lower(email));

-- Attachments: ordered per-ticket listing.
CREATE INDEX IF NOT EXISTS idx_attachments_ticket_created
    ON attachments(ticket_id, created_at);

-- CMDB / KB / Vault operational filters.
CREATE INDEX IF NOT EXISTS idx_ci_items_status_criticality
    ON ci_items(status, criticality);
CREATE INDEX IF NOT EXISTS idx_kb_articles_visibility_updated
    ON kb_articles(visibility, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_secrets_linked_ticket
    ON vault_secrets(linked_ticket_id);
