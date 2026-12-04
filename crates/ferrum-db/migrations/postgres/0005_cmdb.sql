CREATE TABLE IF NOT EXISTS ci_types (
    slug TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    icon TEXT NOT NULL,
    attribute_schema_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS ci_items (
    id UUID PRIMARY KEY NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    ci_type_slug TEXT NOT NULL REFERENCES ci_types(slug) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    external_key TEXT NOT NULL,
    status TEXT NOT NULL,
    criticality TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ci_items_entity_extkey
    ON ci_items(entity_id, external_key);
CREATE INDEX IF NOT EXISTS idx_ci_items_entity_path ON ci_items(entity_path);
CREATE INDEX IF NOT EXISTS idx_ci_items_type ON ci_items(ci_type_slug);

CREATE TABLE IF NOT EXISTS ci_relations (
    id UUID PRIMARY KEY NOT NULL,
    source_ci_id UUID NOT NULL REFERENCES ci_items(id) ON DELETE CASCADE,
    target_ci_id UUID NOT NULL REFERENCES ci_items(id) ON DELETE CASCADE,
    relation_kind TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ci_relations_unique
    ON ci_relations(source_ci_id, target_ci_id, relation_kind);
CREATE INDEX IF NOT EXISTS idx_ci_relations_source ON ci_relations(source_ci_id);
CREATE INDEX IF NOT EXISTS idx_ci_relations_target ON ci_relations(target_ci_id);

CREATE TABLE IF NOT EXISTS ticket_cis (
    ticket_id UUID NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    ci_id UUID NOT NULL REFERENCES ci_items(id) ON DELETE CASCADE,
    linked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (ticket_id, ci_id)
);

CREATE INDEX IF NOT EXISTS idx_ticket_cis_ci ON ticket_cis(ci_id);

CREATE TABLE IF NOT EXISTS cmdb_drift_findings (
    id UUID PRIMARY KEY NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    ci_id UUID REFERENCES ci_items(id) ON DELETE SET NULL,
    external_key TEXT NOT NULL,
    ci_name TEXT NOT NULL,
    ci_type_slug TEXT NOT NULL,
    source TEXT NOT NULL,
    drift_kind TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    diff_json TEXT NOT NULL,
    status TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    resolved_by UUID REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_cmdb_drift_status ON cmdb_drift_findings(status);
CREATE INDEX IF NOT EXISTS idx_cmdb_drift_entity_path ON cmdb_drift_findings(entity_path);
CREATE INDEX IF NOT EXISTS idx_cmdb_drift_ci ON cmdb_drift_findings(ci_id);
