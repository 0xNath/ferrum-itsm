CREATE TABLE IF NOT EXISTS workflow_definitions (
    id TEXT PRIMARY KEY NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    nodes_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_defs_entity_path ON workflow_definitions(entity_path);

CREATE TABLE IF NOT EXISTS workflow_instances (
    id TEXT PRIMARY KEY NOT NULL,
    definition_id TEXT NOT NULL REFERENCES workflow_definitions(id) ON DELETE RESTRICT,
    definition_slug TEXT NOT NULL,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_node_id TEXT NOT NULL,
    context_json TEXT NOT NULL,
    trace_json TEXT NOT NULL,
    requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_instances_entity_path ON workflow_instances(entity_path);
CREATE INDEX IF NOT EXISTS idx_wf_instances_status ON workflow_instances(status);

CREATE TABLE IF NOT EXISTS workflow_approvals (
    id TEXT PRIMARY KEY NOT NULL,
    instance_id TEXT NOT NULL REFERENCES workflow_instances(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    approver_role TEXT NOT NULL,
    quorum_required INTEGER NOT NULL,
    total_approvers INTEGER NOT NULL,
    allow_self_approval INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    decisions_json TEXT NOT NULL,
    escalate_to_role TEXT,
    due_at TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_approvals_instance ON workflow_approvals(instance_id);
CREATE INDEX IF NOT EXISTS idx_wf_approvals_status ON workflow_approvals(status);

CREATE TABLE IF NOT EXISTS form_definitions (
    id TEXT PRIMARY KEY NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    workflow_definition_id TEXT REFERENCES workflow_definitions(id) ON DELETE SET NULL,
    questions_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_form_defs_entity_path ON form_definitions(entity_path);

CREATE TABLE IF NOT EXISTS freeze_windows (
    id TEXT PRIMARY KEY NOT NULL,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    name TEXT NOT NULL,
    reason TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    enforcement TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_freeze_windows_entity_path ON freeze_windows(entity_path);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY NOT NULL,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    stage TEXT NOT NULL,
    budget REAL NOT NULL DEFAULT 0.0,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    linked_workflow_instance_id TEXT REFERENCES workflow_instances(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_entity_path ON projects(entity_path);
