CREATE TABLE IF NOT EXISTS workflow_definitions (
    id UUID PRIMARY KEY NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    nodes_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_defs_entity_path ON workflow_definitions(entity_path);

CREATE TABLE IF NOT EXISTS workflow_instances (
    id UUID PRIMARY KEY NOT NULL,
    definition_id UUID NOT NULL REFERENCES workflow_definitions(id) ON DELETE RESTRICT,
    definition_slug TEXT NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_node_id TEXT NOT NULL,
    context_json TEXT NOT NULL,
    trace_json TEXT NOT NULL,
    requester_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_instances_entity_path ON workflow_instances(entity_path);
CREATE INDEX IF NOT EXISTS idx_wf_instances_status ON workflow_instances(status);

CREATE TABLE IF NOT EXISTS workflow_approvals (
    id UUID PRIMARY KEY NOT NULL,
    instance_id UUID NOT NULL REFERENCES workflow_instances(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    approver_role TEXT NOT NULL,
    quorum_required INTEGER NOT NULL,
    total_approvers INTEGER NOT NULL,
    allow_self_approval BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL,
    decisions_json TEXT NOT NULL,
    escalate_to_role TEXT,
    due_at TIMESTAMPTZ,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wf_approvals_instance ON workflow_approvals(instance_id);
CREATE INDEX IF NOT EXISTS idx_wf_approvals_status ON workflow_approvals(status);

CREATE TABLE IF NOT EXISTS form_definitions (
    id UUID PRIMARY KEY NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    workflow_definition_id UUID REFERENCES workflow_definitions(id) ON DELETE SET NULL,
    questions_json TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_form_defs_entity_path ON form_definitions(entity_path);

CREATE TABLE IF NOT EXISTS freeze_windows (
    id UUID PRIMARY KEY NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    name TEXT NOT NULL,
    reason TEXT NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    enforcement TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_freeze_windows_entity_path ON freeze_windows(entity_path);

CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY NOT NULL,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
    entity_path TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    stage TEXT NOT NULL,
    budget DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    linked_workflow_instance_id UUID REFERENCES workflow_instances(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_entity_path ON projects(entity_path);
