-- Knowledge Base articles, versioned revisions, FTS5 index, and Sovereign AI FinOps / Policy tables (SQLite).

CREATE TABLE IF NOT EXISTS kb_articles (
    id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    entity_path TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    body_md TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    visibility TEXT NOT NULL CHECK (visibility IN ('Public', 'Internal')),
    version INTEGER NOT NULL DEFAULT 1,
    embedding_json TEXT NOT NULL DEFAULT '[]',
    author_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kb_articles_entity_path ON kb_articles(entity_path);
CREATE INDEX IF NOT EXISTS idx_kb_articles_visibility ON kb_articles(visibility);

CREATE TABLE IF NOT EXISTS kb_revisions (
    id TEXT PRIMARY KEY,
    article_id TEXT NOT NULL REFERENCES kb_articles(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    body_md TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    visibility TEXT NOT NULL CHECK (visibility IN ('Public', 'Internal')),
    author_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE(article_id, version)
);

CREATE INDEX IF NOT EXISTS idx_kb_revisions_article ON kb_revisions(article_id, version DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
    article_id UNINDEXED,
    title,
    body_md,
    tags,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS kb_fts_ai AFTER INSERT ON kb_articles
BEGIN
    INSERT INTO kb_fts (article_id, title, body_md, tags)
    VALUES (new.id, new.title, new.body_md, new.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS kb_fts_au AFTER UPDATE OF title, body_md, tags_json ON kb_articles
BEGIN
    UPDATE kb_fts
       SET title = new.title,
           body_md = new.body_md,
           tags = new.tags_json
     WHERE article_id = new.id;
END;

CREATE TRIGGER IF NOT EXISTS kb_fts_ad AFTER DELETE ON kb_articles
BEGIN
    DELETE FROM kb_fts WHERE article_id = old.id;
END;

CREATE TABLE IF NOT EXISTS ai_entity_policies (
    entity_path TEXT PRIMARY KEY,
    sovereign_only INTEGER NOT NULL DEFAULT 1,
    monthly_budget_usd REAL NOT NULL DEFAULT 50.0,
    monthly_token_limit INTEGER NOT NULL DEFAULT 1000000,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_usage_ledger (
    id TEXT PRIMARY KEY,
    entity_path TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    cache_hit INTEGER NOT NULL DEFAULT 0,
    sovereign_local INTEGER NOT NULL DEFAULT 1,
    redacted_secrets INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_entity_created ON ai_usage_ledger(entity_path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_created ON ai_usage_ledger(created_at DESC);
