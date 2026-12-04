-- Knowledge Base articles, versioned revisions, tsvector+GIN index, and Sovereign AI FinOps / Policy tables (PostgreSQL).
-- Note: Embeddings are stored as JSON float arrays (`embedding_json`) so standard PostgreSQL 16
-- runs hybrid BM25 + cosine vector RAG cleanly in pure Rust without requiring a custom pgvector
-- extension; optional pgvector upgrade path is documented in README.md.

CREATE TABLE IF NOT EXISTS kb_articles (
    id UUID PRIMARY KEY,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    entity_path TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    body_md TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    visibility TEXT NOT NULL CHECK (visibility IN ('Public', 'Internal')),
    version INTEGER NOT NULL DEFAULT 1,
    embedding_json TEXT NOT NULL DEFAULT '[]',
    author_id UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kb_articles_entity_path ON kb_articles(entity_path);
CREATE INDEX IF NOT EXISTS idx_kb_articles_visibility ON kb_articles(visibility);

CREATE TABLE IF NOT EXISTS kb_revisions (
    id UUID PRIMARY KEY,
    article_id UUID NOT NULL REFERENCES kb_articles(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    body_md TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    visibility TEXT NOT NULL CHECK (visibility IN ('Public', 'Internal')),
    author_id UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(article_id, version)
);

CREATE INDEX IF NOT EXISTS idx_kb_revisions_article ON kb_revisions(article_id, version DESC);

CREATE TABLE IF NOT EXISTS kb_search (
    article_id UUID PRIMARY KEY REFERENCES kb_articles(id) ON DELETE CASCADE,
    doc TSVECTOR NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kb_search_doc ON kb_search USING GIN (doc);

CREATE OR REPLACE FUNCTION ferrum_refresh_kb_search(aid UUID) RETURNS VOID AS $$
    INSERT INTO kb_search (article_id, doc)
    SELECT a.id,
           setweight(to_tsvector('simple', a.title), 'A')
        || setweight(to_tsvector('simple', a.tags_json), 'B')
        || setweight(to_tsvector('simple', a.body_md), 'C')
      FROM kb_articles a
     WHERE a.id = aid
    ON CONFLICT (article_id) DO UPDATE SET doc = EXCLUDED.doc;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION ferrum_kb_search_trg() RETURNS TRIGGER AS $$
BEGIN
    PERFORM ferrum_refresh_kb_search(NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS kb_search_aiu ON kb_articles;
CREATE TRIGGER kb_search_aiu
    AFTER INSERT OR UPDATE OF title, body_md, tags_json ON kb_articles
    FOR EACH ROW EXECUTE FUNCTION ferrum_kb_search_trg();

CREATE TABLE IF NOT EXISTS ai_entity_policies (
    entity_path TEXT PRIMARY KEY,
    sovereign_only BOOLEAN NOT NULL DEFAULT TRUE,
    monthly_budget_usd DOUBLE PRECISION NOT NULL DEFAULT 50.0,
    monthly_token_limit BIGINT NOT NULL DEFAULT 1000000,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_usage_ledger (
    id UUID PRIMARY KEY,
    entity_path TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens BIGINT NOT NULL,
    completion_tokens BIGINT NOT NULL,
    estimated_cost_usd DOUBLE PRECISION NOT NULL,
    cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    sovereign_local BOOLEAN NOT NULL DEFAULT TRUE,
    redacted_secrets INTEGER NOT NULL DEFAULT 0,
    latency_ms BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_entity_created ON ai_usage_ledger(entity_path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_created ON ai_usage_ledger(created_at DESC);
