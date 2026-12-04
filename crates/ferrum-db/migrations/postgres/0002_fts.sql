-- ACL-first native full-text search (PostgreSQL tsvector + GIN).
--
-- One search document per ticket covering title, description and PUBLIC followups
-- only. Private followups are never written to the index, so a keyword that only
-- appears in a private technician note cannot be found through search.
CREATE TABLE IF NOT EXISTS ticket_search (
    ticket_id UUID PRIMARY KEY REFERENCES tickets(id) ON DELETE CASCADE,
    doc TSVECTOR NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ticket_search_doc ON ticket_search USING GIN (doc);

CREATE OR REPLACE FUNCTION ferrum_refresh_ticket_search(tid UUID) RETURNS VOID AS $$
    INSERT INTO ticket_search (ticket_id, doc)
    SELECT t.id,
           setweight(to_tsvector('simple', t.title), 'A')
        || setweight(to_tsvector('simple', t.description), 'B')
        || setweight(to_tsvector('simple', COALESCE(
               (SELECT string_agg(f.body, ' ')
                  FROM ticket_followups f
                 WHERE f.ticket_id = t.id AND NOT f.is_private), '')), 'C')
      FROM tickets t
     WHERE t.id = tid
    ON CONFLICT (ticket_id) DO UPDATE SET doc = EXCLUDED.doc;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION ferrum_ticket_search_ticket_trg() RETURNS TRIGGER AS $$
BEGIN
    PERFORM ferrum_refresh_ticket_search(NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION ferrum_ticket_search_followup_trg() RETURNS TRIGGER AS $$
BEGIN
    PERFORM ferrum_refresh_ticket_search(NEW.ticket_id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS tickets_search_aiu ON tickets;
CREATE TRIGGER tickets_search_aiu
    AFTER INSERT OR UPDATE OF title, description ON tickets
    FOR EACH ROW EXECUTE FUNCTION ferrum_ticket_search_ticket_trg();

DROP TRIGGER IF EXISTS ticket_followups_search_ai ON ticket_followups;
CREATE TRIGGER ticket_followups_search_ai
    AFTER INSERT ON ticket_followups
    FOR EACH ROW WHEN (NOT NEW.is_private)
    EXECUTE FUNCTION ferrum_ticket_search_followup_trg();

SELECT ferrum_refresh_ticket_search(id) FROM tickets;
