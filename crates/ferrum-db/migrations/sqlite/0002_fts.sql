-- ACL-first native full-text search (SQLite FTS5).
--
-- One FTS row per ticket covering title, description and PUBLIC followups only.
-- Private followups are never written to this index, so a keyword that only
-- appears in a private technician note cannot be found through search.
CREATE VIRTUAL TABLE IF NOT EXISTS tickets_fts USING fts5(
    ticket_id UNINDEXED,
    title,
    description,
    followups,
    tokenize = 'unicode61 remove_diacritics 2'
);

INSERT INTO tickets_fts (ticket_id, title, description, followups)
SELECT t.id, t.title, t.description,
       COALESCE((SELECT group_concat(f.body, ' ')
                   FROM ticket_followups f
                  WHERE f.ticket_id = t.id AND f.is_private = 0), '')
  FROM tickets t;

CREATE TRIGGER IF NOT EXISTS tickets_fts_ai AFTER INSERT ON tickets
BEGIN
    INSERT INTO tickets_fts (ticket_id, title, description, followups)
    VALUES (new.id, new.title, new.description, '');
END;

CREATE TRIGGER IF NOT EXISTS tickets_fts_au AFTER UPDATE OF title, description ON tickets
BEGIN
    UPDATE tickets_fts SET title = new.title, description = new.description
     WHERE ticket_id = new.id;
END;

CREATE TRIGGER IF NOT EXISTS tickets_fts_ad AFTER DELETE ON tickets
BEGIN
    DELETE FROM tickets_fts WHERE ticket_id = old.id;
END;

CREATE TRIGGER IF NOT EXISTS tickets_fts_followup_ai AFTER INSERT ON ticket_followups
WHEN new.is_private = 0
BEGIN
    UPDATE tickets_fts
       SET followups = COALESCE((SELECT group_concat(f.body, ' ')
                                   FROM ticket_followups f
                                  WHERE f.ticket_id = new.ticket_id AND f.is_private = 0), '')
     WHERE ticket_id = new.ticket_id;
END;
