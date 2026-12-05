-- The trigger keeps outbox creation in the alert's transaction, covering every
-- alert insert path (including watchful escalations) without changing a poller.
-- It is gated so the mesh remains inert until an operator enables it.
CREATE TABLE mesh_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    install_id BLOB NOT NULL
);
INSERT INTO mesh_settings (id, enabled, install_id) VALUES (1, 0, randomblob(8));
CREATE TABLE mesh_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id),
    created_ts INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','sent','acked','expired')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt_ts INTEGER,
    acked_ts INTEGER
);
CREATE INDEX idx_mesh_outbox_pending ON mesh_outbox(state, id) WHERE state IN ('queued','sent');
CREATE TRIGGER mesh_outbox_on_alert AFTER INSERT ON alerts
WHEN (SELECT enabled FROM mesh_settings WHERE id = 1) = 1
BEGIN
    INSERT INTO mesh_outbox (alert_id, created_ts) VALUES (NEW.id, NEW.ts);
END;
