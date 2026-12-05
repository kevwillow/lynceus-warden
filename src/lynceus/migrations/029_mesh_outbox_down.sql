-- Reverses 029; removing the trigger first leaves alerts writable during rollback.
DROP TRIGGER IF EXISTS mesh_outbox_on_alert;
DROP INDEX IF EXISTS idx_mesh_outbox_pending;
DROP TABLE IF EXISTS mesh_outbox;
DROP TABLE IF EXISTS mesh_settings;
