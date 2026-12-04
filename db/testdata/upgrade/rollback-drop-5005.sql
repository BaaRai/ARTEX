-- Guarded drop of migration 5005 (chat_bridges, chat_bridge_chats) after a rollback to a binary that does not ship it
-- (issue #9, docs/chat-bridge.md). Optional: the tables are ignored by older binaries, which start with
-- ARTEX_SCHEMA_ALLOW_NEWER=5005. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5005.sql
-- It acts only when 5005 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the chat bridge
-- configuration (the bot token, the allowlists, the update cursor) and the task each chat selected: enter them again
-- after the next upgrade.
-- Order of the recipes on a database this release started: this file first, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5005 is recorded).
-- This file is run by db/chat_bridge_migration_test.go and db/upgrade_rollback_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5005 THEN
    RAISE EXCEPTION '5005 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5005 AND name = '5005_chat_bridges.sql') THEN
    RAISE EXCEPTION '5005 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5005 AND name = '5005_chat_bridges.sql';
DROP TABLE IF EXISTS chat_bridge_chats;
DROP TABLE IF EXISTS chat_bridges;
COMMIT;
