-- downgrade-safe: yes: additive (two tables); earlier releases never reference them
-- Inbound chat bridge (issue #9): an operator drives ARTEX from a chat app.
--
-- chat_bridges holds one row per transport kind ('telegram' first). It is
-- global configuration, like notification_channels, and not part of a task
-- archive. config holds the bot token in clear JSON, the same way
-- notification_channels.config holds a channel's credentials; the API masks it
-- in every response. allowed_chats is the allowlist of chat ids and
-- allowed_users the user ids served inside an allowed group, both JSON arrays
-- of strings. Only listed chats are served: an empty list serves none and only
-- tells each chat its own ID. A new bridge is disabled.
--
-- poll_offset is the transport's update cursor, committed before an update is
-- acted on so a restart never replays a command. config_version grows on every
-- save; the poller writes its cursor only for the version it read, so the
-- cursor of an old bot can never land on a row whose token was just replaced.
-- updated_at is set by the save statement, not a trigger, so cursor writes
-- leave it alone.
--
-- share_text off (the default) keeps every message the bot sends to fixed
-- wording, titles, statuses, counts and links. On, the bot also sends filtered
-- excerpts of free-form text (a main-agent answer, the description of an
-- unnamed task). The filter masks common credential shapes but cannot know
-- every one, which is why sending them is a per-bridge opt-in.
CREATE TABLE IF NOT EXISTS chat_bridges (
    id             BIGSERIAL PRIMARY KEY,
    kind           TEXT NOT NULL UNIQUE,
    enabled        BOOLEAN NOT NULL DEFAULT false,
    config         JSONB NOT NULL DEFAULT '{}'::jsonb,
    allowed_chats  JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_users  JSONB NOT NULL DEFAULT '[]'::jsonb,
    share_text     BOOLEAN NOT NULL DEFAULT false,
    poll_offset    BIGINT NOT NULL DEFAULT 0,
    config_version BIGINT NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- chat_bridge_chats keeps the task a chat selected with /task, so the
-- selection survives a restart. Deleting the task or the bridge removes it;
-- archiving a task keeps the tasks row, so the archive path deletes the rows
-- of the task itself. chat_type is the transport's type of the chat
-- ('private', 'group', ...), recorded for the approval pushes a later change
-- adds; '' means unknown.
CREATE TABLE IF NOT EXISTS chat_bridge_chats (
    kind       TEXT NOT NULL REFERENCES chat_bridges(kind) ON DELETE CASCADE,
    chat_id    TEXT NOT NULL,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    chat_type  TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (kind, chat_id)
);
CREATE INDEX IF NOT EXISTS chat_bridge_chats_task_idx ON chat_bridge_chats(task_id);
