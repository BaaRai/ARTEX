-- Bind an approval message to the transport connection it was sent through.
-- Cleanup must never send its stored text to a replacement bot or API endpoint.
ALTER TABLE chat_bridge_approvals
    ADD COLUMN IF NOT EXISTS connection TEXT NOT NULL DEFAULT '';