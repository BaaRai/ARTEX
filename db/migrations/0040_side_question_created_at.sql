-- A2 (auditoria 2026-12-07): side_question_sessions era a única tabela com
-- formato de log sem eixo de tempo — 205 MB que nada podava. O created_at
-- nasce com now(), então as linhas pré-migração envelhecam a partir daqui:
-- a primeira poda das antigas só morde depois de uma janela completa pós-deploy
-- (documentado em docs/OPS.md, seção de retenção).
ALTER TABLE side_question_sessions
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();