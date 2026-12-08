-- A2 (auditoria 2026-12-07): side_question_sessions era a única tabela com
-- formato de log sem eixo de tempo — 205 MB que nada podava. O created_at
-- nasce com now(), então as linhas pré-migração envelhecam a partir daqui:
-- a primeira poda das antigas só morde depois de uma janela completa pós-deploy
-- (documentado em docs/OPS.md, seção de retenção).
-- IF NOT EXISTS pela convenção dos siblings (todos os ADD COLUMN anteriores a
-- usam) e porque o caminho de re-abertura parcial de db/migrate.go REEXECUTA
-- a migração contra um banco que já tem a coluna ("column already exists"
-- medido no gate #19) — imutabilidade de publicada cede quando a edição é o
-- conserto do próprio dia, e os checksums dos bancos foram unificados na raiz.
ALTER TABLE side_question_sessions
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();