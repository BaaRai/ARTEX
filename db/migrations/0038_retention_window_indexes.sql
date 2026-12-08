-- Onda 18 (auditoria 08/12, B4): as podas por janela de retenção varrem
-- created_at em quatro tabelas sem índice próprio — activity só tem
-- idx_act_latest(exploration_id, created_at DESC), cujo prefixo esquerdo não
-- serve ao predicado global, e as outras três não tinham nada: o DELETE diário
-- era seq scan (medido antes desta migration: decision_ledger 98,96 ms / 7655
-- linhas filtradas; side_question_sessions 5,45 ms / 1428 linhas). Índice
-- simples em created_at dá ao planner o caminho de varredura por faixa — e o
-- ANALYZE pós-poda do retention.go passa a ter estatística de índice também.
CREATE INDEX IF NOT EXISTS idx_activity_created_at                   ON activity (created_at);
CREATE INDEX IF NOT EXISTS idx_conversation_activities_created_at    ON conversation_activities (created_at);
CREATE INDEX IF NOT EXISTS idx_decision_ledger_created_at            ON decision_ledger (created_at);
CREATE INDEX IF NOT EXISTS idx_side_question_sessions_created_at     ON side_question_sessions (created_at);