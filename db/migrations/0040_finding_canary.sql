-- 0040: findings.canary — the R2 XBOW-style canary token (boundary-leak check).
-- When non-empty, server.RunDeterministicPrecheck runs validators.ValidateCanary
-- instead of the class heuristic: recovery of the planted secret CONFIRMS an
-- IDOR / business-logic leak (the boundary broke); stable absence REFUTES (it held).
-- Mirrors counterevidence / confidence_rationale — optional text, empty = not declared.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS canary TEXT NOT NULL DEFAULT '';