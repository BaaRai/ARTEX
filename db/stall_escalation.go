package db

// ToolActionsSinceLastFact returns how many catalog tool invocations on this
// task postdate its newest fact node (0 while it has no facts). A long streak
// of such actions means the frontier kept probing without registering anything
// new — the stall signal behind dispatch-time model escalation. The count is a
// dispatch-time meter: it resets itself as soon as any new fact lands.
func (d *DB) ToolActionsSinceLastFact(taskID, explorationID int64) (int, error) {
	var n int
	err := d.QueryRow(`
SELECT COUNT(*)
FROM tool_usage tu
WHERE tu.task_id = $1
  AND tu.ts > COALESCE((
      SELECT MAX(n.created_at)
      FROM exploration_nodes n
      WHERE n.exploration_id = $2 AND n.kind = 'fact'
  ), '1970-01-01 00:00:00+00')`, taskID, explorationID).Scan(&n)
	return n, err
}
