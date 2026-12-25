package db

import "context"

// StalledIntents counts the finished intents (done, exhausted, blocked) since the last
// one that made progress (intentGain), newest first. An intent that was stopped by the
// planner or the operator, blocked because no model had quota left, or cut off because
// the task was ending says nothing about the approach and does not count.
//
// current is the intent about to run, which is not finished. When it was reopened, its
// earlier end is gone from its row, so the automatic checkpoint that end left stands for
// it.
func (s *ExplorationStore) StalledIntents(ctx context.Context, current int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `WITH ended AS (
  SELECT id, completed_at AS ended_at, state='exhausted' AND COALESCE((
    SELECT n.payload->>'subtype'=$4 AND n.payload->>'checkpoint' LIKE 'Stopped: `+StopTaskEnding+`%'
    FROM exploration_edges e
    JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
    WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
      AND n.payload->>'checkpoint'<>''
    ORDER BY n.id DESC LIMIT 1
  ), false) AS cut FROM exploration_nodes i
  WHERE exploration_id=$1 AND kind='intent'
    AND state IN ('done','exhausted','blocked') AND COALESCE(blocked_reason,'')<>$3
  UNION ALL
  SELECT $2::bigint, max(n.created_at), false FROM exploration_edges e
  JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
  WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
    AND n.payload->>'subtype'=$4
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: `+StopByPlanner+`%'
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: `+StopNoModel+`%'
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: `+StopTaskEnding+`%'
  HAVING count(*)>0
), scored AS (
  SELECT cut, bool_or(EXISTS (
    SELECT 1 FROM exploration_edges e
    JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
    WHERE e.exploration_id=$1 AND e.src_id=ended.id AND e.rel='yields' AND `+intentGain+`
  )) OVER (ORDER BY ended_at DESC NULLS LAST, id DESC) AS gained FROM ended
)
SELECT count(*) FROM scored WHERE NOT gained AND NOT cut`,
		s.expID, current, IntentBlockedLLMQuota, FactSubtypeAutoCheckpoint).Scan(&n)
	return n, err
}
