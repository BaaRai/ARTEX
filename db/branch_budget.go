package db

import (
	"context"
	"database/sql"
)

const intentTurnsRead = 200 // intents read, the newest runs first

// IntentTurns is an intent that a worker took, with the model turns it made since its last
// gain: all of them when it gained nothing.
type IntentTurns struct {
	Intent *Node
	Turns  int
	Gained bool
}

// RecentIntentTurns returns the turns of the intents under way, then of the ended ones,
// newest end first. Each model turn of a run leaves one usage row in its activity. What
// counts as a gain is what counts for the ranking of intents and for dead ends. The lookups
// have the form of deadEndsSQL, for the same reasons.
func (s *ExplorationStore) RecentIntentTurns(ctx context.Context) ([]IntentTurns, error) {
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (IntentTurns, error) {
		var it IntentTurns
		n, err := scanNode(scanAlso{rows, []any{&it.Gained, &it.Turns}})
		it.Intent = n
		return it, err
	}, `SELECT `+nodeCols+`, gain.at IS NOT NULL, usage.turns
FROM (
  SELECT * FROM exploration_nodes
  WHERE exploration_id=$1 AND kind='intent' AND state IN ('running','paused','done','exhausted','blocked','stopped')
  ORDER BY completed_at DESC NULLS FIRST, id DESC LIMIT $2
) i
CROSS JOIN LATERAL (
  SELECT max(n.created_at) AS at FROM exploration_edges e
  JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
  WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND `+intentGain+`
) gain
CROSS JOIN LATERAL (
  SELECT count(*) AS turns FROM activity a
  WHERE a.exploration_id=i.exploration_id AND a.node_id=i.id AND a.kind='usage' AND (gain.at IS NULL OR a.created_at>gain.at)
) usage
ORDER BY i.completed_at DESC NULLS FIRST, i.id DESC`, s.expID, intentTurnsRead)
}

// scanAlso reads further columns after the ones its reader asks for.
type scanAlso struct {
	rows *sql.Rows
	more []any
}

func (s scanAlso) Scan(dest ...any) error { return s.rows.Scan(append(dest, s.more...)...) }
