package db

import (
	"context"
	"database/sql"
)

// AssetsOutsideTask returns those of ids that the task must not name,
// in the given order. All tasks share one asset table, so an id that a model made
// up or counted ("1") usually exists, as an asset of another task. Allowed is what
// the task or a direct source task has, and what list_assets returns: the approved
// scope of these tasks. Only ids is judged, however many assets the task has.
func (s *ExplorationStore) AssetsOutsideTask(ctx context.Context, taskID int64, ids []int64) ([]int64, error) {
	if taskID <= 0 || len(ids) == 0 {
		return nil, nil
	}
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`WITH `+scopeTargetCTE+`,
in_scope AS MATERIALIZED (SELECT target.id FROM target WHERE target.id = ANY($2::bigint[]))
SELECT given.id FROM unnest($2::bigint[]) WITH ORDINALITY given(id, n)
WHERE NOT EXISTS (SELECT 1 FROM in_scope WHERE in_scope.id = given.id)
  AND NOT EXISTS (SELECT 1 FROM assets a WHERE a.id = given.id AND a.task_ids && ARRAY(SELECT task_id FROM context_tasks))
ORDER BY given.n`, taskID, ids)
}

// AssetsOfOtherTasks is AssetsOutsideTask without the ids that no asset has.
func (s *ExplorationStore) AssetsOfOtherTasks(ctx context.Context, taskID int64, ids []int64) ([]int64, error) {
	outside, err := s.AssetsOutsideTask(ctx, taskID, ids)
	if err != nil || len(outside) == 0 {
		return nil, err
	}
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`SELECT id FROM assets WHERE id = ANY($1::bigint[]) ORDER BY id`, outside)
}
