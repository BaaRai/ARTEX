package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
)

// A URL is one row in assets, however many tasks register it. The first task
// linked to the row owns its address, and each stored auth entry belongs to the
// task that saved it. Tasks with a direct source relation share both.

// upsertUnrelatedTask is true in an ON CONFLICT clause when the writing task is
// neither the owner of the row nor directly related to it. Such a write leaves
// the address alone: an ip/cidr scope matches on it, so a new address would move
// the row of the owner into the scope of the writer.
const upsertUnrelatedTask = `EXISTS (
        SELECT 1
        FROM (SELECT link.task_id FROM task_asset_links link WHERE link.asset_id = assets.id
              ORDER BY link.created_at, link.task_id LIMIT 1) owner
        CROSS JOIN unnest(EXCLUDED.task_ids) writer(task_id)
        WHERE owner.task_id <> writer.task_id
          AND NOT EXISTS (SELECT 1 FROM task_relations relation
                          WHERE (relation.task_id, relation.source_task_id) IN ((owner.task_id, writer.task_id), (writer.task_id, owner.task_id))))`

// authTaskKey names the saving task inside a stored auth entry. It stays in the
// database: scanAssets takes it out of every entry.
const authTaskKey = "_task_id"

// authOfTask returns copies of items that name taskID as the task that saved them.
func authOfTask(items []map[string]any, taskID int64) []map[string]any {
	out := make([]map[string]any, len(items))
	for i, item := range items {
		out[i] = make(map[string]any, len(item)+1)
		maps.Copy(out[i], item)
		delete(out[i], authTaskKey)
		if taskID > 0 {
			out[i][authTaskKey] = taskID
		}
	}
	return out
}

// splitAuthTasks moves the saving tasks from the auth entries to authTasks, 0 for
// an entry without one, and joins the entries that differ in nothing else.
func (a *Asset) splitAuthTasks() {
	stored := a.Auth
	a.Auth = nil
	index := make(map[string]int, len(stored))
	for _, item := range stored {
		task, _ := item[authTaskKey].(float64)
		delete(item, authTaskKey)
		key, _ := json.Marshal(item)
		i, ok := index[string(key)]
		if !ok {
			i = len(a.Auth)
			index[string(key)] = i
			a.Auth = append(a.Auth, item)
			a.authTasks = append(a.authTasks, nil)
		}
		a.authTasks[i] = append(a.authTasks[i], int64(task))
	}
}

// keepTaskAuth leaves the auth entries that taskID may read: its own ones and
// those of its direct source and target tasks. An entry that names no task, stored
// by the operator or before entries had one, counts as the owner's. An asset that
// the operator attached to the task keeps all of them.
func (s *AssetStore) keepTaskAuth(taskID int64, assets []*Asset) error {
	ctx := context.Background()
	var check []*Asset
	var ids []int64
	for _, a := range assets {
		if len(a.Auth) > 0 && a.TaskSource != "manual" {
			check, ids = append(check, a), append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	related, err := queryListContext(ctx, s.db, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) }, `
SELECT source_task_id FROM task_relations WHERE task_id=$1
UNION SELECT task_id FROM task_relations WHERE source_task_id=$1`, taskID)
	if err != nil {
		return err
	}
	readable := map[int64]bool{taskID: true}
	for _, id := range related {
		readable[id] = true
	}
	owners, err := queryListContext(ctx, s.db, func(rows *sql.Rows) (o [2]int64, err error) { return o, rows.Scan(&o[0], &o[1]) }, `
SELECT DISTINCT ON (asset_id) asset_id, task_id
FROM task_asset_links WHERE asset_id=ANY($1::bigint[])
ORDER BY asset_id, created_at, task_id`, ids)
	if err != nil {
		return err
	}
	owned := make(map[int64]int64, len(owners))
	for _, o := range owners {
		owned[o[0]] = o[1]
	}
	for _, a := range check {
		owner := owned[a.ID]
		ownerReadable := owner == 0 || readable[owner]
		var auth []map[string]any
		for i, item := range a.Auth {
			for _, task := range a.authTasks[i] {
				if readable[task] || task == 0 && ownerReadable {
					auth = append(auth, item)
					break
				}
			}
		}
		// The asset is a copy for this task: authTasks is not needed past here.
		a.Auth, a.authTasks = auth, nil
	}
	return nil
}

// GetByIDsForTask returns those of ids that are assets of taskID: the ones linked
// to it or to a direct source task, and the ones in the approved scope of these
// tasks (see AssetsOutsideTask). taskID<=0 falls back to the global GetByIDs.
func (s *AssetStore) GetByIDsForTask(taskID int64, ids []int64) ([]*Asset, error) {
	if taskID <= 0 {
		return s.GetByIDs(ids)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return s.queryTaskAssets(taskID, `WITH `+scopeTargetCTE+`,
in_scope AS MATERIALIZED (SELECT target.id FROM target WHERE target.id = ANY($2::bigint[])) `+assetSelectCols+`
WHERE id = ANY($2::bigint[])
  AND (task_ids && ARRAY(SELECT task_id FROM context_tasks) OR id IN (SELECT in_scope.id FROM in_scope))
ORDER BY last_seen DESC, id DESC`, taskID, ids)
}
