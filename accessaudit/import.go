package accessaudit

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ImportedEvent comes from a trusted producer, not the operator ingest API.
// Key identifies one observation across retries; Event.ID is producer-local.
type ImportedEvent struct {
	Key   string `json:"key"`
	Event Event  `json:"event"`
}

func (s *Store) initImports() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS access_imports (
 key TEXT PRIMARY KEY, event_id INTEGER NOT NULL REFERENCES access_events(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS access_import_event ON access_imports(event_id);
 CREATE TABLE IF NOT EXISTS access_sources (
 source TEXT PRIMARY KEY, cursor TEXT NOT NULL, gaps INTEGER NOT NULL DEFAULT 0);`)
	return err
}

func (s *Store) ImportCursor(ctx context.Context, source string) (string, error) {
	var cursor string
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM access_sources WHERE source=?`, source).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return cursor, err
}

func (s *Store) ImportGaps(ctx context.Context) (int64, error) {
	var gaps int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(gaps),0) FROM access_sources`).Scan(&gaps)
	return gaps, err
}

// Import commits observations and the producer cursor together. A failed import
// is retried without loss, and a repeated page cannot duplicate observations.
// It preserves the producer's observation time instead of inventing access at
// collection time. Only trusted runner collection calls this method.
func (s *Store) Import(ctx context.Context, source, previous, next string, records []ImportedEvent, gap bool) error {
	if source == "" || len(source) > 128 || len(previous) > 256 || len(next) > 256 || len(records) > 200 {
		return errors.New("invalid audit import")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errors.New("access audit closed")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cursor string
	err = tx.QueryRowContext(ctx, `SELECT cursor FROM access_sources WHERE source=?`, source).Scan(&cursor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if cursor != previous {
		return errors.New("audit cursor changed")
	}
	for _, record := range records {
		e := record.Event
		if record.Key == "" || len(record.Key) > 256 || e.ObservedAt.IsZero() || e.ObservedAt.After(time.Now().Add(time.Minute)) {
			return errors.New("invalid audit producer record")
		}
		safe, host, err := RedactURL(e.URL)
		if err != nil {
			return err
		}
		for _, value := range []string{e.TaskID, e.Agent, e.RunID, e.ToolUseID, e.Source, e.Outcome, e.Tool, e.Method, e.RequestID} {
			if len(value) > 256 {
				return errors.New("oversized audit producer field")
			}
		}
		key := source + ":" + record.Key
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM access_imports WHERE key=?`, key).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO access_events(ts,task_id,conversation_id,agent,run_id,tool_use_id,source,outcome,tool,method,url,host,status,request_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, e.ObservedAt.UnixMilli(), e.TaskID, e.ConversationID, e.Agent, e.RunID, e.ToolUseID, e.Source, e.Outcome, e.Tool, e.Method, safe, host, e.Status, e.RequestID)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_imports(key,event_id) VALUES(?,?)`, key, id); err != nil {
			return err
		}
	}
	var gaps int
	if gap {
		gaps = 1
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO access_sources(source,cursor,gaps) VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor,gaps=access_sources.gaps+excluded.gaps`, source, next, gaps); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_events WHERE ts < ? OR id <= (SELECT COALESCE(MAX(id),0)-? FROM access_events)`, time.Now().Add(-RetentionDays*24*time.Hour).UnixMilli(), MaxEvents); err != nil {
		return err
	}
	return tx.Commit()
}
