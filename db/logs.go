package db

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// DBLog is one persisted backend log row from the server_logs table.
type DBLog struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

// InsertLog appends one log line and returns its auto-assigned id.
func (d *DB) InsertLog(level, tag, text string) (int64, error) {
	return d.InsertLogContext(context.Background(), level, tag, text)
}

// InsertLogContext is InsertLog with a caller-provided context.
func (d *DB) InsertLogContext(ctx context.Context, level, tag, text string) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx,
		"INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
		level, tag, text,
	).Scan(&id)
	return id, err
}

// RecentLogs returns the most recent limit rows, oldest-first.
func (d *DB) RecentLogs(limit int) ([]*DBLog, error) {
	return d.RecentLogsContext(context.Background(), limit)
}

// RecentLogsContext is RecentLogs with a caller-provided context.
func (d *DB) RecentLogsContext(ctx context.Context, limit int) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT $1`, limit)
}

// ListLogsBefore returns up to limit rows with id < beforeID, oldest-first.
func (d *DB) ListLogsBefore(beforeID int64, limit int) ([]*DBLog, error) {
	return d.ListLogsBeforeContext(context.Background(), beforeID, limit)
}

// ListLogsBeforeContext is ListLogsBefore with a caller-provided context.
func (d *DB) ListLogsBeforeContext(ctx context.Context, beforeID int64, limit int) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		  ORDER BY id DESC
		  LIMIT $2`, beforeID, limit)
}

// LogQueryFilter narrows a persisted log page. Zero fields do not filter:
// Level is the minimum severity (info/warn/error) and Tag is compared
// case-insensitively. The task filter stays in the caller: server_logs has no
// task column, and the correlation id is parsed from the text (best effort).
type LogQueryFilter struct {
	Level string
	Tag   string
}

// logLevelRank orders levels for the SQL severity floor; an unknown level
// counts as info, like the live ring's ranking.
func logLevelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warn":
		return 2
	default:
		return 1
	}
}

// logFilterSQL builds the level/tag predicate for parameter positions starting
// at n (n = level, n+1 = level rank, n+2 = tag). It stays portable (SQLite in
// tests, PostgreSQL in production): no array casts or array operators.
func logFilterSQL(n int) string {
	return fmt.Sprintf(`($%[1]d = '' OR CASE lower(level) WHEN 'error' THEN 3 WHEN 'warn' THEN 2 ELSE 1 END >= $%[2]d)
		    AND ($%[3]d = '' OR lower(tag) = lower($%[3]d))`, n, n+1, n+2)
}

// RecentLogsFilteredContext is RecentLogsContext with the level/tag conditions
// applied in SQL, so a rare level does not require paging the whole table.
func (d *DB) RecentLogsFilteredContext(ctx context.Context, limit int, f LogQueryFilter) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE `+logFilterSQL(1)+`
		  ORDER BY id DESC
		  LIMIT $4`, f.Level, logLevelRank(f.Level), f.Tag, limit)
}

// ListLogsBeforeFilteredContext is ListLogsBeforeContext with the level/tag
// conditions applied in SQL.
func (d *DB) ListLogsBeforeFilteredContext(ctx context.Context, beforeID int64, limit int, f LogQueryFilter) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		    AND `+logFilterSQL(2)+`
		  ORDER BY id DESC
		  LIMIT $5`, beforeID, f.Level, logLevelRank(f.Level), f.Tag, limit)
}

// DeleteLogsBefore removes server_logs rows older than cutoff in bounded
// batches and returns how many were deleted. A LIMIT keeps one sweep from
// holding a long transaction; the id index keeps each batch cheap.
func (d *DB) DeleteLogsBefore(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	if batch <= 0 {
		batch = 1000
	}
	var total int64
	for {
		res, err := d.ExecContext(ctx, `DELETE FROM server_logs WHERE id IN (
			SELECT id FROM server_logs WHERE created_at < $1 ORDER BY id LIMIT $2)`, cutoff, batch)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < int64(batch) || ctx.Err() != nil {
			return total, ctx.Err()
		}
	}
}

func (d *DB) logsOldestFirst(ctx context.Context, q string, args ...any) ([]*DBLog, error) {
	out, err := queryListContext(ctx, d, func(rows *sql.Rows) (*DBLog, error) {
		l := &DBLog{}
		err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text)
		return l, err
	}, q, args...)
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}
