package traffic

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"
)

// maxReplayRows bounds the exchanges ReplayCaptured looks at.
const maxReplayRows = 5000

// ReplayCaptured reports whether a complete exchange with the method, host and
// path of rawURL was recorded since the given time, either for owner or without
// a task (the traffic of a conversation has none). Exchanges of a task never
// count: a worker may ask for the same path at the same time.
func (t *Traffic) ReplayCaptured(ctx context.Context, method, rawURL, owner string, since time.Time) (bool, error) {
	if t == nil || t.db == nil {
		return false, errors.New("traffic recording store unavailable")
	}
	want, err := url.Parse(rawURL)
	if err != nil || want.Host == "" {
		return false, errors.New("the exchange has no usable URL")
	}
	rows, err := t.db.QueryContext(ctx, `SELECT url FROM exchanges WHERE ts>=? AND method=? COLLATE NOCASE AND task_id IN ('',?) AND incomplete=0 ORDER BY ts LIMIT ?`,
		since.Unix(), method, owner, maxReplayRows)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		got, err := url.Parse(raw)
		if err == nil && strings.EqualFold(got.Hostname(), want.Hostname()) && replayPath(got) == replayPath(want) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func replayPath(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	return u.Path
}
