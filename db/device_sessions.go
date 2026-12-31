package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// DeviceSession is the public part of a login. The reference is derived from a
// random session ID and is never accepted as authentication.
type DeviceSession struct {
	Ref        string    `json:"ref"`
	Current    bool      `json:"current"`
	UserAgent  string    `json:"user_agent"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

const sessionRefSQL = `encode(sha256(convert_to(s.id,'UTF8')), 'hex')`

// Both operations check the calling session in the same statement as the
// target. A local cache hit can briefly outlive revocation on another server.
const deviceCallerActive = `EXISTS (
    SELECT 1 FROM user_sessions caller JOIN users u ON u.id=caller.user_id
    WHERE caller.id=$2 AND caller.user_id=$1 AND caller.revoked_at IS NULL
      AND caller.expires_at>now() AND u.disabled_at IS NULL
)`

const deviceSessionsWhere = `s.user_id=$1 AND s.revoked_at IS NULL AND s.expires_at>now()
AND ` + deviceCallerActive

// DeviceCallerActive distinguishes an empty result from a stale cached login.
func (d *DB) DeviceCallerActive(ctx context.Context, userID int64, current string) (bool, error) {
	var active bool
	err := d.QueryRowContext(ctx, "SELECT "+deviceCallerActive, userID, current).Scan(&active)
	return active, err
}

// DeviceSessions uses an immutable ordering so a touch or sign-out between
// pages cannot move the next device behind the cursor.
func (d *DB) DeviceSessions(ctx context.Context, userID int64, current, after string, limit int) ([]DeviceSession, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+sessionRefSQL+` AS ref, s.id=$2,
        s.user_agent, s.created_at, s.last_seen_at, s.expires_at
FROM user_sessions s
WHERE `+deviceSessionsWhere+` AND `+sessionRefSQL+`>$3
ORDER BY ref LIMIT $4`, userID, current, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeviceSession{}
	for rows.Next() {
		var item DeviceSession
		if err := rows.Scan(&item.Ref, &item.Current, &item.UserAgent, &item.CreatedAt, &item.LastSeenAt, &item.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// RevokeOtherSession returns the internal ID solely for cache invalidation.
// A missing, inactive, current or foreign session always returns an empty ID.
func (d *DB) RevokeOtherSession(ctx context.Context, userID int64, current, ref string) (string, error) {
	var id string
	// Cancellation can reach PostgreSQL after the row lock is released.
	// Require an explicit commit so a cancelled wait cannot sign a device out.
	err := d.withTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `UPDATE user_sessions s SET revoked_at=now()
WHERE `+deviceSessionsWhere+` AND s.id<>$2 AND `+sessionRefSQL+`=$3
RETURNING s.id`, userID, current, ref).Scan(&id)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}
