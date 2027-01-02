package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// settingReferenceHosts is the operator-managed global list of exact host names
// a sandbox may connect to for reference look-ups but which are not targets.
// Empty by default (no built-in hosts); only tasks that already have egress of
// their own receive these hosts. Stored as a JSON array of canonical host names.
const settingReferenceHosts = "reference_hosts"

// encodeReferenceHosts validates and canonicalizes the list before it is
// stored. Invalid entries or more than MaxReferenceHosts reject the setting.
func encodeReferenceHosts(entries []string) (string, error) {
	refs, err := sandbox.NormalizeReferenceHosts(entries)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(refs)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// parseReferenceHostsSetting parses a stored reference_hosts value. An unset or
// empty value means no reference hosts. A value that cannot be parsed or
// validated is an error: callers clear the task's grants (fail closed) rather
// than silently dropping or widening the list.
func parseReferenceHostsSetting(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}, nil
	}
	var entries []string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("invalid stored reference_hosts value: %w", err)
	}
	refs, err := sandbox.NormalizeReferenceHosts(entries)
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// loadReferenceHosts reads and validates the operator setting. It returns an
// error on a database read failure or an invalid stored value so task policy
// loading can fail closed. The read honors ctx cancellation.
func loadReferenceHosts(ctx context.Context, pg *db.DB) ([]string, error) {
	if pg == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var raw string
	err := pg.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, settingReferenceHosts).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseReferenceHostsSetting(raw)
}

// settingsReferenceHosts is the GET /api/settings view: the normalized list, or
// an empty list when the setting is unset or unreadable. The task egress path
// fails closed on the underlying read error; the settings page just shows no
// configured hosts.
func settingsReferenceHosts(ctx context.Context, pg *db.DB) []string {
	refs, err := loadReferenceHosts(ctx, pg)
	if err != nil {
		log.Printf("[settings] reference_hosts read failed: %v", err)
		return []string{}
	}
	return refs
}
