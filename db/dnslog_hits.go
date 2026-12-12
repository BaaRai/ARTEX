package db

import (
	"context"
	"encoding/json"
)

// RecordDNSLogHits stores poll receipts so a later verification run can assert
// that a callback actually arrived without making another network call. Only
// unique-id is required: a poll event without it is not a usable receipt.
func (d *DB) RecordDNSLogHits(ctx context.Context, owner, correlationID string, events []json.RawMessage) error {
	if owner == "" || correlationID == "" || len(events) == 0 {
		return nil
	}
	for _, raw := range events {
		var event struct {
			UniqueID  string `json:"unique-id"`
			Protocol  string `json:"protocol"`
			Timestamp string `json:"timestamp"`
		}
		if json.Unmarshal(raw, &event) != nil || event.UniqueID == "" {
			continue
		}
		if _, err := d.ExecContext(ctx, `INSERT INTO dnslog_hits(owner, correlation_id, unique_id, protocol, observed_at)
VALUES ($1,$2,$3,$4,COALESCE(to_timestamp($5::double precision), now()))
ON CONFLICT (correlation_id, unique_id) DO NOTHING`, owner, correlationID, event.UniqueID, event.Protocol, event.Timestamp); err != nil {
			// timestamps from Interactsh are RFC3339 in practice, but a malformed
			// one must not lose the receipt. Fall back to the DB clock.
			if _, err := d.ExecContext(ctx, `INSERT INTO dnslog_hits(owner, correlation_id, unique_id, protocol, observed_at)
VALUES ($1,$2,$3,$4,now())
ON CONFLICT (correlation_id, unique_id) DO NOTHING`, owner, correlationID, event.UniqueID, event.Protocol); err != nil {
				return err
			}
		}
	}
	return nil
}

// DNSLogHitExists reports whether the given correlation/nonce pair was seen by
// this task or conversation. Owner is checked so a hit from another engagement
// cannot verify a finding here.
func (d *DB) DNSLogHitExists(ctx context.Context, owner, correlationID, uniqueID string) (bool, error) {
	if owner == "" || correlationID == "" || uniqueID == "" {
		return false, nil
	}
	var ok bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dnslog_hits
WHERE owner=$1 AND correlation_id=$2 AND unique_id=$3)`, owner, correlationID, uniqueID).Scan(&ok)
	return ok, err
}
