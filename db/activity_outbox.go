package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity
	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(raw), cause)
	return err
}

// FlushActivityOutbox inserts queued activities in order and deletes each row
// that lands. The insert and the delete commit together, so a crash cannot
// leave the activity stored and the outbox row still queued. A row that still
// cannot be inserted stays, with its attempt count increased, and the flush
// continues with the next row. After activityOutboxMaxAttempts the row is
// dropped and logged. A payload that cannot be decoded is discarded.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	rows, err := s.FlushActivityOutboxRows()
	return len(rows), err
}

// FlushActivityOutboxRows is FlushActivityOutbox returning the stored rows
// (with their new ids) in replay order, so the caller can publish them to
// live subscribers that would otherwise never see the recovered activities.
func (s *ExplorationStore) FlushActivityOutboxRows() ([]Activity, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("activity outbox: no store")
	}
	var stored []Activity
	after := int64(0) // each row gets one attempt per flush, in id order
	for {
		// Claim the oldest queued row under FOR UPDATE SKIP LOCKED: a
		// concurrent flusher then gets nothing instead of reading the same row,
		// so one queued activity is appended at most once. Only the oldest row
		// is claimed, which keeps the replay order.
		tx, err := s.db.Begin()
		if err != nil {
			return stored, err
		}
		var (
			id       int64
			payload  []byte
			attempts int
		)
		err = tx.QueryRow(`SELECT id, payload, attempts FROM activity_outbox
WHERE id = (SELECT min(id) FROM activity_outbox WHERE exploration_id=$1 AND id > $2)
FOR UPDATE SKIP LOCKED`, s.expID, after).Scan(&id, &payload, &attempts)
		if err == sql.ErrNoRows {
			_ = tx.Rollback()
			return stored, nil
		}
		if err != nil {
			_ = tx.Rollback()
			return stored, err
		}
		after = id
		a, aerr := unmarshalActivity(payload)
		if aerr != nil {
			if _, err := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, id); err != nil {
				_ = tx.Rollback()
				return stored, err
			}
			if err := tx.Commit(); err != nil {
				return stored, err
			}
			continue
		}
		newID, createdAt, err := s.appendActivityWithTime(tx, a)
		if err != nil {
			// The failed statement may have aborted the transaction: roll back
			// before recording the attempt outside of it.
			_ = tx.Rollback()
			next := attempts + 1
			if next >= activityOutboxMaxAttempts {
				slog.Error("[activity] outbox entry dropped", "outbox_id", id, "exploration_id", s.expID, "attempts", next, "err", err)
				if _, delErr := s.db.Exec(`DELETE FROM activity_outbox WHERE id=$1`, id); delErr != nil {
					return stored, delErr
				}
				continue
			}
			if _, updErr := s.db.Exec(`UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, id, next, err.Error()); updErr != nil {
				return stored, updErr
			}
			continue
		}
		if _, err := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, id); err != nil {
			_ = tx.Rollback()
			return stored, err
		}
		if err := tx.Commit(); err != nil {
			return stored, err
		}
		a.ID = newID
		a.CreatedAt = createdAt
		stored = append(stored, a)
	}
}
