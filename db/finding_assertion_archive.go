package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// restoreFindingAssertionsTx restores the machine proof specs attached to the
// archived task's findings. Older archives have no finding_assertions payload,
// so a missing table is a no-op; a payload from an old format is rejected rather
// than silently trusted.
func restoreFindingAssertionsTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	rows, err := decodeArchiveRows(snapshot.Tables["finding_assertions"])
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	if snapshot.FormatVersion < 3 {
		return ErrTaskArchiveFormatMismatch
	}
	for _, row := range rows {
		findingID, ok := jsonInt64(row["finding_id"])
		if !ok {
			return errors.New("invalid archived assertion finding id")
		}
		var owned bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, findingID, snapshot.TaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("assertion references finding outside archived task: %d", findingID)
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO finding_assertions SELECT * FROM json_populate_recordset(NULL::finding_assertions,$1::json)`, string(raw))
	return err
}
