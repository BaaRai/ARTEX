package db

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/cvss"
)

// SetFindingCVSS scores vector per CVSS v3.1 (official FIRST formula) and
// records it on the finding: canonical vector, base score, ratification flag.
// Validation happens BEFORE any write — an invalid vector leaves the row
// untouched and its error names the offending metric. Re-calling overwrites
// (last write wins). Returns ErrFindingNotFound when no finding has that id.
func (d *DB) SetFindingCVSS(ctx context.Context, findingID int64, vector string, confirmed bool) (score float64, err error) {
	a, err := cvss.Analyze(vector)
	if err != nil {
		return 0, fmt.Errorf("cvss: %w", err)
	}
	res, err := d.ExecContext(ctx, `
		UPDATE findings
		   SET cvss_vector = $2,
		       cvss_score  = $3,
		       cvss_confirmed = $4
		 WHERE id = $1`, findingID, a.Vector, a.Base, confirmed)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrFindingNotFound
	}
	return a.Base, nil
}
