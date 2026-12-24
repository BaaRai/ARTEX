package intercept

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// In the lane a tool's error from the store answers a fixed text with the
// call's id. An error about the input, and every error outside the lane, stays
// as it is.
func TestDriverToolError(t *testing.T) {
	const secret = "relation secret_table"
	lane := WithDriverCall(t.Context(), &DriverCall{CallID: "driver_abc"})
	for _, err := range []error{&pgconn.PgError{Code: "42P01", Message: secret}, fmt.Errorf("%s: %w", secret, driver.ErrBadConn)} {
		if got := DriverToolError(lane, err); strings.Contains(got, secret) || !strings.Contains(got, DriverInternalError) || !strings.Contains(got, "driver_abc") {
			t.Errorf("%v -> %q", err, got)
		}
		if got := DriverToolError(t.Context(), err); got != err.Error() {
			t.Errorf("outside the lane: %q", got)
		}
	}
	if got := DriverToolError(lane, errors.New("summary must not be empty")); got != "summary must not be empty" {
		t.Errorf("input error: %q", got)
	}
}
