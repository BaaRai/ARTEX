package server

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A limit of zero or less means the default page: a negative one must not slice
// the page out of range.
func TestIntentPageIgnoresNonPositiveLimit(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	for _, limit := range []string{"-1", "0"} {
		code, body := g.do(t, http.MethodGet, "/api/exploration/intents?task="+task.ID+"&page=1&limit="+limit, "")
		if code != http.StatusOK || body["has_more"] != false {
			t.Errorf("limit=%s: status %d, body %v", limit, code, body)
		}
	}
}
