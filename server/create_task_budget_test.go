package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCreateTaskRejectsInvalidBudget checks that createTask refuses a budget it
// would otherwise have to round or clamp. 0 is the only value that inherits the
// server cap, so a negative number is a client error. Fractions and values past
// int64 must not reach the task either, nor math.MaxInt64, which the budget
// ledger reads as unlimited. Every case fails before any database or
// manager access, so a zero-value Server is enough.
func TestCreateTaskRejectsInvalidBudget(t *testing.T) {
	cases := map[string]string{
		"negative tokens":  `"budget_tokens": -1`,
		"negative turns":   `"budget_turns": -1`,
		"fractional token": `"budget_tokens": 12.7`,
		"fractional turns": `"budget_turns": 0.5`,
		"past int64":       `"budget_tokens": 9223372036854775808`,
		"unlimited tokens": `"budget_tokens": 9223372036854775807`,
		"unlimited turns":  `"budget_turns": 9223372036854775807`,
	}
	for name, field := range cases {
		t.Run(name, func(t *testing.T) {
			body := `{"description":"budget check","goal":"[targetless] budget validation",` + field + `}`
			rec := httptest.NewRecorder()
			(&Server{}).createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/with-budget", strings.NewReader(body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
