package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

// The bulk endpoint validates the whole request before touching the database, so
// a malformed body, an unknown status and an empty id list are client errors.
func TestBulkFindingStatusValidation(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"unknown status", `{"ids":[1],"status":"nope"}`, http.StatusBadRequest},
		{"empty ids", `{"ids":[],"status":"confirmed"}`, http.StatusBadRequest},
		{"non-positive ids", `{"ids":[0,-3],"status":"confirmed"}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-status", strings.NewReader(tc.body))
			s.bulkPatchFindingStatus(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestNormalizeFindingIDs(t *testing.T) {
	t.Parallel()
	got := normalizeFindingIDs([]int64{0, -1, 2, 2, 3, 4}, 2)
	if len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("got %v, want [2 3]", got)
	}
	if got := normalizeFindingIDs(nil, 500); len(got) != 0 {
		t.Fatalf("empty input: %v", got)
	}
}

func TestBulkDeleteFindingIDs(t *testing.T) {
	limitIDs := make([]int64, maxBulkFindingStatus)
	for i := range limitIDs {
		limitIDs[i] = int64(i + 1)
	}
	overLimitIDs := append(append([]int64(nil), limitIDs...), int64(maxBulkFindingStatus+1))

	tests := []struct {
		name    string
		raw     []int64
		wantLen int
		wantErr string
	}{
		{
			name:    "limit ignores duplicates and non-positive ids",
			raw:     append(append([]int64(nil), limitIDs...), 0, -1, 1, maxBulkFindingStatus),
			wantLen: maxBulkFindingStatus,
		},
		{
			name:    "over limit",
			raw:     overLimitIDs,
			wantErr: fmt.Sprintf("too many finding ids: max %d", maxBulkFindingStatus),
		},
		{
			name: "empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := bulkDeleteFindingIDs(tt.raw)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.wantLen {
				t.Fatalf("ids = %v (len %d), want len %d", got, len(got), tt.wantLen)
			}
		})
	}
}

func TestBulkFindingReportStateValidation(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"unknown state", `{"ids":[1],"report_state":"confirmed"}`, http.StatusBadRequest},
		{"empty ids", `{"ids":[],"report_state":"submitted"}`, http.StatusBadRequest},
		{"non-positive ids", `{"ids":[0,-3],"report_state":"submitted"}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-report-state", strings.NewReader(tc.body))
			s.bulkPatchFindingReportState(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestBulkFindingDeleteValidation(t *testing.T) {
	s := &Server{m: &Manager{}}
	if got := s.apiRoutes().perms["POST /api/exploration/findings/bulk-delete"]; got != perm.Authenticated {
		t.Fatalf("route permission = %v, want authenticated", got)
	}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"empty ids", `{"ids":[]}`, http.StatusBadRequest},
		{"non-positive ids", `{"ids":[0,-3]}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-delete", strings.NewReader(tc.body))
			s.bulkDeleteFindings(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	t.Run("too many distinct ids", func(t *testing.T) {
		ids := make([]int64, maxBulkFindingStatus+1)
		for i := range ids {
			ids[i] = int64(i + 1)
		}
		body, err := json.Marshal(map[string]any{"ids": ids})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-delete", strings.NewReader(string(body)))
		s.bulkDeleteFindings(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		var response struct {
			Error string `json:"error"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		wantError := fmt.Sprintf("too many finding ids: max %d", maxBulkFindingStatus)
		if response.Error != wantError {
			t.Fatalf("error = %q, want %q", response.Error, wantError)
		}
	})
}
