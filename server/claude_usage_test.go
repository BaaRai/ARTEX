package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func stubClaudeUsage(t *testing.T, profiles []claudeUsageProfile, perr error, snap []agent.ClaudeUsageCredential, holds map[string]*agent.ClaudeQuotaError) {
	t.Helper()
	ps, ss, hs := claudeUsageProfileSource, claudeUsageSnapshot, claudeUsageHold
	t.Cleanup(func() { claudeUsageProfileSource, claudeUsageSnapshot, claudeUsageHold = ps, ss, hs })
	claudeUsageProfileSource = func(*Server) ([]claudeUsageProfile, error) { return profiles, perr }
	claudeUsageSnapshot = func() []agent.ClaudeUsageCredential { return snap }
	claudeUsageHold = func(cred string) *agent.ClaudeQuotaError { return holds[cred] }
}

func getClaudeUsageJSON(t *testing.T) (*httptest.ResponseRecorder, claudeUsageResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	(&Server{}).getClaudeUsage(rec, httptest.NewRequest(http.MethodGet, "/api/llm/claude-usage", nil))
	var out claudeUsageResponse
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rec, out
}

func TestClaudeUsageGroupsReadingsByProfileLogin(t *testing.T) {
	tokA, tokB, tokC := "sk-ant-oat01-PANEL-A-TESTONLY", "sk-ant-oat01-PANEL-B-TESTONLY", "sk-ant-oat01-PANEL-C-TESTONLY"
	a, b, c := agent.ClaudeCredentialKey(tokA), agent.ClaudeCredentialKey(tokB), agent.ClaudeCredentialKey(tokC)
	observed := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	resets := observed.Add(2 * time.Hour)
	util := 0.93
	until := time.Date(2026, 12, 8, 12, 1, 0, 0, time.UTC)
	stubClaudeUsage(t,
		[]claudeUsageProfile{{"Planner", a}, {"Unused", c}, {"Worker", a}, {"Held", b}},
		nil,
		[]agent.ClaudeUsageCredential{
			{Credential: a, Windows: []agent.ClaudeUsageWindow{
				{Window: "five_hour", Utilization: &util, ResetsAt: &resets, Status: "allowed_warning", ObservedAt: observed},
				{Window: "seven_day", Reset: true, ObservedAt: observed},
			}},
			{Credential: agent.ClaudeCredentialKey("sk-ant-oat01-DELETED-TESTONLY"), Windows: []agent.ClaudeUsageWindow{{Window: "five_hour", ObservedAt: observed}}},
		},
		map[string]*agent.ClaudeQuotaError{b: {Reason: agent.ClaudeQuotaNearLimit, LimitType: "seven_day", ResetsAt: until.Add(-time.Minute), Until: until}},
	)
	rec, out := getClaudeUsageJSON(t)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d headers %v", rec.Code, rec.Header())
	}
	for _, tok := range []string{tokA, tokB, tokC, "sk-ant"} {
		if strings.Contains(rec.Body.String(), tok) {
			t.Fatalf("a token reached the response: %s", rec.Body.String())
		}
	}
	if out.Stop != agent.ClaudeUsageStop || len(out.Credentials) != 2 {
		t.Fatalf("response %s", rec.Body.String())
	}
	ga, gb := out.Credentials[0], out.Credentials[1]
	if ga.Credential != a || strings.Join(ga.Profiles, ",") != "Planner,Worker" || ga.Hold != nil || len(ga.Windows) != 2 {
		t.Fatalf("group A %+v", ga)
	}
	if w := ga.Windows[0]; w.Window != "five_hour" || w.Utilization == nil || *w.Utilization != 0.93 ||
		w.ResetsAt == nil || *w.ResetsAt != "2026-12-08T12:00:00Z" || w.ObservedAt != "2026-12-08T10:00:00Z" || w.Status != "allowed_warning" {
		t.Fatalf("five_hour %+v", w)
	}
	if w := ga.Windows[1]; !w.Reset || w.Utilization != nil || w.ResetsAt != nil {
		t.Fatalf("seven_day %+v", w)
	}
	if gb.Credential != b || strings.Join(gb.Profiles, ",") != "Held" || len(gb.Windows) != 0 || gb.Hold == nil ||
		gb.Hold.Until != "2026-12-08T12:01:00Z" || gb.Hold.Reason != agent.ClaudeQuotaNearLimit || gb.Hold.Window != "seven_day" {
		t.Fatalf("held group %+v / %+v", gb, gb.Hold)
	}
}

func TestClaudeUsageEmptyAndProfileError(t *testing.T) {
	stubClaudeUsage(t, []claudeUsageProfile{{"Claude", agent.ClaudeCredentialKey("sk-ant-oat01-PANEL-A-TESTONLY")}}, nil, nil, nil)
	rec, out := getClaudeUsageJSON(t)
	if rec.Code != http.StatusOK || out.Credentials == nil || len(out.Credentials) != 0 || !strings.Contains(rec.Body.String(), `"credentials":[]`) {
		t.Fatalf("empty: %d %s", rec.Code, rec.Body.String())
	}
	stubClaudeUsage(t, nil, errors.New("db down"), nil, nil)
	if rec, _ := getClaudeUsageJSON(t); rec.Code != http.StatusInternalServerError {
		t.Fatalf("profile error: %d %s", rec.Code, rec.Body.String())
	}
}
