package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestParseReferenceHostsSetting(t *testing.T) {
	for _, raw := range []string{"", "   ", "[]"} {
		got, err := parseReferenceHostsSetting(raw)
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("parse(%q) = %#v, %v; want non-nil empty", raw, got, err)
		}
	}
	got, err := parseReferenceHostsSetting(`["GitHub.com.","github.com","crt.sh"]`)
	if err != nil || !reflect.DeepEqual(got, []string{"github.com", "crt.sh"}) {
		t.Fatalf("parse valid = %v, %v", got, err)
	}
	for _, raw := range []string{
		`not json`,
		`{"host":"github.com"}`,
		`["github.com", "localhost"]`,
		`["github.com", "10.0.0.0/8"]`,
		`["github.com", "*.github.com"]`,
		`["github.com", "https://github.com"]`,
	} {
		if v, err := parseReferenceHostsSetting(raw); err == nil {
			t.Errorf("parse(%s) = %v, want error", raw, v)
		}
	}
	over := make([]string, 51)
	for i := range over {
		over[i] = "h" + strings.Repeat("a", i+1) + ".example"
	}
	raw, _ := json.Marshal(over)
	if _, err := parseReferenceHostsSetting(string(raw)); err == nil {
		t.Error("over-cap stored list parsed successfully")
	}
}

func TestPutSettingsReferenceHostsValidationAndRoundTrip(t *testing.T) {
	s, rawDB := settingsTestServer(t)
	put := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return rec
	}

	// Invalid lists are validated before any other setting is written.
	for name, body := range map[string]string{
		"localhost":  `{"workers":4,"reference_hosts":["localhost"]}`,
		"wildcard":   `{"workers":4,"reference_hosts":["*.github.com"]}`,
		"url":        `{"workers":4,"reference_hosts":["https://github.com"]}`,
		"port":       `{"workers":4,"reference_hosts":["github.com:443"]}`,
		"ip":         `{"workers":4,"reference_hosts":["1.2.3.4"]}`,
		"cidr":       `{"workers":4,"reference_hosts":["10.0.0.0/8"]}`,
		"single":     `{"workers":4,"reference_hosts":["intranet"]}`,
		"empty host": `{"workers":4,"reference_hosts":[""]}`,
	} {
		t.Run(name, func(t *testing.T) {
			rec := put(body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
			if stored := storedSettings(t, rawDB); len(stored) != 0 {
				t.Fatalf("rejected request stored %v", stored)
			}
		})
	}
	over := make([]string, 51)
	for i := range over {
		over[i] = "h" + strings.Repeat("a", i+1) + ".example"
	}
	overBody, _ := json.Marshal(map[string]any{"workers": 4, "reference_hosts": over})
	if rec := put(string(overBody)); rec.Code != http.StatusBadRequest {
		t.Fatalf("over-cap status = %d, want 400: %s", rec.Code, rec.Body)
	}
	if stored := storedSettings(t, rawDB); len(stored) != 0 {
		t.Fatalf("over-cap request stored %v", stored)
	}

	// Valid list is normalized, stored separately and returned by GET payload.
	rec := put(`{"reference_hosts":["GitHub.com.","github.com","raw.githubusercontent.com","crt.sh"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid put status = %d: %s", rec.Code, rec.Body)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	got, ok := payload["reference_hosts"].([]any)
	if !ok || len(got) != 3 || got[0] != "github.com" || got[1] != "raw.githubusercontent.com" || got[2] != "crt.sh" {
		t.Fatalf("payload reference_hosts = %#v", payload["reference_hosts"])
	}
	stored := storedSettings(t, rawDB)
	if stored[settingReferenceHosts] != `["github.com","raw.githubusercontent.com","crt.sh"]` {
		t.Fatalf("stored = %q", stored[settingReferenceHosts])
	}
	if refs := settingsReferenceHosts(t.Context(), s.m.pg); !reflect.DeepEqual(refs, []string{"github.com", "raw.githubusercontent.com", "crt.sh"}) {
		t.Fatalf("settingsReferenceHosts = %v", refs)
	}

	// Clearing stores an explicit empty list.
	rec = put(`{"reference_hosts":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear status = %d: %s", rec.Code, rec.Body)
	}
	if stored := storedSettings(t, rawDB); stored[settingReferenceHosts] != `[]` {
		t.Fatalf("cleared stored = %q, want []", stored[settingReferenceHosts])
	}
	if refs := settingsReferenceHosts(t.Context(), s.m.pg); refs == nil || len(refs) != 0 {
		t.Fatalf("cleared refs = %#v, want non-nil empty", refs)
	}
}

func TestReferenceHostsEgressView(t *testing.T) {
	applied, note := referenceHostsEgressView([]string{"target.example"}, nil, []string{"github.com"}, nil, false)
	if !reflect.DeepEqual(applied, []string{"github.com"}) || note != "" {
		t.Fatalf("applied=%v note=%q", applied, note)
	}
	applied, note = referenceHostsEgressView(nil, nil, []string{"github.com"}, nil, false)
	if len(applied) != 0 || applied == nil || !strings.Contains(note, "no approved egress") {
		t.Fatalf("no egress: applied=%#v note=%q", applied, note)
	}
	// Scope wins: a reference host already covered is not listed separately.
	applied, note = referenceHostsEgressView([]string{"target.example"}, nil, []string{"api.target.example"}, nil, false)
	if len(applied) != 0 || note != "" {
		t.Fatalf("scope-covered: applied=%v note=%q", applied, note)
	}
	// Overflow leaves the reference list out and says so.
	domains := make([]string, sandbox.MaxScopeEntries)
	for i := range domains {
		domains[i] = "d.example"
	}
	applied, note = referenceHostsEgressView(domains, nil, []string{"github.com"}, nil, false)
	if len(applied) != 0 || !strings.Contains(note, "left out") {
		t.Fatalf("overflow: applied=%v note=%q", applied, note)
	}
	// Invalid list fails closed in the view as well.
	applied, note = referenceHostsEgressView([]string{"target.example"}, nil, []string{"localhost"}, nil, false)
	if len(applied) != 0 || !strings.Contains(note, "could not be applied") {
		t.Fatalf("invalid: applied=%v note=%q", applied, note)
	}
	// Blocked reference hosts are not reported as applied/reachable.
	applied, note = referenceHostsEgressView(
		[]string{"target.example"}, nil,
		[]string{"github.com", "crt.sh"},
		[]sandbox.DenyRule{{Kind: "fuzzy_domain", Pattern: "github.com"}}, false,
	)
	if !reflect.DeepEqual(applied, []string{"crt.sh"}) || note != "" {
		t.Fatalf("blocked reference host: applied=%v note=%q", applied, note)
	}
	// A Kubernetes runner without ClusterCIDRs drops a private-only CIDR scope,
	// so reference hosts are not reported as applied for it.
	applied, note = referenceHostsEgressView(nil, []string{"10.0.0.0/24"}, []string{"github.com"}, nil, true)
	if len(applied) != 0 || !strings.Contains(note, "no approved egress") {
		t.Fatalf("dropped private CIDR: applied=%v note=%q", applied, note)
	}
	applied, note = referenceHostsEgressView(nil, []string{"10.0.0.0/24"}, []string{"github.com"}, nil, false)
	if !reflect.DeepEqual(applied, []string{"github.com"}) || note != "" {
		t.Fatalf("kept private CIDR: applied=%v note=%q", applied, note)
	}
}

func TestLoadReferenceHostsHonorsCancellation(t *testing.T) {
	s, rawDB := settingsTestServer(t)
	if _, err := rawDB.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2)`, settingReferenceHosts, `["github.com"]`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := loadReferenceHosts(ctx, s.m.pg); !errors.Is(err, context.Canceled) {
		t.Fatalf("loadReferenceHosts(canceled) error = %v, want context.Canceled", err)
	}
}

func TestEgressDenialsWithReferences(t *testing.T) {
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-11T02:11:00Z", Host: "github.com", Decision: "deny"},
		{TS: "2026-12-11T02:12:00Z", Host: "api.github.com", Decision: "deny"},
		{TS: "2026-12-11T02:13:00Z", Host: "target.example", Decision: "deny"},
		{TS: "2026-12-11T02:14:00Z", Host: "sub.ref-target.example", Decision: "deny"},
		{TS: "2026-12-11T02:15:00Z", Host: "crt.sh", Decision: "deny"},
	}
	grants := []db.ScopeEgress{
		{Kind: "domain", Value: "target.example"},
		{Kind: "exact_host", Value: "crt.sh"},
	}
	references := []string{"github.com", "target.example", "sub.ref-target.example", "crt.sh"}
	got := egressDenialsWithReferences(entries, grants, references)
	byHost := map[string]struct{ approved, reference bool }{}
	for _, h := range got {
		byHost[h.Host] = struct{ approved, reference bool }{h.Approved, h.Reference}
	}
	want := map[string]struct{ approved, reference bool }{
		"github.com":             {false, true},
		"api.github.com":         {false, false}, // exact reference host does not cover subdomains
		"target.example":         {true, false},  // scope wins
		"sub.ref-target.example": {false, true},
		"crt.sh":                 {true, false}, // scope exact host wins
	}
	if !reflect.DeepEqual(byHost, want) {
		t.Fatalf("denials = %#v, want %#v", byHost, want)
	}
	// Without references the same hosts are simply pending.
	for _, h := range egressDenials(entries, grants) {
		if h.Reference {
			t.Fatalf("egressDenials marked %s as reference without references", h.Host)
		}
	}
}
