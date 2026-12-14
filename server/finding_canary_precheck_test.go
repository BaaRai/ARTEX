package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/validators"
)

// canaryWiringClient is a minimal validators.Client whose every response is the
// fixed body b — used to drive ValidateCanary through RunDeterministicPrecheck.
type canaryWiringClient struct{ b []byte }

func (c canaryWiringClient) Do(context.Context, *http.Request) (*validators.Capture, error) {
	return &validators.Capture{Status: 200, Body: c.b}, nil
}

// A declared canary supersedes the class heuristic: the boundary-leak check is
// authoritative. Token recovered in the replayed response => Confirmed.
func TestRunDeterministicPrecheckCanaryRecoversConfirms(t *testing.T) {
	f := &db.DBFinding{VulnClass: "idor", Canary: "CANARY-9f2c4d1e8b7a6"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?id=1"}
	var recorded []validators.ProbeResult
	block, err := RunDeterministicPrecheck(context.Background(), canaryWiringClient{b: []byte(`{"id":2,"token":"CANARY-9f2c4d1e8b7a6"}`)}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil })
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Outcome != validators.Confirmed {
		t.Fatalf("canary recovered should Confirm, got %+v", recorded)
	}
	if recorded[0].Class != "canary" {
		t.Fatalf("expected the canary probe to run, got class %q", recorded[0].Class)
	}
	if block == "" {
		t.Fatal("expected a non-empty precheck block for a declared canary")
	}
}

// Canary declared but the token never appears (stable across replays) => Refuted.
func TestRunDeterministicPrecheckCanaryAbsentRefutes(t *testing.T) {
	f := &db.DBFinding{VulnClass: "idor", Canary: "CANARY-9f2c4d1e8b7a6"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?id=1"}
	var recorded []validators.ProbeResult
	_, err := RunDeterministicPrecheck(context.Background(), canaryWiringClient{b: []byte(`{"id":2,"name":"other"}`)}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil })
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Outcome != validators.Refuted {
		t.Fatalf("stable-absent canary should Refute, got %+v", recorded)
	}
}

// No canary declared => the canary probe must NOT run (the class heuristic, or
// nothing, runs instead). Confirms the canary path is conditional, not always-on.
func TestRunDeterministicPrecheckNoCanaryUsesClass(t *testing.T) {
	f := &db.DBFinding{VulnClass: "idor", Canary: ""}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?id=1"}
	var recorded []validators.ProbeResult
	_, err := RunDeterministicPrecheck(context.Background(), canaryWiringClient{b: []byte(`{"ok":true}`)}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil })
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	for _, pr := range recorded {
		if pr.Class == "canary" {
			t.Fatalf("no canary declared, so the canary probe must NOT run: %+v", recorded)
		}
	}
}
