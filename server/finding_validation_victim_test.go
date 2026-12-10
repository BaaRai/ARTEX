package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/validators"
)

// victimWiringClient drives ValidateVictimGoto through RunDeterministicPrecheck: a
// URL carrying the marker fires the effect ("1"), the plain URL (baseline /
// CleanReplay) does not — mirroring the real browser's onerror behaviour.
type victimWiringClient struct{ fireMarker bool }

func (v *victimWiringClient) Do(ctx context.Context, req *http.Request) (*validators.Capture, error) {
	body := "undefined"
	if strings.Contains(req.URL.String(), "onerror") && v.fireMarker {
		body = "1"
	}
	return &validators.Capture{Status: 200, Body: []byte(body)}, nil
}

// reflectMarkerClient is the wire path: a probe that injects the marker gets it
// reflected unescaped in the body (the baseline page is clean), so the wire
// ValidateXSS Confirms on reflection. Used to pin the nil-victim fallback.
type reflectMarkerClient struct{}

func (reflectMarkerClient) Do(ctx context.Context, req *http.Request) (*validators.Capture, error) {
	body := `<html><body>clean</body></html>` // baseline: no marker
	if strings.Contains(req.URL.String(), "onerror") {
		body = `<html><body><img src=x onerror=axcvx></body></html>` // probe reflects
	}
	return &validators.Capture{Status: 200, Body: []byte(body)}, nil
}

// An xss finding WITH a browser-backed victim client routes to ValidateVictimGoto
// (real execution), superseding the wire reflection — the wiring hop.
func TestRunDeterministicPrecheckVictimGotoConfirmsXSS(t *testing.T) {
	vc := &victimWiringClient{fireMarker: true}
	f := &db.DBFinding{ID: 3, VulnClass: "xss"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?q=1"}
	var recorded []validators.ProbeResult
	block, err := RunDeterministicPrecheck(context.Background(), reflectMarkerClient{}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil }, vc)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Outcome != validators.Confirmed {
		t.Fatalf("victim-goto should Confirm on execution, got %+v", recorded)
	}
	if recorded[0].Class != "xss" {
		t.Fatalf("expected class xss, got %q", recorded[0].Class)
	}
	if !strings.Contains(block, "executed") {
		t.Fatalf("block should cite execution, got %q", block)
	}
}

// The victim-goto is xss-ONLY: a victim client on a NON-xss finding must NOT fire —
// the class heuristic (wire sqli) runs instead. Pins the gating.
func TestRunDeterministicPrecheckVictimGotoXSSOnly(t *testing.T) {
	vc := &victimWiringClient{fireMarker: true}
	f := &db.DBFinding{ID: 5, VulnClass: "sql injection"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?q=1"}
	var recorded []validators.ProbeResult
	if _, err := RunDeterministicPrecheck(context.Background(), reflectMarkerClient{}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil }, vc); err != nil {
		t.Fatalf("err: %v", err)
	}
	for _, pr := range recorded {
		if strings.Contains(strings.Join(pr.Evidence, " "), "executed") {
			t.Fatalf("victim-goto must NOT run for sqli: %+v", recorded)
		}
	}
	if len(recorded) != 1 || recorded[0].Class != "sqli" {
		t.Fatalf("expected the wire sqli class, got %+v", recorded)
	}
}

// An xss finding WITHOUT a victim client (no browser / no task scope) falls back to
// the wire ValidateXSS (reflection) — the nil-victim path is the class heuristic.
func TestRunDeterministicPrecheckXSSNilVictimUsesWire(t *testing.T) {
	f := &db.DBFinding{ID: 4, VulnClass: "xss"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?q=1"}
	var recorded []validators.ProbeResult
	block, err := RunDeterministicPrecheck(context.Background(), reflectMarkerClient{}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil })
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Class != "xss" || recorded[0].Outcome != validators.Confirmed {
		t.Fatalf("expected the wire xss to Confirm on reflection, got %+v", recorded)
	}
	if strings.Contains(block, "executed") {
		t.Fatalf("nil victim should use the wire (reflection), not the browser: %q", block)
	}
}

// failVictimClient simulates a browser stage that can't reach a verdict — the shared
// browser is one-run-at-a-time, so an agent holding the lease makes Ensure error. The
// victim-goto gets a transport failure; the wiring must fail open to the wire.
type failVictimClient struct{}

func (failVictimClient) Do(ctx context.Context, _ *http.Request) (*validators.Capture, error) {
	return nil, errors.New("shared browser busy: lease held by an agent")
}

// gotcha #3: o browser tá ocupado (lease de agent) → o stage de browser não alcança
// veredito → cai na reflexão de wire (que confirma o marker refletido), em vez de cravar
// inconclusivo. Pins the fail-open.
func TestRunDeterministicPrecheckVictimGotoFailOpenToWire(t *testing.T) {
	f := &db.DBFinding{ID: 6, VulnClass: "xss"}
	snap := validators.Snapshot{Method: http.MethodGet, URL: "http://x.test/p?q=1"}
	var recorded []validators.ProbeResult
	block, err := RunDeterministicPrecheck(context.Background(), reflectMarkerClient{}, f, snap,
		func(pr validators.ProbeResult) error { recorded = append(recorded, pr); return nil }, failVictimClient{})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Outcome != validators.Confirmed {
		t.Fatalf("fail-open should fall to the wire and Confirm on reflection, got %+v", recorded)
	}
	if recorded[0].Class != "xss" {
		t.Fatalf("expected class xss, got %q", recorded[0].Class)
	}
	if strings.Contains(block, "executed") {
		t.Fatalf("fail-open uses the wire (reflection), not the browser: %q", block)
	}
}