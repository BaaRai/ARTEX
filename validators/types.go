// Package validators implements the deterministic finding validators (onda 2.4):
// pure-code probes over captured MITM evidence that confirm or refute a
// reported class without LLM judgment. The LLM stays the risk-gate; these
// validators are the finding-verifiers. Every result carries short, embeddable
// evidence strings that ride along into the report exports.
package validators

import (
	"context"
	"net/http"
	"time"
)

// Outcome is the deterministic verdict of one validator.
type Outcome string

const (
	// Confirmed: at least one attributed reaction matched the class signature.
	Confirmed Outcome = "confirmed"
	// Refuted: stable baseline, every allowed probe attempted, zero reaction.
	Refuted Outcome = "refuted"
	// Inconclusive: unstable baseline, transport failure, timeout, or nothing
	// to probe — no verdict either way; the retester weighs risk instead.
	Inconclusive Outcome = "inconclusive"
)

// ProbeResult is one validator's verdict for one captured request.
type ProbeResult struct {
	Class    string // e.g. "sqli", "xss", "ssrf"
	Outcome  Outcome
	Stable   bool     // CleanReplay passed on the baseline (probes were trustworthy)
	Evidence []string // short notes, one line each, safe to embed in reports
}

// Snapshot is the replayable record of one captured request: exactly what the
// MITM bindings store (method, full URL, headers, body).
type Snapshot struct {
	Method  string
	URL     string
	Headers map[string][]string
	Body    []byte
	// Paired is an optional second captured request — the sibling object an
	// access_control/IDOR finding is checked against. When set, ValidateAccessControl
	// replays THIS (the real sibling, any id shape) under the proof's context instead
	// of synthesizing id±1 from the proof. nil = synthesize (the single-binding path).
	Paired *Snapshot
}

// Capture is what came back: status, capped body, measured latency.
type Capture struct {
	Status  int
	Body    []byte
	Latency time.Duration
}

// Client performs one validated request. Unit tests use the direct client;
// production validation routes through the task's recording proxy so every
// probe lands as replayable traffic evidence.
type Client interface {
	Do(ctx context.Context, req *http.Request) (*Capture, error)
}
