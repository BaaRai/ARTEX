package qai

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// JobKind is the normalized operation submitted to a Quantum AI backend.
type JobKind string

const (
	JobCircuit   JobKind = "circuit"   // gate-based program / sampling
	JobQUBO      JobKind = "qubo"      // annealing / Ising optimization
	JobInference JobKind = "inference" // QAI model inference (LLM backend)
	JobQRNG      JobKind = "qrng"      // quantum random bytes
	JobSample    JobKind = "sample"    // generic sampling
)

// JobState is the normalized lifecycle state of a job.
type JobState string

const (
	StateQueued    JobState = "queued"
	StateRunning   JobState = "running"
	StateCompleted JobState = "completed"
	StateFailed    JobState = "failed"
	StateCanceled  JobState = "canceled"
)

// Request is the vendor-neutral job payload. Adapters translate it into each
// vendor's wire format; custom/gateway vendors accept it natively.
type Request struct {
	Kind     JobKind        `json:"kind"`
	Program  string         `json:"program,omitempty"`   // OpenQASM/Quil/Q#/BQM/feature text
	Shots    int            `json:"shots,omitempty"`     // sampling count
	Backend  string         `json:"backend,omitempty"`   // hardware target override
	Model    string         `json:"model,omitempty"`     // QML model override
	Params   map[string]any `json:"params,omitempty"`    // vendor-specific knobs
	Prompt   string         `json:"prompt,omitempty"`    // inference input
	System   string         `json:"system,omitempty"`    // inference system prompt
	Tools    []ToolSpec     `json:"tools,omitempty"`     // inference tool definitions
	MaxBytes int            `json:"max_bytes,omitempty"` // QRNG byte count
}

// ToolSpec is the normalized tool description sent with an inference request.
type ToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

// Result is the normalized job output. Raw keeps the complete vendor payload
// for evidence and debugging.
type Result struct {
	State  JobState        `json:"state"`
	Text   string          `json:"text,omitempty"`
	Counts map[string]int  `json:"counts,omitempty"`
	Values map[string]any  `json:"values,omitempty"`
	Bytes  []byte          `json:"bytes,omitempty"`
	Raw    json.RawMessage `json:"raw,omitempty"`
}

// Job is one submitted operation, persisted in qai_jobs for auditability.
type Job struct {
	ID         int64           `json:"id"`
	ProviderID int64           `json:"provider_id"`
	Vendor     VendorID        `json:"vendor"`
	Kind       JobKind         `json:"kind"`
	ExternalID string          `json:"external_id"`
	State      JobState        `json:"state"`
	Request    json.RawMessage `json:"request"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// ParseJobKind validates a kind string.
func ParseJobKind(raw string) (JobKind, error) {
	k := JobKind(strings.ToLower(strings.TrimSpace(raw)))
	switch k {
	case JobCircuit, JobQUBO, JobInference, JobQRNG, JobSample:
		return k, nil
	}
	return "", fmt.Errorf("unknown job kind %q (circuit|qubo|inference|qrng|sample)", raw)
}

// ParseJobState validates a state string.
func ParseJobState(raw string) (JobState, error) {
	s := JobState(strings.ToLower(strings.TrimSpace(raw)))
	switch s {
	case StateQueued, StateRunning, StateCompleted, StateFailed, StateCanceled:
		return s, nil
	}
	return "", fmt.Errorf("unknown job state %q", raw)
}

// Terminal reports whether a job has finished (successfully or not).
func (s JobState) Terminal() bool {
	return s == StateCompleted || s == StateFailed || s == StateCanceled
}

// MarshalResult is the JSON envelope persisted with a job.
func MarshalResult(r Result) json.RawMessage {
	b, _ := json.Marshal(r)
	return b
}

// UnmarshalResult decodes a persisted result, returning an empty one on bad input.
func UnmarshalResult(raw json.RawMessage) Result {
	var r Result
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &r)
	}
	return r
}

// MarshalRequest is the JSON envelope persisted with a job.
func MarshalRequest(r Request) json.RawMessage {
	b, _ := json.Marshal(r)
	return b
}
