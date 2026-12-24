package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SecurityEvent is one structured security audit record, written as a JSONL
// line to security-events.jsonl under the runner's audit root. The schema is
// deliberately small and stable: every event carries who (actor), what
// (action/type), which task, which resource, the outcome, a timestamp and a
// correlation id. It must NEVER contain credentials, tokens, argv, env or
// request/response payloads — Detail is a short sanitized human note only.
type SecurityEvent struct {
	TS            string `json:"ts"`
	Type          string `json:"type"` // e.g. exec, container.create, auth
	Actor         string `json:"actor"`
	TaskID        string `json:"task_id,omitempty"`
	Action        string `json:"action"`
	Resource      string `json:"resource,omitempty"`
	Outcome       string `json:"outcome"` // success | error | denied
	CorrelationID string `json:"correlation_id,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// SecurityAudit appends SecurityEvents to a JSONL file. Writes are
// best-effort: an audit failure is logged but never fails the operation it
// describes — the audit trail must not become a denial-of-service vector.
// Durability is per-write (O_APPEND); a crash can lose the last buffered
// line, which is accepted for this slice (S3-08 tracks integrity hardening).
type SecurityAudit struct {
	mu   sync.Mutex
	path string
}

// NewSecurityAudit creates an audit sink at path ("" disables file output;
// events still go to the log). The parent directory is created lazily.
func NewSecurityAudit(path string) *SecurityAudit {
	return &SecurityAudit{path: path}
}

// Log emits one event. e.TS is stamped here when empty.
func (a *SecurityAudit) Log(e SecurityEvent) {
	if a == nil {
		return
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		log.Printf("[runner] security audit marshal: %v", err)
		return
	}
	raw = append(raw, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err != nil {
		log.Printf("[runner] security audit mkdir: %v", err)
		return
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("[runner] security audit open %s: %v", a.path, err)
		return
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		log.Printf("[runner] security audit write: %v", err)
	}
}

// securityActorRunner is the actor recorded for runner-API-initiated actions.
// The runner API is single-token today; per-token identity is a slice-4
// concern (socket policy proxy).
const securityActorRunner = "runner"

// auditf is a small helper for backend call sites.
func (b *DockerBackend) auditf(e SecurityEvent) {
	if b.audit != nil {
		b.audit.Log(e)
	}
}

// AuditEvent records a security event on behalf of a caller that only holds
// the Backend interface (the runner HTTP layer). No-op on backends without a
// security audit sink.
func (b *DockerBackend) AuditEvent(e SecurityEvent) {
	b.auditf(e)
}

// newAuditCorrelationID returns a random 16-hex-char id correlating the API
// call, the audit event and (when supplied as exec_id) the worker exec.
func newAuditCorrelationID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("t%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
