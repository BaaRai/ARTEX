package sandbox

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SecurityEvent is one structured security audit record, written as a JSONL
// line to security-events.jsonl under the runner's audit root. The schema is
// deliberately small and stable: every event carries who (actor), what
// (action/type), which task, which resource, the outcome, a timestamp and a
// correlation id. It must NEVER contain credentials, tokens, argv, env or
// request/response payloads — Detail is a short sanitized human note only.
//
// Hash chain: PrevHash links to the previous record's Hash (sha256 over the
// record's canonical JSON with Hash empty). The chain survives rotation —
// the first record of a new file carries the last hash of the old one.
// NOTE: a local hash chain detects truncation/tampering only when an
// external party retains checkpoints; an attacker who can rewrite the whole
// file AND the checkpoint defeats it. The .head checkpoint file is a
// convenience for that external retention — it is not itself tamper-proof.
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
	PrevHash      string `json:"prev_hash,omitempty"`
	Hash          string `json:"hash,omitempty"`
}

// SecurityAudit appends SecurityEvents to a JSONL file. A single mutex
// serializes writers; each record is one write() under O_APPEND followed by
// fsync, so concurrent Log calls cannot interleave bytes and a crash loses at
// most records still in the kernel page cache (fsync bounds this to zero for
// completed Log calls). Rotation is size-based with generation retention.
//
// Failure policy: an audit failure is logged and counted (degraded=true,
// surfaced via /v1/health) but never fails the operation it describes — the
// audit trail must not become a denial-of-service vector. Operators should
// alert on AuditDegraded().
type SecurityAudit struct {
	mu        sync.Mutex
	path      string
	maxBytes  int64
	keep      int
	file      *os.File
	size      int64
	lastHash  string
	degraded  atomic.Bool
	failures  atomic.Uint64
	rotations atomic.Uint64
}

const (
	defaultAuditMaxBytes = 64 << 20 // 64 MiB per generation
	defaultAuditKeep     = 5        // generations retained
)

// NewSecurityAudit creates an audit sink at path ("" disables file output;
// events still update counters). maxBytes<=0 and keep<=0 select defaults.
// The parent directory is created lazily on first write.
func NewSecurityAudit(path string, maxBytes int64, keep int) *SecurityAudit {
	if maxBytes <= 0 {
		maxBytes = defaultAuditMaxBytes
	}
	if keep <= 0 {
		keep = defaultAuditKeep
	}
	return &SecurityAudit{path: path, maxBytes: maxBytes, keep: keep}
}

// Log emits one event. e.TS is stamped here when empty; PrevHash/Hash are
// always computed here (caller-supplied values are ignored).
func (a *SecurityAudit) Log(e SecurityEvent) {
	if a == nil {
		return
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.PrevHash = ""
	e.Hash = ""
	a.mu.Lock()
	defer a.mu.Unlock()
	e.PrevHash = a.lastHash
	raw, err := json.Marshal(e)
	if err != nil {
		a.fail("marshal", err)
		return
	}
	e.Hash = hashRecord(raw)
	raw, err = json.Marshal(e)
	if err != nil {
		a.fail("marshal", err)
		return
	}
	raw = append(raw, '\n')
	if a.path == "" {
		return
	}
	if err := a.ensureOpen(); err != nil {
		a.fail("open", err)
		return
	}
	if a.size+int64(len(raw)) > a.maxBytes {
		if err := a.rotate(); err != nil {
			a.fail("rotate", err)
			return
		}
	}
	n, err := a.file.Write(raw)
	if err != nil || n != len(raw) {
		a.fail("write", fmt.Errorf("wrote %d/%d bytes: %w", n, len(raw), err))
		return
	}
	if err := a.file.Sync(); err != nil {
		a.fail("sync", err)
		return
	}
	a.size += int64(len(raw))
	a.lastHash = e.Hash
	a.writeCheckpoint()
}

// AuditStatus reports degradation state for health surfaces. degraded is
// sticky: once any write/open/rotate/sync has failed it stays set until
// process restart — a transient full disk that later recovers still warrants
// operator attention. failures counts every failed Log attempt.
func (a *SecurityAudit) AuditStatus() (degraded bool, failures uint64) {
	if a == nil {
		return false, 0
	}
	return a.degraded.Load(), a.failures.Load()
}

func (a *SecurityAudit) fail(op string, err error) {
	a.degraded.Store(true)
	a.failures.Add(1)
	log.Printf("[runner] security audit %s failed (event dropped, degraded): %v", op, err)
}

// ensureOpen lazily opens (or reopens after a failure) the audit file and
// reseeds size/lastHash so rotation accounting and the chain stay correct.
func (a *SecurityAudit) ensureOpen() error {
	if a.file != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	a.file = f
	a.size = st.Size()
	if a.lastHash == "" && a.size > 0 {
		// Resume the chain from the checkpoint written after the last
		// successful record. A missing/corrupt checkpoint restarts the chain
		// honestly: the next record's prev_hash won't match and
		// VerifyAuditChain reports the break.
		a.lastHash = readCheckpointHash(a.path + ".head")
	}
	return nil
}

// rotate shifts generations (.1 → .2 …, oldest beyond keep deleted) and
// reopens a fresh file. lastHash carries over so the chain is unbroken.
func (a *SecurityAudit) rotate() error {
	if a.file != nil {
		_ = a.file.Close()
		a.file = nil
	}
	for i := a.keep - 1; i >= 1; i-- {
		src := rotationPath(a.path, i)
		dst := rotationPath(a.path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			if err := os.Rename(src, dst); err != nil {
				return fmt.Errorf("rotate %s: %w", src, err)
			}
		}
	}
	if err := os.Rename(a.path, rotationPath(a.path, 1)); err != nil {
		return fmt.Errorf("rotate %s: %w", a.path, err)
	}
	a.rotations.Add(1)
	a.size = 0
	return a.ensureOpen()
}

func rotationPath(path string, gen int) string {
	return path + "." + strconv.Itoa(gen)
}

// readCheckpointHash returns the hash recorded in a .head checkpoint file
// ("<offset> <hash>\n"), or "" when absent/corrupt.
func readCheckpointHash(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return ""
	}
	if _, err := strconv.ParseInt(fields[0], 10, 64); err != nil {
		return ""
	}
	return fields[1]
}

// writeCheckpoint records the last emitted hash and byte offset in a
// sibling .head file so an operator (or future verifier) can retain an
// independently-stored checkpoint for chain verification. Best-effort.
func (a *SecurityAudit) writeCheckpoint() {
	cp := a.path + ".head"
	tmp := cp + ".tmp"
	data := fmt.Sprintf("%d %s\n", a.size, a.lastHash)
	if err := os.WriteFile(tmp, []byte(data), 0o644); err == nil {
		_ = os.Rename(tmp, cp)
	} else {
		log.Printf("[runner] security audit checkpoint write: %v", err)
	}
}

// hashRecord returns sha256 hex of the canonical JSON encoding of e with
// Hash empty (PrevHash included — it is part of the chained content).
func hashRecord(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// VerifyAuditChain validates the hash chain of a JSONL audit file. It
// returns the number of records verified and the first line number (1-based)
// whose chain link is broken, or 0 when the chain is intact. A non-empty
// prev_hash on line 1 is legal (first record after a rotation) and skipped.
func VerifyAuditChain(path string) (records int, brokenAt int, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var prev string
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var e SecurityEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return records, i + 1, fmt.Errorf("line %d: invalid JSON: %w", i+1, err)
		}
		if e.Hash == "" {
			return records, i + 1, fmt.Errorf("line %d: missing hash", i+1)
		}
		if i > 0 || prev != "" {
			// first record may carry a carried-over prev_hash from rotation;
			// only enforce linkage from the second record on.
		}
		if records > 0 && e.PrevHash != prev {
			return records, i + 1, fmt.Errorf("line %d: prev_hash mismatch", i+1)
		}
		canon, err := json.Marshal(SecurityEvent{
			TS: e.TS, Type: e.Type, Actor: e.Actor, TaskID: e.TaskID,
			Action: e.Action, Resource: e.Resource, Outcome: e.Outcome,
			CorrelationID: e.CorrelationID, Detail: e.Detail, PrevHash: e.PrevHash,
		})
		if err != nil {
			return records, i + 1, err
		}
		if hashRecord(canon) != e.Hash {
			return records, i + 1, fmt.Errorf("line %d: hash mismatch", i+1)
		}
		prev = e.Hash
		records++
	}
	return records, 0, nil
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

// AuditStatus exposes audit degradation for the runner health endpoint.
func (b *DockerBackend) AuditStatus() (degraded bool, failures uint64) {
	if b.audit == nil {
		return false, 0
	}
	return b.audit.AuditStatus()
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
