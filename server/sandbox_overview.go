package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sandbox"
)

// Bounds for GET /api/sandbox/overview. The audit files are written by the
// per-task proxies and grow without limit, so every read is a capped tail.
const (
	sandboxOverviewTimeout    = 5 * time.Second
	sandboxOverviewMaxTasks   = 200
	sandboxEgressTailBytes    = 256 << 10
	sandboxEgressMaxEntries   = 50
	sandboxEgressMaxLineBytes = 4096
	sandboxEgressMaxField     = 255
	sandboxEgressFile         = "egress.jsonl"
	sandboxAuditDirName       = "egress-audit"
	// The runner already bounds its scale history; the panel bounds it again
	// rather than relay whatever a newer or misbehaving runner sends.
	sandboxScaleMaxEvents  = 100
	sandboxScaleMaxSamples = 100
)

// sandboxTasksLister is the optional runner-client capability behind the
// overview. *sandbox.Client implements it.
type sandboxTasksLister interface {
	Tasks(ctx context.Context) (sandbox.TasksResponse, error)
}

type sandboxRunnerDTO struct {
	Configured bool   `json:"configured"`
	OK         bool   `json:"ok"`
	BackendOK  bool   `json:"backend_ok"`
	Workers    int    `json:"workers"`
	Version    string `json:"version,omitempty"`
	Error      string `json:"error,omitempty"`
}

type sandboxEgressEntryDTO struct {
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// sandboxEgressDTO is the tail of one task's egress audit log. Allow and Deny
// count the connections in the tail that was read, not the whole file:
// Truncated says the file is longer than that tail.
type sandboxEgressDTO struct {
	Available bool                    `json:"available"`
	Allow     int                     `json:"allow"`
	Deny      int                     `json:"deny"`
	Truncated bool                    `json:"truncated"`
	Entries   []sandboxEgressEntryDTO `json:"entries"`
}

type sandboxTaskDTO struct {
	sandbox.TaskStatus
	TaskName  string           `json:"task_name,omitempty"`
	TaskState string           `json:"task_status,omitempty"`
	Egress    sandboxEgressDTO `json:"egress"`
}

type sandboxOverviewDTO struct {
	Mode            string           `json:"mode"`
	Runner          sandboxRunnerDTO `json:"runner"`
	Backend         string           `json:"backend,omitempty"`
	Namespace       string           `json:"namespace,omitempty"`
	StatusSupported bool             `json:"status_supported"`
	StatusError     string           `json:"status_error,omitempty"`
	Tasks           []sandboxTaskDTO `json:"tasks"`
	TasksTruncated  bool             `json:"tasks_truncated"`
	// Summary counts the listed tasks by health (sandbox.TaskSummary): use
	// summary.healthy of summary.expected for "N of M healthy", so tasks scaled
	// to zero or queued count neither as healthy nor as failing.
	Summary sandbox.TaskSummary `json:"summary"`
	// Scaling is absent when the runner predates scaling; its Supported is false
	// on a backend without it (Docker).
	Scaling     *sandbox.ScalingStatus `json:"scaling,omitempty"`
	GeneratedAt string                 `json:"generated_at"`
}

// boundScaling copies the runner's scaling status with its lists capped (the
// newest entries win), never nil, and without events whose task id or kind the
// panel would not accept.
func boundScaling(in *sandbox.ScalingStatus) *sandbox.ScalingStatus {
	if in == nil {
		return nil
	}
	out := *in
	out.Events = []sandbox.ScaleEvent{}
	for _, e := range in.Events {
		switch e.Kind {
		case sandbox.ScaleKindUp, sandbox.ScaleKindDown, sandbox.ScaleKindUpFailed:
		default:
			continue
		}
		if !validAuditTaskID(e.TaskID) {
			continue
		}
		e.Time, e.Reason, e.Error = clipField(e.Time), clipField(e.Reason), clipField(e.Error)
		out.Events = append(out.Events, e)
	}
	if n := len(out.Events); n > sandboxScaleMaxEvents {
		out.Events = out.Events[n-sandboxScaleMaxEvents:]
	}
	samples := in.ColdStart.SamplesMS
	if n := len(samples); n > sandboxScaleMaxSamples {
		samples = samples[n-sandboxScaleMaxSamples:]
	}
	out.ColdStart.SamplesMS = append([]int64{}, samples...)
	out.Totals.Since = clipField(out.Totals.Since)
	return &out
}

// sandboxErrorCode maps a runner client error to a stable code. The raw error
// is not sent: it can carry the runner URL and response bodies.
func sandboxErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, sandbox.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, sandbox.ErrDockerUnavailable):
		return "backend_unavailable"
	case errors.Is(err, sandbox.ErrNotFound):
		return "unsupported"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unreachable"
	}
}

// GET /api/sandbox/overview — live view of the execution sandbox for the UI.
// Everything about the cluster comes from the runner API: the panel holds no
// Kubernetes or Docker credentials. It always answers 200 with whatever could
// be gathered, so the page can show a degraded state.
func (s *Server) sandboxOverview(w http.ResponseWriter, r *http.Request) {
	mode := s.sandboxMode
	if mode == "" {
		mode = sandbox.ModeOff
	}
	out := sandboxOverviewDTO{
		Mode:        mode,
		Tasks:       []sandboxTaskDTO{},
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if mode != sandbox.ModeRequired || s.sandboxClient == nil {
		writeJSON(w, 200, out)
		return
	}
	out.Runner.Configured = true
	ctx, cancel := context.WithTimeout(r.Context(), sandboxOverviewTimeout)
	defer cancel()

	h, err := s.sandboxClient.Health(ctx)
	out.Runner.Workers = h.Workers
	out.Runner.Version = h.Version
	out.Runner.BackendOK = h.Docker
	out.Runner.OK = err == nil && h.OK
	out.Runner.Error = sandboxErrorCode(err)
	// A 409 from /v1/health means the runner answered but its backend is down:
	// its task list would fail the same way. Anything else unreachable is final.
	if err != nil && !errors.Is(err, sandbox.ErrDockerUnavailable) {
		writeJSON(w, 200, out)
		return
	}

	lister, ok := s.sandboxClient.(sandboxTasksLister)
	if !ok {
		out.StatusError = "unsupported"
		writeJSON(w, 200, out)
		return
	}
	res, err := lister.Tasks(ctx)
	if err != nil {
		out.StatusError = sandboxErrorCode(err)
		writeJSON(w, 200, out)
		return
	}
	out.Backend = res.Backend
	out.Namespace = res.Namespace
	out.StatusSupported = res.Supported
	out.Scaling = boundScaling(res.Scaling)
	if !res.Supported {
		out.StatusError = "unsupported"
	}

	names := s.sandboxTaskNames()
	root := s.openAuditRoot()
	if root != nil {
		defer root.Close()
	}
	for _, ts := range res.Tasks {
		// The runner is trusted, but its ids become file paths below.
		if !validAuditTaskID(ts.TaskID) {
			continue
		}
		if len(out.Tasks) >= sandboxOverviewMaxTasks {
			out.TasksTruncated = true
			break
		}
		if ts.ScopeDomains == nil {
			ts.ScopeDomains = []string{}
		}
		if ts.ScopeCIDRs == nil {
			ts.ScopeCIDRs = []string{}
		}
		if ts.Health == "" {
			ts.Health = sandbox.TaskHealth(ts) // runner predates health
		}
		dto := sandboxTaskDTO{TaskStatus: ts, Egress: readEgressTail(root, ts.TaskID)}
		if n, ok := names[ts.TaskID]; ok {
			dto.TaskName = n.name
			dto.TaskState = n.status
		}
		out.Tasks = append(out.Tasks, dto)
	}
	listed := make([]sandbox.TaskStatus, len(out.Tasks))
	for i := range out.Tasks {
		listed[i] = out.Tasks[i].TaskStatus
	}
	out.Summary = sandbox.SummarizeTasks(listed)
	writeJSON(w, 200, out)
}

// validAuditTaskID reports whether id may be used as a directory name under
// the audit root: exactly the ids the runner accepts.
func validAuditTaskID(id string) bool {
	return sandbox.ValidateTaskID(id) == nil
}

// sandboxAuditRoot is the egress audit directory the panel reads: the runner's
// ARTEX_AUDIT_ROOT when it is set for the panel too (a deployment that moves the
// audit logs off <data>/egress-audit), else <data>/egress-audit.
func sandboxAuditRoot(dataDir string) string {
	if v := strings.TrimSpace(os.Getenv(sandbox.EnvAuditRoot)); v != "" {
		return filepath.Clean(v)
	}
	return filepath.Join(dataDir, sandboxAuditDirName)
}

type sandboxTaskName struct{ name, status string }

// sandboxTaskNames maps ARTEX task ids to their name and status from memory.
func (s *Server) sandboxTaskNames() map[string]sandboxTaskName {
	out := map[string]sandboxTaskName{}
	if s.m == nil || s.engine == nil {
		return out
	}
	for _, t := range s.m.List() {
		out[t.ID] = sandboxTaskName{name: t.Name, status: s.resolvedTaskStatus(t)}
	}
	return out
}

// openAuditRoot opens the egress audit directory as an os.Root, so no path
// built from a task id can resolve outside it. nil when it does not exist.
func (s *Server) openAuditRoot() *os.Root {
	if s.auditRoot == "" {
		return nil
	}
	root, err := os.OpenRoot(s.auditRoot)
	if err != nil {
		return nil
	}
	return root
}

// readEgressTail reads the end of <root>/<taskID>/egress.jsonl. The task
// directory and the log are written by the task's proxy, so neither may be a
// symbolic link and the log must be a regular file; os.Root additionally
// refuses any path that would leave the audit directory.
func readEgressTail(root *os.Root, taskID string) sandboxEgressDTO {
	out := sandboxEgressDTO{Entries: []sandboxEgressEntryDTO{}}
	if root == nil || !validAuditTaskID(taskID) {
		return out
	}
	if fi, err := root.Lstat(taskID); err != nil || !fi.IsDir() {
		return out
	}
	name := taskID + "/" + sandboxEgressFile
	if fi, err := root.Lstat(name); err != nil || !fi.Mode().IsRegular() {
		return out
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer f.Close()
	// Stat the open file: the path could have been swapped after Lstat.
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return out
	}
	size := fi.Size()
	off := max(size-sandboxEgressTailBytes, 0)
	buf, err := io.ReadAll(io.NewSectionReader(f, off, sandboxEgressTailBytes))
	if err != nil {
		return out
	}
	out.Available = true
	if off > 0 {
		out.Truncated = true
		// Drop the line the window starts in the middle of.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return out
		}
		buf = buf[i+1:]
	}
	for len(buf) > 0 {
		var line []byte
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			line, buf = buf[:i], buf[i+1:]
		} else {
			// No newline: the proxy is still writing this line.
			break
		}
		if len(line) == 0 || len(line) > sandboxEgressMaxLineBytes {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		switch e.Decision {
		case "allow":
			out.Allow++
		case "deny":
			out.Deny++
		default:
			continue
		}
		out.Entries = append(out.Entries, sandboxEgressEntryDTO{
			TS:         clipField(e.TS),
			Host:       clipField(e.Host),
			Port:       e.Port,
			ResolvedIP: clipField(e.ResolvedIP),
			Protocol:   clipField(e.Protocol),
			Decision:   e.Decision,
			Bytes:      e.Bytes,
		})
		if len(out.Entries) > sandboxEgressMaxEntries {
			out.Entries = out.Entries[1:]
		}
	}
	return out
}

// clipField bounds a string taken from an audit line, which carries values the
// sandboxed command chose (the requested host).
func clipField(s string) string {
	if len(s) <= sandboxEgressMaxField {
		return s
	}
	s = s[:sandboxEgressMaxField]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
