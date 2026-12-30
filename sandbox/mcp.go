package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const MCPBridge = "/usr/local/bin/artex-mcp-bridge"
const MCPMaxBytes = 900 << 10
const componentMCP = "mcp"
const labelMCPName = "artex.mcp"
const labelMCPConfig = "artex.mcp_config"

var mcpNameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// MCPProfile is read only from the runner administrator's file. It is never
// accepted from the panel, a task, or a tool invocation.
type MCPProfile struct {
	Image          string            `json:"image"`
	Command        string            `json:"command"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	MemoryMiB      int64             `json:"memory_mib"`
	HeavyMemoryMiB int64             `json:"heavy_memory_mib,omitempty"`
}

func LoadMCPProfiles(path string) (map[string]MCPProfile, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var profiles map[string]MCPProfile
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&profiles); err != nil {
		return nil, fmt.Errorf("invalid MCP profiles file")
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing MCP profiles data")
	}
	if len(profiles) > 16 {
		return nil, errors.New("at most 16 MCP profiles are supported")
	}
	for name, p := range profiles {
		if !mcpNameRE.MatchString(name) || p.Image == "" || !filepath.IsAbs(p.Command) || p.MemoryMiB < 128 || p.MemoryMiB > 32768 {
			return nil, fmt.Errorf("invalid MCP profile: require name, image, absolute command and memory_mib (128..32768)")
		}
		if n := p.HeavyMemoryMiB; n != 0 && (n <= p.MemoryMiB || n > 32768) {
			return nil, fmt.Errorf("MCP profile %s: heavy_memory_mib must exceed memory_mib and be at most 32768", name)
		}
		for _, value := range append([]string{p.Image, p.Command}, p.Args...) {
			if strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
				return nil, errors.New("MCP profile contains control characters")
			}
		}
		if err := ValidateProfileEnv(p.Env); err != nil {
			return nil, fmt.Errorf("MCP profile %s: %w", name, err)
		}
	}
	return profiles, nil
}

type MCPRequest struct {
	Server       string          `json:"server"`
	Method       string          `json:"method"`
	Name         string          `json:"name,omitempty"`
	Input        json.RawMessage `json:"input,omitempty"`
	TimeoutMS    int             `json:"timeout_ms"`
	ScopeDomains []string        `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string        `json:"scope_cidrs,omitempty"`
	// DenyRules are the task's block rules, as an exec request carries them:
	// both build the same proxy policy, so neither may leave them out.
	DenyRules []DenyRule `json:"deny_rules,omitempty"`
	// Capture carries the recording proxy CA/token while traffic capture is on.
	// Use SetCaptureState(nil) to turn capture off. Omit the field to keep the current state.
	Capture *ExecCapture `json:"capture,omitempty"`
	// WorkerMemoryProfile selects the task's worker memory profile; empty is standard.
	WorkerMemoryProfile WorkerMemoryProfile `json:"worker_memory_profile,omitempty"`
	captureSet          bool
}

func (r MCPRequest) MarshalJSON() ([]byte, error) {
	type wireRequest MCPRequest
	if r.Capture != nil || !r.captureSet {
		return json.Marshal(wireRequest(r))
	}
	return json.Marshal(struct {
		wireRequest
		Capture *ExecCapture `json:"capture"`
	}{wireRequest: wireRequest(r)})
}

// SetCaptureState sends capture on or an explicit capture off.
func (r *MCPRequest) SetCaptureState(capture *ExecCapture) {
	r.Capture = capture
	r.captureSet = true
}

type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

type MCPResponse struct {
	Tools  []MCPTool       `json:"tools,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
	Reset  bool            `json:"reset,omitempty"`
}

type MCPRunner interface {
	MCP(context.Context, string, MCPRequest) (MCPResponse, error)
}

func (c *Client) MCP(ctx context.Context, taskID string, req MCPRequest) (MCPResponse, error) {
	profile, err := NormalizeWorkerMemoryProfile(string(req.WorkerMemoryProfile))
	if err != nil {
		return MCPResponse{}, err
	}
	req.WorkerMemoryProfile = WireWorkerMemoryProfile(profile)
	var out MCPResponse
	err = c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/mcp", req, &out)
	return out, err
}

func (rs *RunnerServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, 400, err.Error())
		return
	}
	var raw json.RawMessage
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, MCPMaxBytes))
	if d.Decode(&raw) != nil || d.Decode(new(any)) != io.EOF {
		writeRunnerErr(w, 400, "invalid MCP request")
		return
	}
	var req MCPRequest
	rd := json.NewDecoder(bytes.NewReader(raw))
	rd.DisallowUnknownFields() // In particular, image/command/env/mounts are not request fields.
	if rd.Decode(&req) != nil || !mcpNameRE.MatchString(req.Server) || (req.Method != "list" && req.Method != "call") || req.TimeoutMS < 1 || req.TimeoutMS > MaxTimeoutMS-10000 {
		writeRunnerErr(w, 400, "invalid MCP request")
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		writeRunnerErr(w, 400, "invalid MCP request")
		return
	}
	// The decoder matches field names in any letter case; do the same here.
	for name := range fields {
		if strings.EqualFold(name, "capture") {
			req.captureSet = true
			break
		}
	}
	scope := ExecRequest{Argv: []string{"true"}, ScopeDomains: req.ScopeDomains, ScopeCIDRs: req.ScopeCIDRs, DenyRules: req.DenyRules, Capture: req.Capture}
	if err := ValidateExecRequest(&scope); err != nil {
		writeRunnerErr(w, 400, "invalid MCP scope")
		return
	}
	profile, err := NormalizeWorkerMemoryProfile(string(req.WorkerMemoryProfile))
	if err != nil {
		writeRunnerErr(w, 400, "invalid MCP worker memory profile")
		return
	}
	req.WorkerMemoryProfile = profile
	req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, req.Capture = scope.ScopeDomains, scope.ScopeCIDRs, scope.DenyRules, scope.Capture
	b, ok := rs.backend.(MCPRunner)
	if !ok {
		writeRunnerErr(w, 400, "task-scoped stdio MCP requires the Docker backend")
		return
	}
	out, err := b.MCP(r.Context(), taskID, req)
	// A request deadline is not a runner outage. Preserve any session reset,
	// but do not turn an ordinary timeout into the transport's unavailable error.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		out.Error = "MCP request canceled or timed out"
		writeRunnerJSON(w, 200, out)
		return
	}
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, 200, out)
}
