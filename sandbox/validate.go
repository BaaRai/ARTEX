package sandbox

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	taskIDRE  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// ValidateTaskID verifies a task ID is safe for Docker names, labels, and workspace paths.
func ValidateTaskID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || !taskIDRE.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid task id %q", ErrBadRequest, id)
	}
	return nil
}

// IsForbiddenEnvName reports whether name matches any forbidden secret/cloud/DB pattern
// pinned in CONTRACT.md §3: ARTEX_*, *_KEY, *_TOKEN, *_PASSWORD, *_SECRET, PG*, AWS_*, GCP_*, AZURE_*.
func IsForbiddenEnvName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return true
	}
	for _, prefix := range []string{"ARTEX_", "PG", "AWS_", "GCP_", "AZURE_"} {
		if strings.HasPrefix(u, prefix) {
			return true
		}
	}
	for _, suffix := range []string{"_KEY", "_TOKEN", "_PASSWORD", "_SECRET"} {
		if strings.HasSuffix(u, suffix) {
			return true
		}
	}
	return false
}

// ValidateEnv rejects forbidden variable names, invalid names, NUL bytes, or values > 8192 bytes.
// Per CONTRACT.md §3 this is always a 400 validation error, never a silent drop.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrBadRequest, k)
		}
		if IsForbiddenEnvName(k) {
			return fmt.Errorf("%w: forbidden env variable %q", ErrBadRequest, k)
		}
		if len(v) > MaxEnvValueBytes {
			return fmt.Errorf("%w: env variable %q exceeds %d bytes", ErrBadRequest, k, MaxEnvValueBytes)
		}
		if strings.ContainsRune(v, 0) {
			return fmt.Errorf("%w: env variable %q contains NUL byte", ErrBadRequest, k)
		}
	}
	return nil
}

// FilterPanelEnv strips forbidden variables from an ambient/session env slice before
// sending additive env vars from the panel to the runner (the runner still validates strictly).
func FilterPanelEnv(kvs []string) map[string]string {
	out := make(map[string]string)
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !envNameRE.MatchString(k) || IsForbiddenEnvName(k) || len(v) > MaxEnvValueBytes || strings.ContainsRune(v, 0) {
			continue
		}
		// Never override worker proxy or home variables from panel process env.
		switch strings.ToUpper(k) {
		case "PATH", "HOME", "XDG_CACHE_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out[k] = v
	}
	return out
}

// ValidateExecRequest validates and normalizes an ExecRequest in place.
func ValidateExecRequest(req *ExecRequest) error {
	if req == nil {
		return fmt.Errorf("%w: missing request body", ErrBadRequest)
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return fmt.Errorf("%w: argv must be non-empty", ErrBadRequest)
	}
	for i, arg := range req.Argv {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: argv[%d] contains NUL byte", ErrBadRequest, i)
		}
	}
	if req.TimeoutMS < 0 || req.TimeoutMS > MaxTimeoutMS {
		return fmt.Errorf("%w: timeout_ms must be between 0 and %d", ErrBadRequest, MaxTimeoutMS)
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = DefaultTimeoutMS
	}
	if strings.TrimSpace(req.Workdir) == "" {
		req.Workdir = "/workspace"
	} else {
		clean := path.Clean(req.Workdir)
		if clean != "/workspace" && !strings.HasPrefix(clean, "/workspace/") {
			return fmt.Errorf("%w: workdir must stay inside /workspace (got %q)", ErrBadRequest, req.Workdir)
		}
		req.Workdir = clean
	}
	// EgressUpstream is a wire field and gets the same entry-point rigor as
	// its siblings: NUL, size, then parseability. The parse reuses the
	// single upstream parser so the exec validator, the egress binary, and
	// Settings accept exactly the same shapes (and its failures are
	// credential-redacted, safe for a 400 response body).
	if strings.ContainsRune(req.EgressUpstream, 0) {
		return fmt.Errorf("%w: egress_upstream contains NUL byte", ErrBadRequest)
	}
	if len(req.EgressUpstream) > MaxUpstreamURLBytes {
		return fmt.Errorf("%w: egress_upstream exceeds %d bytes", ErrBadRequest, MaxUpstreamURLBytes)
	}
	if req.EgressUpstream != "" {
		if _, err := ParseUpstreamProxy(req.EgressUpstream); err != nil {
			return fmt.Errorf("%w: egress_upstream: %v", ErrBadRequest, err)
		}
	}
	return ValidateEnv(req.Env)
}
