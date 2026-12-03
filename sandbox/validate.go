package sandbox

import (
	"fmt"
	"log"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

var (
	taskIDRE  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// A scope domain: labels of letters, digits, '-' or '_', optionally "*." first.
	scopeDomainRE = regexp.MustCompile(`^(\*\.)?[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?$`)
)

// MaxScopeEntries caps scope_domains and scope_cidrs (each) in one request.
const MaxScopeEntries = 1024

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

// isReservedEnvName reports whether name is set by the worker itself (proxy
// routing, PATH) or makes a shell, the loader or Python run code the command did
// not ask for (LD_*, BASH_ENV, ENV, GCONV_PATH, PYTHONPATH). A request may not
// set these in either backend.
func isReservedEnvName(name string) bool {
	u := strings.ToUpper(name)
	switch u {
	case "PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "BASH_ENV", "ENV", "GCONV_PATH", "PYTHONPATH":
		return true
	}
	return strings.HasPrefix(u, "LD_")
}

// ValidateEnv rejects forbidden or reserved variable names, invalid names, NUL bytes, or values > 8192 bytes.
// Per CONTRACT.md §3 this is always a 400 validation error, never a silent drop.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrBadRequest, k)
		}
		if IsForbiddenEnvName(k) || isReservedEnvName(k) {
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
		if !ok || !envNameRE.MatchString(k) || IsForbiddenEnvName(k) || isReservedEnvName(k) || len(v) > MaxEnvValueBytes || strings.ContainsRune(v, 0) {
			continue
		}
		// Never override worker home variables from panel process env.
		switch strings.ToUpper(k) {
		case "HOME", "XDG_CACHE_HOME":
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
	if len(req.ScopeDomains) > MaxScopeEntries || len(req.ScopeCIDRs) > MaxScopeEntries {
		return fmt.Errorf("%w: more than %d scope entries", ErrBadRequest, MaxScopeEntries)
	}
	var dropped int
	req.ScopeDomains, dropped = filterScope(req.ScopeDomains, validScopeDomain)
	n := dropped
	req.ScopeCIDRs, dropped = filterScope(req.ScopeCIDRs, validScopeCIDR)
	if n += dropped; n > 0 {
		log.Printf("[runner] exec request: dropped %d invalid scope entries", n)
	}
	return ValidateEnv(req.Env)
}

// filterScope keeps the entries ok accepts. Both backends join scope entries
// with commas into the egress proxy's environment, so an entry holding a comma
// would add entries nobody approved; it is dropped whole, never split. The
// panel builds scope from free-text fields, so one odd entry must not fail
// every command: a narrower scope fails closed at the deny-by-default proxy.
func filterScope(entries []string, ok func(string) bool) ([]string, int) {
	out := entries[:0:0]
	for _, e := range entries {
		if ok(e) {
			out = append(out, e)
		}
	}
	return out, len(entries) - len(out)
}

func validScopeDomain(d string) bool { return len(d) <= 253 && scopeDomainRE.MatchString(d) }

func validScopeCIDR(c string) bool {
	if _, err := netip.ParsePrefix(c); err == nil {
		return true
	}
	_, err := netip.ParseAddr(c)
	return err == nil
}
