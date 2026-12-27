package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// In sandbox mode the worker container has no local resolver by design, so
// every pentest prompt must carry the code-owned DNS note: a local
// getent/SERVFAIL failure is not target evidence. Outside sandbox mode the
// note would be wrong (local resolution works), so it must be absent.
func TestSandboxDNSNoteInPentestPrompts(t *testing.T) {
	previous := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	prompts := map[string]func() string{
		"worker": func() string {
			static, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1")
			return static
		},
		"planner":   func() string { return plannerSystem("goal", "/data", "/work") },
		"mainagent": func() string { return mainAgentSystem("goal", "/data", "/work") },
	}

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	for name, build := range prompts {
		body := build()
		for _, want := range []string{
			"dig, nslookup, host, getent, getaddrinfo",
			"have no resolver and fail",
			"egress proxy resolves names",
			"not evidence that a host is unreachable",
			"do not record it as a blocked-target fact",
			"Test reachability with an HTTP request",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s prompt in sandbox mode missing %q", name, want)
			}
		}
		if n := strings.Count(body, "getent, getaddrinfo"); n != 1 {
			t.Errorf("%s prompt carries the DNS note %d times, want exactly 1", name, n)
		}
	}

	SetSandboxExecutor(nil)
	for name, build := range prompts {
		if body := build(); strings.Contains(body, "getent") {
			t.Errorf("%s prompt outside sandbox mode must not carry the sandbox DNS note", name)
		}
	}
}

// The two older carriers of the note (planner egress-denials block and the
// network_access tool description) must use the same wording, extended to
// getent/getaddrinfo, instead of a second inconsistent variant.
func TestSandboxDNSNoteSharedWording(t *testing.T) {
	denials := renderEgressDenials([]EgressDeniedHost{{Host: "x.example", LastDeny: "2026-12-27T00:00:00Z"}}, newDataEnvelope())
	if !strings.Contains(denials, "getent, getaddrinfo") {
		t.Errorf("egress denials block misses the shared DNS note:\n%s", denials)
	}
	desc := NewToolSet(nil, "").networkAccess().Description()
	if !strings.Contains(desc, "getent, getaddrinfo") {
		t.Errorf("network_access description misses the shared DNS note: %q", desc)
	}
}
