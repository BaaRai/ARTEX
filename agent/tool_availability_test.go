package agent

import (
	"strings"
	"testing"
)

func presenceMap(installed ...string) map[string]bool {
	set := map[string]bool{}
	for _, n := range installed {
		set[n] = true
	}
	m := map[string]bool{}
	for _, n := range recognizedTools {
		m[n] = set[n]
	}
	return m
}

func TestRenderToolAvailabilityEmptyWhenNothingInstalled(t *testing.T) {
	if got := renderToolAvailability(presenceMap()); got != "" {
		t.Fatalf("want empty block on a host with no recognized tools, got %q", got)
	}
}

func TestRenderToolAvailabilitySeparatorAndHeader(t *testing.T) {
	got := renderToolAvailability(presenceMap("nmap"))
	if !strings.HasPrefix(got, "\n\n"+toolAvailabilityHeader) {
		t.Fatalf("block must start with the two-newline separator and header, got %q", got)
	}
	if strings.HasSuffix(got, "\n") {
		t.Fatalf("block must not end with a trailing newline, got %q", got)
	}
}

func TestRenderToolAvailabilityListsInstalledAndMissing(t *testing.T) {
	got := renderToolAvailability(presenceMap("nmap", "nuclei", "ffuf", "httpx", "subfinder"))

	if !strings.Contains(got, "Installed here: ") {
		t.Fatalf("missing installed line: %q", got)
	}
	for _, name := range []string{"nmap", "nuclei", "ffuf"} {
		if !strings.Contains(got, name) {
			t.Errorf("installed tool %q not reported", name)
		}
	}
	if !strings.Contains(got, "nikto (use nuclei or httpx)") {
		t.Errorf("missing nikto substitute hint: %q", got)
	}
	if !strings.Contains(got, "gobuster (use ffuf)") {
		t.Errorf("missing gobuster substitute hint: %q", got)
	}
	if !strings.Contains(got, "Custom shell commands stay available") {
		t.Errorf("missing custom-shell reassurance: %q", got)
	}
}

func TestRenderToolAvailabilityOmitsMissingLineWhenAllPresent(t *testing.T) {
	got := renderToolAvailability(presenceMap(recognizedTools...))
	if strings.Contains(got, "Not installed:") {
		t.Fatalf("no missing line expected when every tool is present: %q", got)
	}
}

func TestRenderToolAvailabilityDeterministicOrder(t *testing.T) {
	in := presenceMap("ffuf", "nmap", "nuclei")
	first := renderToolAvailability(in)
	for i := 0; i < 5; i++ {
		if got := renderToolAvailability(in); got != first {
			t.Fatalf("output not stable across calls:\n%q\n%q", first, got)
		}
	}
	nmapAt := strings.Index(first, "nmap")
	ffufAt := strings.Index(first, "ffuf")
	if nmapAt < 0 || ffufAt < 0 || nmapAt > ffufAt {
		t.Fatalf("installed tools must follow recognizedTools order (nmap before ffuf): %q", first)
	}
}

func TestToolSubstituteKeysAreRecognized(t *testing.T) {
	known := map[string]bool{}
	for _, n := range recognizedTools {
		known[n] = true
	}
	for name := range toolSubstitutes {
		if !known[name] {
			t.Errorf("substitute key %q is not in recognizedTools", name)
		}
	}
}

func TestToolAvailabilityBlockProbeIsConsistent(t *testing.T) {
	got := toolAvailabilityBlock()
	if got == "" {
		return
	}
	if !strings.HasPrefix(got, "\n\n"+toolAvailabilityHeader) {
		t.Fatalf("probed block has an unexpected shape: %q", got)
	}
}
