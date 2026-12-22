package server

import (
	"strconv"
	"strings"
	"testing"
)

// The metrics endpoint is dependency-free text exposition: families with a
// TYPE line and numeric samples (H6).
func TestMetricsText(t *testing.T) {
	s := newEgressTestServer(t.TempDir())
	text := s.metricsText()
	for _, want := range []string{
		"# TYPE artex_traffic_capture_enabled gauge",
		"artex_traffic_capture_enabled 0",
		"# TYPE artex_log_lines_dropped_total counter",
		`artex_log_lines_dropped_total{reason="persistence_queue"} `,
		`artex_log_lines_dropped_total{reason="subscribers"} `,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "artex_mcp_server_state") {
		t.Errorf("MCP family rendered without a database:\n%s", text)
	}
	// Every sample line is "name[{labels}] numeric".
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			t.Fatalf("malformed sample %q", line)
		}
		if _, err := strconv.ParseFloat(line[i+1:], 64); err != nil {
			t.Fatalf("non-numeric sample %q", line)
		}
	}
}

func TestPromLabel(t *testing.T) {
	if got, want := promLabel("a\"b\\c\nd"), `a\"b\\c\nd`; got != want {
		t.Fatalf("promLabel = %q, want %q", got, want)
	}
}
