package taint

import (
	"testing"
)

type mockTool struct {
	name string
}

func (m *mockTool) Name() string { return m.name }

type mockWrapperTool struct {
	mockTool
	inner any
}

func (w *mockWrapperTool) Unwrap() any {
	return w.inner
}

func TestUnwrapExtraTool_Direct(t *testing.T) {
	base := &mockTool{name: "bash"}
	got := UnwrapExtraTool(base)
	if got != base {
		t.Fatalf("expected direct tool, got %+v", got)
	}
}

func TestUnwrapExtraTool_Nested(t *testing.T) {
	leaf := &mockTool{name: "exec_sink"}
	mid := &mockWrapperTool{mockTool: mockTool{name: "logger"}, inner: leaf}
	outer := &mockWrapperTool{mockTool: mockTool{name: "metrics"}, inner: mid}

	got := UnwrapExtraTool(outer)
	if got != leaf {
		t.Fatalf("expected deeply unwrapped leaf tool, got %+v", got)
	}
}

func TestClassifySink(t *testing.T) {
	cases := []struct {
		name     string
		expected SinkType
	}{
		{"bash", SinkShell},
		{"shell", SinkShell},
		{"sh", SinkShell},
		{"curl", SinkNetwork},
		{"http_fetch", SinkNetwork},
		{"eval", SinkEval},
		{"safe_printer", ""},
	}

	for _, tc := range cases {
		sink, ok := ClassifySink(tc.name)
		if tc.expected == "" {
			if ok {
				t.Errorf("expected no sink for %s, got %s", tc.name, sink)
			}
		} else {
			if !ok || sink != tc.expected {
				t.Errorf("expected %s for %s, got %s (ok=%v)", tc.expected, tc.name, sink, ok)
			}
		}
	}
}
