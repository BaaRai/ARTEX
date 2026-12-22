package server

import "testing"

func TestLogResumeCursor(t *testing.T) {
	tests := []struct {
		name        string
		since       string
		lastEventID string
		want        int64
	}{
		{"nothing", "", "", 0},
		{"explicit since", "42", "", 42},
		{"since wins over header", "42", "99", 42},
		{"last event id", "", "99", 99},
		{"zero since falls back to header", "0", "99", 99},
		{"same generation", "", logEventID(7), 7},
		{"foreign generation resets", "", "othergen-99", 0},
		{"invalid since replays from zero", "abc", "99", 0},
		{"invalid header", "", "nope", 0},
		{"negative header ignored", "", "-5", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := logResumeCursor(tt.since, tt.lastEventID); got != tt.want {
				t.Fatalf("logResumeCursor(%q, %q) = %d, want %d", tt.since, tt.lastEventID, got, tt.want)
			}
		})
	}
}

// A cursor from an earlier process can exceed this sink's sequence; it must
// reset so the retained startup lines are replayed instead of skipped.
func TestLogSinkNormalizeCursor(t *testing.T) {
	s := &logSinkT{cap: 4, subs: map[chan struct{}]struct{}{}, seq: 150}
	if got := s.normalizeCursor(5000); got != 0 {
		t.Fatalf("stale cursor normalized to %d, want 0", got)
	}
	if got := s.normalizeCursor(120); got != 120 {
		t.Fatalf("current cursor changed to %d", got)
	}
	if got := s.normalizeCursor(150); got != 150 {
		t.Fatalf("cursor at the sequence end changed to %d", got)
	}
}
