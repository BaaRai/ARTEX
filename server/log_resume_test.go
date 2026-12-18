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
