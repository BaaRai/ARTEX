package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBlockedReasonFromError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"egress scope", errors.New(`egress denied: domain "www.onm.nat.tn" is not in task scope (approve target in Task Scope)`), db.IntentBlockedEgressScope},
		{"connect tunnel", errors.New("curl: (56) CONNECT tunnel failed, response 403"), db.IntentBlockedEgressScope},
		{"connect tunnel 407", errors.New("curl: (56) CONNECT tunnel failed, response 407"), db.IntentBlockedEgressScope},
		{"connect tunnel 500", errors.New("curl: (56) CONNECT tunnel failed, response 500"), "worker_error: curl: (56) CONNECT tunnel failed, response 500"},
		{"short invalid utf8 repaired", errors.New("\xff bad gateway"), "worker_error: \uFFFD bad gateway"},
		{"generic keeps the first line", errors.New("model error: context length exceeded\nstack line\nanother line"), "worker_error: model error: context length exceeded"},
		{"long line is capped", errors.New(strings.Repeat("x", 400)), "worker_error: " + strings.Repeat("x", 160)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := blockedReasonFromError(tt.err); got != tt.want {
				t.Fatalf("blockedReasonFromError(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}
