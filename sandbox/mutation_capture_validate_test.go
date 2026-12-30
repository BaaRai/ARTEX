package sandbox

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// TestValidateExecRequestMutationCapNeedsCapture checks that an enabled mutation
// cap is refused when capture is absent. The cap sees request verbs inside TLS
// only through the recording proxy, which runs only with capture; without it the
// cap would miss HTTPS and enforce on plain HTTP alone, a silent half-cap.
func TestValidateExecRequestMutationCapNeedsCapture(t *testing.T) {
	base := func() *ExecRequest { return &ExecRequest{Argv: []string{"true"}} }

	// Enabled mutation cap, no capture: refused.
	r := base()
	r.MutationCap = &ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}
	if err := ValidateExecRequest(r); err == nil {
		t.Fatal("mutation cap without capture accepted, want a bad-request error")
	}

	// No mutation cap, no capture: fine (unchanged).
	if err := ValidateExecRequest(base()); err != nil {
		t.Fatalf("plain request rejected: %v", err)
	}

	// A rate cap without capture is still fine: it is enforced at the egress
	// proxy and does not need the recorder.
	rc := base()
	rc.RateCap = &ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	if err := ValidateExecRequest(rc); err != nil {
		t.Fatalf("rate cap without capture rejected: %v", err)
	}
}
