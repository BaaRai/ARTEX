package server

import (
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// taskRateCapInput is the create-request shape of the per-task rate cap. Rates
// are requests per second and MaxWaitSeconds is seconds; it converts to the
// domain ratecap.RateCap, which the task stores and the egress proxy enforces.
// An absent field is zero, which turns that bucket (or the wait) off.
type taskRateCapInput struct {
	RunRPS         float64 `json:"run_rps,omitempty"`
	RunBurst       float64 `json:"run_burst,omitempty"`
	HostRPS        float64 `json:"host_rps,omitempty"`
	HostBurst      float64 `json:"host_burst,omitempty"`
	ConnRPS        float64 `json:"conn_rps,omitempty"`
	ConnBurst      float64 `json:"conn_burst,omitempty"`
	MaxWaitSeconds float64 `json:"max_wait_seconds,omitempty"`
}

func (i *taskRateCapInput) toCap() *ratecap.RateCap {
	if i == nil {
		return nil
	}
	return &ratecap.RateCap{
		RunRPS:    i.RunRPS,
		RunBurst:  i.RunBurst,
		HostRPS:   i.HostRPS,
		HostBurst: i.HostBurst,
		ConnRPS:   i.ConnRPS,
		ConnBurst: i.ConnBurst,
		MaxWait:   secondsToDuration(i.MaxWaitSeconds),
	}
}

func rateCapInputFrom(c *ratecap.RateCap) *taskRateCapInput {
	if c == nil {
		return nil
	}
	return &taskRateCapInput{
		RunRPS:         c.RunRPS,
		RunBurst:       c.RunBurst,
		HostRPS:        c.HostRPS,
		HostBurst:      c.HostBurst,
		ConnRPS:        c.ConnRPS,
		ConnBurst:      c.ConnBurst,
		MaxWaitSeconds: c.MaxWait.Seconds(),
	}
}

// taskMutationCapInput is the create-request shape of the per-task mutation
// (loop) pause. WindowSeconds and PauseSeconds are seconds; Max is the number
// of state-changing requests to one endpoint in the window before the pause.
type taskMutationCapInput struct {
	WindowSeconds float64 `json:"window_seconds,omitempty"`
	Max           int     `json:"max,omitempty"`
	PauseSeconds  float64 `json:"pause_seconds,omitempty"`
}

func (i *taskMutationCapInput) toCap() *ratecap.MutationCap {
	if i == nil {
		return nil
	}
	return &ratecap.MutationCap{
		Window: secondsToDuration(i.WindowSeconds),
		Max:    i.Max,
		Pause:  secondsToDuration(i.PauseSeconds),
	}
}

func mutationCapInputFrom(c *ratecap.MutationCap) *taskMutationCapInput {
	if c == nil {
		return nil
	}
	return &taskMutationCapInput{
		WindowSeconds: c.Window.Seconds(),
		Max:           c.Max,
		PauseSeconds:  c.Pause.Seconds(),
	}
}

// secondsToDuration converts a seconds value to a Duration. A negative value is
// kept negative (not clamped to zero) so Validate rejects it rather than reading
// it as off.
func secondsToDuration(s float64) time.Duration {
	d := time.Duration(s * float64(time.Second))
	if d == 0 && s < 0 {
		// A negative input smaller than a nanosecond truncates to 0, which
		// validation would accept as a valid zero wait. Keep it negative, however
		// small, so a negative cap value is rejected rather than read as zero.
		return -1
	}
	return d
}
