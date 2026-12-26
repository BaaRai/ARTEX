package sandbox

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

// Start phases. A sandbox that fails to come up used to report a bare
// "context deadline exceeded" with no hint which half of the lifecycle ran out
// of time, and the caller could not tell a slow image pull from a hung attach.
// Every start-path error now carries one of these.
const (
	PhaseCreate = "create"
	PhaseStart  = "start"
	PhaseAttach = "attach"
)

// ErrStartDeadline marks a start that used up its own deadline. It is
// deliberately not ErrDockerUnavailable: a host that is merely slow is not
// down, so a deadline must not be reported as an outage.
var ErrStartDeadline = errors.New("sandbox start deadline exceeded")

const (
	// EnvStartDeadline bounds one create/start/attach attempt. Unset keeps the
	// start unbounded, which is the behaviour of a runner that predates it.
	EnvStartDeadline = "ARTEX_SANDBOX_START_TIMEOUT"
	// EnvStartAttempts is the total number of attempts, so 2 retries once.
	EnvStartAttempts = "ARTEX_SANDBOX_START_ATTEMPTS"

	// DefaultStartAttempts is one attempt plus a single retry: a host that was
	// merely slow recovers, and a host that is not coming back fails fast
	// instead of burning the caller's whole budget on repeated waits.
	DefaultStartAttempts = 2
	// MaxStartAttempts caps the retries so a misconfiguration cannot turn a
	// failing start into an unbounded loop.
	MaxStartAttempts = 5
)

// StartTiming is the start budget of a backend.
//
// The deadline is per attempt, not for the whole spawn: an attempt that times
// out must not leave the retry with no time left at all.
type StartTiming struct {
	// Deadline bounds a single create/start/attach attempt. Zero disables the
	// deadline, which keeps the behaviour of a runner that never set one.
	Deadline time.Duration
	// Attempts is the total number of attempts, so 2 means one retry.
	Attempts int
}

// Normalize fills in the defaults an unset config falls back to.
func (t StartTiming) Normalize() StartTiming {
	if t.Attempts <= 0 {
		t.Attempts = 1
	}
	return t
}

// startError is a phase-tagged start failure. The cause stays wrapped so
// errors.Is still matches context.DeadlineExceeded and friends.
type startError struct {
	Phase   string
	Subject string // container name/id, or pod name
	Detail  string // image, namespace, ... (optional)
	Attempt int
	Err     error
}

func (e *startError) Error() string {
	detail := ""
	if e.Detail != "" {
		detail = " (" + e.Detail + ")"
	}
	attempt := ""
	if e.Attempt > 1 {
		attempt = fmt.Sprintf(" on attempt %d", e.Attempt)
	}
	return fmt.Sprintf("sandbox %s %s%s%s: %v", e.Phase, e.Subject, detail, attempt, e.Err)
}

func (e *startError) Unwrap() error { return e.Err }

// phaseError tags err with the lifecycle phase it failed in. A nil err stays nil.
func phaseError(phase, subject, detail string, attempt int, err error) error {
	if err == nil {
		return nil
	}
	return &startError{Phase: phase, Subject: subject, Detail: detail, Attempt: attempt, Err: err}
}

// retryStart runs do under timing, retrying up to timing.Attempts times, and
// tags every failure with its phase.
//
// retryable decides whether a failure is worth another attempt: a cancelled
// parent, a bad image name or a missing container must fail on the first
// attempt instead of repeating the same work.
func retryStart(ctx context.Context, timing StartTiming, phase, subject, detail string,
	do func(context.Context) error, retryable func(error) bool) error {

	timing = timing.Normalize()

	// A parent that is already done must not start anything, and must not be
	// retried: the caller gave up on this task.
	if err := ctx.Err(); err != nil {
		return phaseError(phase, subject, detail, 1, err)
	}

	var last error
	for attempt := 1; attempt <= timing.Attempts; attempt++ {
		actx := ctx
		cancel := context.CancelFunc(func() {})
		if timing.Deadline > 0 {
			actx, cancel = context.WithTimeout(ctx, timing.Deadline)
		}
		err := do(actx)
		expired := timing.Deadline > 0 && errors.Is(actx.Err(), context.DeadlineExceeded)
		cancel()

		if err == nil {
			return nil
		}

		// The parent lost interest: report its error, never a deadline of ours.
		if perr := ctx.Err(); perr != nil {
			return phaseError(phase, subject, detail, attempt, perr)
		}

		// An expired attempt is retryable by definition: the deadline is ours,
		// so the work that ran out of it says nothing about the work itself.
		// The parent-cancelled case was already handled above.
		canRetry := expired || retryable(err)
		if expired {
			last = fmt.Errorf("%w after %s: %w", ErrStartDeadline, timing.Deadline, err)
		} else {
			last = err
		}

		if attempt >= timing.Attempts || !canRetry {
			return phaseError(phase, subject, detail, attempt, last)
		}
		log.Printf("[runner] %s %s%s failed (attempt %d/%d), retrying: %v",
			phase, subject, detailSuffix(detail), attempt, timing.Attempts, last)
	}
	return phaseError(phase, subject, detail, timing.Attempts, last)
}

func detailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}
