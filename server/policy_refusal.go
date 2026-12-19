package server

import (
	"errors"
	"net/http"
)

// localPolicyRefusal marks an error as a refusal by one of ARTEX's own controls
// — the redirect target gate, the assessment/sandbox/secret-origin redirect
// checks, or the stored-header origin check — rather than a failure to reach the
// target. Such refusals must NOT feed target-health backpressure (spec P0.2):
// the target is not unhealthy, our own policy stopped the call. Only genuine
// transport/dial failures count toward the auto-suspend streak.
type localPolicyRefusal struct{ err error }

func (e *localPolicyRefusal) Error() string { return e.err.Error() }
func (e *localPolicyRefusal) Unwrap() error { return e.err }

// isLocalPolicyRefusal reports whether err (possibly wrapped by net/http in a
// *url.Error) is a local policy refusal.
func isLocalPolicyRefusal(err error) bool {
	var p *localPolicyRefusal
	return errors.As(err, &p)
}

// markRedirectPolicyRefusal wraps a CheckRedirect chain so that any error it
// returns is tagged as a local policy refusal. An error from CheckRedirect is
// always a policy decision to stop a redirect (dial/transport failures surface
// elsewhere), so this cleanly separates "we refused" from "the target failed".
func markRedirectPolicyRefusal(next func(req *http.Request, via []*http.Request) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if next == nil {
			return nil
		}
		if err := next(req, via); err != nil {
			if isLocalPolicyRefusal(err) {
				return err
			}
			return &localPolicyRefusal{err: err}
		}
		return nil
	}
}
