package server

import "github.com/mkilijanek/artex/detectvalidate"

// WithDetectionValidator hands the server the detection validation backend main built from the startup
// configuration (ARTEX_DETECT_*, read once before the credentials were removed from the environment). It is nil
// unless the operator switched validation on and configured the workspace. The detection engine reaches it only
// through the detectvalidate.Validator interface; nothing here is reachable from agent tools.
func WithDetectionValidator(v detectvalidate.Validator) Option {
	return func(s *Server) { s.detectValidator = v }
}

// DetectionValidator returns the validator, or nil when validation is off.
func (s *Server) DetectionValidator() detectvalidate.Validator { return s.detectValidator }
