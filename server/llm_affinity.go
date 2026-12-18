package server

import (
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
)

// Pointers preserve omitted versus explicit settings, including legacy clients
// that clear a custom header by sending the empty string.
type affinityInput struct {
	Header, HeaderMode, RecoveryMode, CacheKeyMode *string
}

func resolveAffinityInput(in affinityInput, stored *db.LLMProfile) (string, llmpolicy.Options, error) {
	var key string
	var opts llmpolicy.Options
	if stored != nil {
		key, opts = stored.SessionHeaderKey, stored.Options
	}
	if in.Header != nil {
		key = strings.TrimSpace(*in.Header)
		if in.HeaderMode == nil {
			opts.SessionHeaderMode = llmpolicy.Custom
			if key == "" {
				opts.SessionHeaderMode = llmpolicy.Off
			}
		}
	}
	if in.HeaderMode != nil {
		opts.SessionHeaderMode = *in.HeaderMode
	}
	if in.RecoveryMode != nil {
		opts.SessionRecoveryMode = *in.RecoveryMode
	}
	if in.CacheKeyMode != nil {
		opts.PromptCacheKeyMode = *in.CacheKeyMode
	}
	opts, err := opts.Normalize(key)
	return key, opts, err
}

// claudeOAuthAffinity is the affinity of a claude-oauth profile. The Claude CLI
// makes that provider's requests, so no session header or prompt cache key of
// ours can apply, and settings left from the profile's previous format (hidden
// in the form) must neither be stored nor fail a save or test.
func claudeOAuthAffinity() (string, llmpolicy.Options) {
	return "", llmpolicy.Options{SessionHeaderMode: llmpolicy.Off, SessionRecoveryMode: llmpolicy.Off, PromptCacheKeyMode: llmpolicy.Off}
}
