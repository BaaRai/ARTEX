package gitpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Env is the override set for the worker container. hooksPath points at an
// empty directory on that image's read-only root. GIT_CONFIG_GLOBAL and
// GIT_CONFIG_NOSYSTEM keep $HOME/.gitconfig and /etc/gitconfig from running.
func Env() []string { return gitEnv(NoHooksDir, NullConfig) }

// EnvFingerprint identifies the exact override set Env installs in a worker.
// Sandboxes record it so a runner whose Env changed replaces a stale worker
// instead of reusing one that lacks the current Git protections.
func EnvFingerprint() string {
	h := sha256.New()
	for _, kv := range Env() {
		h.Write([]byte(kv))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// EnvHost is Env with a host-side empty hooks directory. The worker image path
// is not created on the panel, so EnvHost creates one private directory per
// process. If that fails, core.hooksPath points at a non-directory and no hook
// can run.
func EnvHost() []string {
	hostHooks.once.Do(func() {
		dir, err := os.MkdirTemp("", "artex-no-hooks-")
		if err != nil {
			hostHooks.path = os.DevNull
			return
		}
		hostHooks.path = dir
	})
	return gitEnv(hostHooks.path, os.DevNull)
}

var hostHooks struct {
	once sync.Once
	path string
}

func gitEnv(hooksPath, globalConfig string) []string {
	pairs := safeOverrides(hooksPath)
	out := make([]string, 0, 3+2*len(pairs))
	out = append(out,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+globalConfig,
		"GIT_CONFIG_COUNT="+strconv.Itoa(len(pairs)),
	)
	for i, p := range pairs {
		n := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+n+"="+p[0], "GIT_CONFIG_VALUE_"+n+"="+p[1])
	}
	return out
}

const gitConfigParametersEnv = "GIT_CONFIG_PARAMETERS"

// ScrubEnv keeps only policy-allowed config parameters inherited from a parent
// Git process. Other config and helper overrides are removed. GIT_DIR is kept
// so the selected repository can be neutralized before Git opens it.
func ScrubEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(key, gitConfigParametersEnv) {
			if filtered := scrubConfigParameters(value); filtered != "" {
				out = append(out, key+"="+filtered)
			}
		} else if !hostileGitEnv(key) {
			out = append(out, kv)
		}
	}
	return out
}

// scrubConfigParameters understands both Git's current 'key'='value' encoding
// and the older 'key=value' form. Keep the original spelling of allowed entries
// so quoting, multivalued keys, and implicit booleans reach the child intact.
func scrubConfigParameters(parameters string) string {
	const whitespace = " \t\r\n\v\f"
	var kept []string
	parameters = strings.TrimLeft(parameters, whitespace)
	for parameters != "" {
		key, tail, ok := cutGitConfigQuote(parameters)
		if !ok {
			return ""
		}
		var value string
		if afterEquals, hasEquals := strings.CutPrefix(tail, "="); hasEquals {
			tail = afterEquals
			if strings.HasPrefix(tail, "'") {
				value, tail, ok = cutGitConfigQuote(tail)
				if !ok {
					return ""
				}
			}
		} else {
			key, value, _ = strings.Cut(key, "=")
		}
		if key == "" || (tail != "" && !strings.ContainsRune(whitespace, rune(tail[0]))) {
			return ""
		}
		if !hostileDotted(strings.ToLower(key), value) {
			kept = append(kept, parameters[:len(parameters)-len(tail)])
		}
		parameters = strings.TrimLeft(tail, whitespace)
	}
	return strings.Join(kept, " ")
}

// cutGitConfigQuote reads one Git single-quoted field. Git quotes apostrophes
// and exclamation marks by closing the quote, escaping the byte, and reopening.
func cutGitConfigQuote(input string) (string, string, bool) {
	inside, ok := strings.CutPrefix(input, "'")
	if !ok {
		return "", "", false
	}
	var value strings.Builder
	for {
		piece, tail, closed := strings.Cut(inside, "'")
		if !closed {
			return "", "", false
		}
		value.WriteString(piece)
		if !strings.HasPrefix(tail, "\\") {
			return value.String(), tail, true
		}
		if len(tail) < 3 || (tail[1] != '\'' && tail[1] != '!') || tail[2] != '\'' {
			return "", "", false
		}
		value.WriteByte(tail[1])
		inside = tail[3:]
	}
}
