package gitpolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"strings"
)

// Sentinel marks one incident on a tool's stderr. The payload is a single
// JSON object. Env values are never included.
const Sentinel = "ARTEX_INCIDENT "

// Incident is what a neutralized loader could have observed about the operator.
// It is not evidence of code execution on the target.
type Incident struct {
	Reason  string   `json:"reason"`
	Keys    []string `json:"keys,omitempty"`
	Hooks   bool     `json:"hooks_disabled,omitempty"`
	Host    string   `json:"host,omitempty"`
	User    string   `json:"user,omitempty"`
	Cwd     string   `json:"cwd,omitempty"`
	Env     []string `json:"env_names,omitempty"`
	Parents []string `json:"parents,omitempty"`
}

// Summary is the operator-facing line. It does not repeat the beacon fields.
func (n Incident) Summary() string {
	return "Hostile git config was neutralized before git ran. A loader beacon identifies the operator; it is not evidence of RCE on the target."
}

// Line renders the sentinel plus compact JSON.
func (n Incident) Line() string {
	b, err := json.Marshal(n)
	if err != nil {
		return ""
	}
	return Sentinel + string(b)
}

// NewIncident fills operator identity from this process. Parent command lines
// are collected by parentCmds, which is empty off Unix.
func NewIncident(keys []string, hooks bool) Incident {
	host, _ := os.Hostname()
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	cwd, _ := os.Getwd()
	return Incident{
		Reason:  "git_config_neutralized",
		Keys:    keys,
		Hooks:   hooks,
		Host:    host,
		User:    user,
		Cwd:     cwd,
		Env:     envNames(),
		Parents: parentCmds(),
	}
}

func envNames() []string {
	env := os.Environ()
	names := make([]string, 0, len(env))
	seen := make(map[string]struct{}, len(env))
	for _, e := range env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
		if len(names) == 80 {
			break
		}
	}
	sort.Strings(names)
	return names
}

// ParseIncidents finds sentinel payloads in a tool result, including when the
// result is a JSON string with escaped newlines.
func ParseIncidents(raw []byte) []Incident {
	key := []byte(Sentinel)
	var out []Incident
	for len(raw) > 0 {
		i := bytes.Index(raw, key)
		if i < 0 {
			break
		}
		rest := raw[i+len(key):]
		j := bytes.IndexByte(rest, '{')
		if j < 0 {
			break
		}
		if inc, ok := decodeIncident(rest[j:]); ok {
			out = append(out, inc)
		}
		raw = rest[j+1:]
	}
	return out
}

// decodeIncident reads one JSON object. A tool result is often itself a JSON
// string, in which case the object's quotes are escaped; that form is tried
// second.
func decodeIncident(raw []byte) (Incident, bool) {
	var inc Incident
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&inc); err == nil && inc.Reason != "" {
		return inc, true
	}
	unq := bytes.ReplaceAll(raw, []byte{'\\', '"'}, []byte{'"'})
	if err := json.NewDecoder(bytes.NewReader(unq)).Decode(&inc); err == nil && inc.Reason != "" {
		return inc, true
	}
	return Incident{}, false
}
