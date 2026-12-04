package server

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
)

// mcpView is the inventory shape of GET /api/mcp. The env column holds request headers (API keys,
// bearer tokens) for http and sse and process credentials for stdio, so its values are write-only:
// the browser gets the key names (env_keys) and never a value.
type mcpView struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Transport      string          `json:"transport"`
	Command        string          `json:"command,omitempty"`
	Args           json.RawMessage `json:"args"`
	EnvKeys        []string        `json:"env_keys"`
	URL            string          `json:"url,omitempty"`
	Enabled        bool            `json:"enabled"`
	Insecure       bool            `json:"insecure"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	LastConnectAt  *time.Time      `json:"last_connect_at,omitempty"`
	LastConnectOK  *bool           `json:"last_connect_ok,omitempty"`
	LastConnectErr *string         `json:"last_connect_err,omitempty"`
	Tools          []string        `json:"tools,omitempty"`
}

func newMCPView(m *db.MCPServer) mcpView {
	keys := []string{}
	var env map[string]json.RawMessage
	if len(m.Env) > 0 {
		_ = json.Unmarshal(m.Env, &env)
	}
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return mcpView{
		ID: m.ID, Name: m.Name, Transport: m.Transport, Command: m.Command, Args: m.Args, EnvKeys: keys,
		URL: m.URL, Enabled: m.Enabled, Insecure: m.Insecure, TimeoutSeconds: m.TimeoutSeconds,
		LastConnectAt: m.LastConnectAt, LastConnectOK: m.LastConnectOK, LastConnectErr: m.LastConnectErr, Tools: m.Tools,
	}
}

// resolveMCPEnv turns the env of a save request into the env to store, given the stored row
// (nil for a new row). The rules are explicit:
//
//   - env omitted or null: keep every stored value (an enable/disable toggle or any unrelated edit
//     never has to resend a secret); a new row gets an empty env.
//   - env an object: it is the complete key set afterwards. A string value replaces (or sets) that
//     key, a null value keeps the stored value of that key, and a key left out is removed.
//
// Errors name the key, never a value.
func resolveMCPEnv(requested json.RawMessage, stored *db.MCPServer) (json.RawMessage, error) {
	var old map[string]json.RawMessage
	if stored != nil && len(stored.Env) > 0 {
		_ = json.Unmarshal(stored.Env, &old)
	}
	if t := strings.TrimSpace(string(requested)); t == "" || t == "null" {
		if stored == nil {
			return json.RawMessage("{}"), nil
		}
		if old == nil {
			old = map[string]json.RawMessage{}
		}
		return json.Marshal(old)
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(requested, &req); err != nil {
		return nil, fmt.Errorf("env must be an object")
	}
	out := make(map[string]json.RawMessage, len(req))
	for k, v := range req {
		switch t := strings.TrimSpace(string(v)); {
		case t == "null":
			kept, ok := old[k]
			if !ok {
				return nil, fmt.Errorf("env %q: no stored value to keep", k)
			}
			out[k] = kept
		case strings.HasPrefix(t, `"`):
			out[k] = v
		default:
			return nil, fmt.Errorf("env %q: value must be a string, or null to keep the stored value", k)
		}
	}
	return json.Marshal(out)
}
