package agent

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// credentialCaptureRedactor keeps known credential values out of activity and
// approval-context projections without changing the original execution events.
type credentialCaptureRedactor struct {
	secrets  map[string]struct{}
	replacer *strings.Replacer
}

func credentialTool(name string) bool {
	return name == "save_task_credential" || name == "list_task_credentials"
}

func credentialToolName(name string, input []byte) string {
	if inner, _, ok := intercept.UnwrapExtraTool(name, input); ok {
		return inner
	}
	return name
}

func (r *credentialCaptureRedactor) remember(value string) {
	if value == "" {
		return
	}
	if r.secrets == nil {
		r.secrets = make(map[string]struct{})
	}
	if _, known := r.secrets[value]; known {
		return
	}
	r.secrets[value] = struct{}{}
	encoded, _ := json.Marshal(value)
	if len(encoded) >= 2 {
		r.secrets[string(encoded[1:len(encoded)-1])] = struct{}{}
	}
	values := make([]string, 0, len(r.secrets))
	for secret := range r.secrets {
		values = append(values, secret)
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	pairs := make([]string, 0, 2*len(values))
	for _, secret := range values {
		pairs = append(pairs, secret, "[redacted]")
	}
	r.replacer = strings.NewReplacer(pairs...)
}

func (r *credentialCaptureRedactor) text(value string) string {
	if r.replacer == nil {
		return value
	}
	return r.replacer.Replace(value)
}

func credentialSecretField(key string) bool {
	return strings.EqualFold(key, "password") || strings.EqualFold(key, "target_secret")
}

func (r *credentialCaptureRedactor) collect(value any) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if credentialSecretField(key) {
				if secret, ok := child.(string); ok {
					r.remember(secret)
				}
			}
			r.collect(child)
		}
	case []any:
		for _, child := range v {
			r.collect(child)
		}
	}
}

func (r *credentialCaptureRedactor) scrub(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if credentialSecretField(key) && child != "" && child != nil {
				v[key] = "[redacted]"
			} else {
				v[key] = r.scrub(child)
			}
		}
	case []any:
		for i, child := range v {
			v[i] = r.scrub(child)
		}
	case string:
		return r.text(v)
	}
	return value
}

func (r *credentialCaptureRedactor) payload(name, raw string) string {
	if !credentialTool(name) {
		return r.text(raw)
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if !json.Valid([]byte(raw)) || decoder.Decode(&value) != nil {
		return "[credential detail redacted]"
	}
	if _, ok := value.(map[string]any); !ok {
		return "[credential detail redacted]"
	}
	r.collect(value)
	masked, err := json.Marshal(r.scrub(value))
	if err != nil {
		return "[credential detail redacted]"
	}
	return string(masked)
}

// approvalEntries also protects prior credential exchanges when a session is
// resumed. Pair tool results by the original tool-use id.
func (r *credentialCaptureRedactor) approvalEntries(entries []db.InterceptContextEntry) []db.InterceptContextEntry {
	calls := make(map[string]string)
	for i := range entries {
		e := &entries[i]
		switch e.Kind {
		case "tool_use":
			name := credentialToolName(e.Tool, []byte(e.Text))
			calls[e.ToolUseID] = name
			e.Text = r.payload(name, e.Text)
		case "tool_result":
			e.Text = r.payload(calls[e.ToolUseID], e.Text)
		}
	}
	for i := range entries {
		entries[i].Text = r.text(entries[i].Text)
	}
	return entries
}
