package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/norma/transcript"
)

// runSecrets collects credential values observed during one run so activity,
// audit and transcript text can mask them even when the model echoes them
// outside a structured password field.
type runSecrets struct {
	mu   sync.Mutex
	set  map[string]struct{}
	list []string
}

type runSecretsKey struct{}

func withRunSecrets(ctx context.Context) (context.Context, *runSecrets) {
	r := &runSecrets{set: map[string]struct{}{}}
	if parent := runSecretsFrom(ctx); parent != nil {
		for _, s := range parent.all() {
			r.add(s)
		}
	}
	return context.WithValue(ctx, runSecretsKey{}, r), r
}

func ensureRunSecrets(ctx context.Context) (context.Context, *runSecrets) {
	if r := runSecretsFrom(ctx); r != nil {
		return ctx, r
	}
	return withRunSecrets(ctx)
}

func runSecretsFrom(ctx context.Context) *runSecrets {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(runSecretsKey{}).(*runSecrets)
	return r
}

func (r *runSecrets) add(s string) {
	if r == nil {
		return
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.set[s]; ok {
		return
	}
	r.set[s] = struct{}{}
	r.list = append(r.list, s)
}

func (r *runSecrets) addFromJSON(raw []byte) {
	if r == nil || len(raw) == 0 {
		return
	}
	for _, s := range redact.ExtractJSONPasswords(string(raw)) {
		r.add(s)
	}
}

func (r *runSecrets) all() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.list...)
}

func (r *runSecrets) scrub(text string) string {
	if r == nil || text == "" {
		return text
	}
	r.mu.Lock()
	secrets := append([]string(nil), r.list...)
	r.mu.Unlock()
	text = redact.ReplaceAll(text, secrets)
	return redact.ReplaceAll(text, jsonEscapedSecrets(secrets))
}

// taskCredentialSecretsLoader is installed by the ToolSet-aware entry points
// (mainagent, chat, worker, planner) so capture can preload stored passwords
// before the first tool call.
type taskCredentialSecretsKey struct{}

func withTaskCredentialSecretsLoader(ctx context.Context, fn func(context.Context) []string) context.Context {
	if fn == nil {
		return ctx
	}
	prev, _ := ctx.Value(taskCredentialSecretsKey{}).(func(context.Context) []string)
	if prev == nil {
		return context.WithValue(ctx, taskCredentialSecretsKey{}, fn)
	}
	// Preserve any loader already installed by a parent context (for example a
	// triggered conversation turn's source-task credentials) instead of
	// replacing it with a local loader that may return nothing.
	combined := func(c context.Context) []string {
		out := append([]string(nil), prev(c)...)
		return append(out, fn(c)...)
	}
	return context.WithValue(ctx, taskCredentialSecretsKey{}, combined)
}

func withTaskCredentialSecretsFor(ctx context.Context) context.Context {
	ctx, r := ensureRunSecrets(ctx)
	fn, _ := ctx.Value(taskCredentialSecretsKey{}).(func(context.Context) []string)
	if fn != nil {
		for _, s := range fn(ctx) {
			r.add(s)
		}
	}
	return ctx
}

// WithTaskCredentialSecretsIDs preloads stored passwords for several task IDs
// (triggered chat turns can merge events from more than one source task).
func WithTaskCredentialSecretsIDs(ctx context.Context, db *db.DB, taskIDs []int64) context.Context {
	return withTaskCredentialSecretsLoader(ctx, func(c context.Context) []string {
		if db == nil {
			return nil
		}
		var out []string
		seen := map[string]bool{}
		for _, id := range taskIDs {
			if id <= 0 {
				continue
			}
			list, err := db.TaskCredentialsContext(c, id)
			if err != nil {
				continue
			}
			for _, cred := range list {
				if cred.Password != "" && !seen[cred.Password] {
					seen[cred.Password] = true
					out = append(out, cred.Password)
				}
			}
		}
		return out
	})
}

// WithTaskCredentialSecrets preloads a task's stored passwords into the run's
// scrubber so a model echoing a stored credential in prose or a trace is
// masked too.
func WithTaskCredentialSecrets(ctx context.Context, ts *db.ExplorationStore, taskID int64) context.Context {
	return withTaskCredentialSecretsLoader(ctx, func(c context.Context) []string {
		if ts == nil || taskID <= 0 {
			return nil
		}
		list, err := ts.TaskCredentialsContext(c, taskID)
		if err != nil {
			return nil
		}
		out := make([]string, 0, len(list))
		for _, cred := range list {
			if cred.Password != "" {
				out = append(out, cred.Password)
			}
		}
		return out
	})
}

// scrubTranscriptSecrets rewrites persisted JSONL transcript files for the
// session, masking known secrets and credential-shaped JSON fields. It is a
// post-run safety net: activity/audit redaction happens at capture time.
func scrubTranscriptSecrets(store *transcript.Store, sessionID string, secrets []string) {
	if store == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	mainPath := store.MainPath(sessionID)
	paths := []string{mainPath}
	sidechainDir := filepath.Join(filepath.Dir(mainPath), sessionID, "subagents")
	if entries, err := os.ReadDir(sidechainDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".jsonl") {
				paths = append(paths, filepath.Join(sidechainDir, entry.Name()))
			}
		}
	}
	for _, path := range paths {
		scrubTranscriptFile(path, secrets)
	}
}

func scrubTranscriptFile(path string, secrets []string) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return
	}
	lines := strings.Split(string(raw), "\n")
	changed := false
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		clean, ok := scrubTranscriptLine(line, secrets)
		if ok && clean != line {
			lines[i] = clean
			changed = true
		}
	}
	if !changed {
		return
	}
	tmp := path + ".redact"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// scrubTranscriptLine scrubs only JSON string values in one transcript record,
// keeping object keys and numeric counters byte-faithful so the persisted JSONL
// remains parseable by Norma. A line that is not a JSON value is left as is.
func scrubTranscriptLine(line string, secrets []string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return line, false
	}
	changed := false
	var walk func(any, bool) any
	walk = func(v any, force bool) any {
		switch x := v.(type) {
		case string:
			if force {
				if x == "" || x == redact.Marker {
					return x
				}
				changed = true
				return redact.Marker
			}
			clean := redact.JSONSecretFields(x)
			clean = redact.ReplaceAll(clean, secrets)
			clean = redact.ReplaceAll(clean, jsonEscapedSecrets(secrets))
			if clean != x {
				changed = true
			}
			return clean
		case []any:
			for i := range x {
				x[i] = walk(x[i], force)
			}
			return x
		case map[string]any:
			for k, val := range x {
				// Keys are structural: never rewrite them even if a secret
				// happens to match part of a key name. Values under a
				// credential field name are masked even when no secret value
				// was observed earlier in the run.
				x[k] = walk(val, force || redact.SensitiveKey(k))
			}
			return x
		default:
			return v
		}
	}
	cleaned := walk(value, false)
	if !changed {
		return line, false
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cleaned); err != nil {
		return line, false
	}
	return strings.TrimSuffix(b.String(), "\n"), true
}

func jsonEscapedSecrets(secrets []string) []string {
	out := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s == "" {
			continue
		}
		b, err := json.Marshal(s)
		if err == nil && len(b) > 2 {
			out = append(out, string(b[1:len(b)-1]))
		}
	}
	return out
}
