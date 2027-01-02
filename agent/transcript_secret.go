package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// secretTranscriptRecorder is Norma's transcript writer plus its error state.
// It is intentionally not an interface expected by Norma: the wrappers are
// installed directly where Norma accepts *transcript.Writer or harness.Recorder.
type secretTranscriptRecorder interface {
	RecordMessage(llm.Message, llm.Usage)
	RecordBoundary(llm.BoundaryMeta)
	Err() error
}

// secretTranscriptWriter wraps an actual writer so messages are redacted in
// their typed form before their initial JSONL write.
type secretTranscriptWriter struct {
	inner   secretTranscriptRecorder
	secrets *runSecrets
}

func (w *secretTranscriptWriter) RecordMessage(m llm.Message, usage llm.Usage) {
	if w == nil || w.inner == nil {
		return
	}
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse {
			w.secrets.addFromJSON(b.Input)
		} else if b.Type == llm.BlockToolResult {
			w.secrets.addFromJSON([]byte(blocksText(b.Content)))
		}
	}
	w.inner.RecordMessage(redactTranscriptMessage(m, w.secrets), usage)
}

func (w *secretTranscriptWriter) RecordBoundary(meta llm.BoundaryMeta) {
	if w == nil || w.inner == nil {
		return
	}
	w.inner.RecordBoundary(meta)
}

func (w *secretTranscriptWriter) Err() error {
	if w == nil || w.inner == nil {
		return nil
	}
	return w.inner.Err()
}

// secretTranscriptStore returns writers that use the pre-write scrubber while
// retaining Norma's own Store for path resolution and transcript loading.
type secretTranscriptStore struct {
	*transcript.Store
	secrets *runSecrets
}

func (s *secretTranscriptStore) writer(w secretTranscriptRecorder) secretTranscriptRecorder {
	if w == nil {
		return nil
	}
	return &secretTranscriptWriter{inner: w, secrets: s.secrets}
}

// redactTranscriptMessage redacts only model/content fields. Role, block type,
// IDs, names, signatures, opaque data, boundary metadata and other structural
// discriminators are copied verbatim.
func redactTranscriptMessage(m llm.Message, secrets *runSecrets) llm.Message {
	if m.Content == nil {
		return m
	}
	out := m
	out.Content = make([]llm.ContentBlock, len(m.Content))
	for i, block := range m.Content {
		out.Content[i] = redactTranscriptBlock(block, secrets)
	}
	return out
}

func redactTranscriptBlock(b llm.ContentBlock, secrets *runSecrets) llm.ContentBlock {
	switch b.Type {
	case llm.BlockText:
		b.Text = scrubTranscriptText(b.Text, secrets)
	case llm.BlockThinking:
		b.Thinking = scrubTranscriptText(b.Thinking, secrets)
	case llm.BlockToolUse:
		b.Input = json.RawMessage(redact.ToolInput(b.Name, b.Input))
		b.Input = json.RawMessage(scrubTranscriptText(string(b.Input), secrets))
	case llm.BlockToolResult:
		if b.Content != nil {
			children := b.Content
			b.Content = make([]llm.ContentBlock, len(children))
			for i, child := range children {
				b.Content[i] = redactTranscriptBlock(child, secrets)
			}
		}
	case llm.BlockCompactBoundary:
		// Boundary metadata is structural (including nested skill names).
	default:
		// Redacted-thinking data and any unknown future structural block are
		// opaque and must survive verbatim.
	}
	return b
}

func scrubTranscriptText(text string, secrets *runSecrets) string {
	text = redact.JSONSecretFields(text)
	if secrets == nil {
		return text
	}
	return scrubTranscriptJSONStrings(text, secrets)
}

// scrubTranscriptJSONStrings scrubs decoded JSON string values while leaving
// object keys and numeric values untouched. Non-JSON text falls back to raw
// replacement.
func scrubTranscriptJSONStrings(text string, secrets *runSecrets) string {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return secrets.scrub(text)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return secrets.scrub(text)
	}
	changed := false
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			scrubbed := secrets.scrub(x)
			if scrubbed != x {
				changed = true
			}
			return scrubbed
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
			return x
		case map[string]any:
			for k, val := range x {
				x[k] = walk(val)
			}
			return x
		default:
			return v
		}
	}
	cleaned := walk(value)
	if !changed {
		return text
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cleaned); err != nil {
		return secrets.scrub(text)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// secretModelProvider observes assistant messages and returns redacted content
// to the Norma session before its initial transcript write. Only content fields
// change; structural discriminators and provider signatures remain intact.
type secretModelProvider struct {
	inner interface {
		Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
		Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
	}
	secrets *runSecrets
}

func (p *secretModelProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.inner.Stream(ctx, req)
}

func (p *secretModelProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, stop, usage, err := p.inner.Complete(ctx, req)
	return redactTranscriptMessage(m, p.secrets), stop, usage, err
}

// secretTranscriptTool wraps every tool whose result may be persisted. It
// redacts sensitive content at the result boundary, before Norma constructs the
// tool_result message and writes it to the transcript.
type secretTranscriptTool struct {
	inner   actool.CoreTool
	secrets *runSecrets
}

func (t *secretTranscriptTool) Name() string                       { return t.inner.Name() }
func (t *secretTranscriptTool) Description() string                { return t.inner.Description() }
func (t *secretTranscriptTool) Prompt() string                     { return t.inner.Prompt() }
func (t *secretTranscriptTool) InputSchema() map[string]any        { return t.inner.InputSchema() }
func (t *secretTranscriptTool) IsReadOnly(in json.RawMessage) bool { return t.inner.IsReadOnly(in) }
func (t *secretTranscriptTool) IsConcurrencySafe(in json.RawMessage) bool {
	return t.inner.IsConcurrencySafe(in)
}
func (t *secretTranscriptTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return t.inner.CheckPermissions(ctx, in, pc)
}
func (t *secretTranscriptTool) AcceptsRawInput() bool {
	if x, ok := t.inner.(interface{ AcceptsRawInput() bool }); ok {
		return x.AcceptsRawInput()
	}
	return false
}
func (t *secretTranscriptTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.inner.Call(ctx, in, tc)
	if t.secrets == nil {
		return res, err
	}
	t.secrets.addFromJSON([]byte(blocksText(res.Content)))
	for i := range res.Content {
		res.Content[i] = redactTranscriptBlock(res.Content[i], t.secrets)
	}
	for i := range res.Extra {
		res.Extra[i] = redactTranscriptMessage(res.Extra[i], t.secrets)
	}
	return res, err
}

// secretTranscriptHooks redacts tool results before the harness records them,
// while leaving the model-facing tool call and its real arguments untouched.
type secretTranscriptHooks struct {
	inner   harness.HookRunner
	secrets *runSecrets
}

func (h *secretTranscriptHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner == nil {
		return false, "", nil
	}
	return h.inner.PreToolUse(ctx, name, input)
}

func (h *secretTranscriptHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner == nil {
		return
	}
	result = []byte(redact.ToolOutput(name, string(result)))
	if h.secrets != nil {
		h.secrets.addFromJSON(result)
		result = []byte(scrubTranscriptText(string(result), h.secrets))
	}
	h.inner.PostToolUse(ctx, name, input, result, isErr)
}

func (h *secretTranscriptHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner == nil {
		return false, nil, ""
	}
	return h.inner.Stop(ctx, messages)
}

// installSecretWriter verifies Norma's concrete writer is available. Actual
// redaction is done before the session records messages; this hook exists to
// fail closed if a future Norma changes the expected persistence shape.
func installSecretWriter(s *agentcore.Session, store *transcript.Store, secrets *runSecrets) error {
	if s == nil || store == nil {
		return nil
	}
	rv := reflect.ValueOf(s)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("redact Norma transcript: unexpected session representation")
	}
	field := rv.Elem().FieldByName("writer")
	if !field.IsValid() || field.Type() != reflect.TypeOf((*transcript.Writer)(nil)) {
		return fmt.Errorf("redact Norma transcript: Norma writer hook is unavailable")
	}
	return nil
}

// secretStoreKey is kept for context-based redaction wiring shared with the
// session helper.
type secretStoreKey struct{}

func withSecretTranscriptStore(ctx context.Context, store *transcript.Store, secrets *runSecrets) context.Context {
	if store == nil {
		return ctx
	}
	return context.WithValue(ctx, secretStoreKey{}, &secretTranscriptStore{Store: store, secrets: secrets})
}

func secretStoreFrom(ctx context.Context) *secretTranscriptStore {
	s, _ := ctx.Value(secretStoreKey{}).(*secretTranscriptStore)
	return s
}

// writeSecretTranscriptFile and renameSecretTranscriptFile are injectable
// filesystem operations used by migration/error-propagation tests.
var writeSecretTranscriptFile = os.WriteFile
var renameSecretTranscriptFile = os.Rename

// scrubTranscriptSecrets rewrites older persisted JSONL transcript files for
// the session, masking known secrets and credential-shaped JSON fields.
// New writes are already redacted. Rewrite and rename errors are returned so a
// silent failure cannot hide plaintext on disk.
func scrubTranscriptSecrets(store *transcript.Store, sessionID string, secrets []string) error {
	if store == nil || strings.TrimSpace(sessionID) == "" {
		return nil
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
		if err := scrubTranscriptFile(path, secrets); err != nil {
			return fmt.Errorf("scrub Norma transcript %s: %w", path, err)
		}
	}
	return nil
}

func scrubTranscriptFile(path string, secrets []string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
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
		return nil
	}
	tmp := path + ".redact"
	if err := writeSecretTranscriptFile(tmp, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return err
	}
	if err := renameSecretTranscriptFile(tmp, path); err != nil {
		return err
	}
	return nil
}

// scrubTranscriptLine scrubs only content fields in one transcript record,
// preserving structural discriminators (type, role, id, tool names, usage,
// signatures and boundary metadata), object keys and numeric counters.
func scrubTranscriptLine(line string, secrets []string) (string, bool) {
	var record transcript.Record
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		return line, false
	}
	if record.Message == nil {
		return line, false
	}
	rs := &runSecrets{set: map[string]struct{}{}, list: append([]string(nil), secrets...)}
	for _, s := range secrets {
		rs.set[s] = struct{}{}
	}
	clean := redactTranscriptMessage(*record.Message, rs)
	if messagesJSONEqual(record.Message, &clean) {
		return line, false
	}
	record.Message = &clean
	out, err := json.Marshal(record)
	if err != nil {
		return line, false
	}
	return string(out), true
}

func messagesJSONEqual(a, b *llm.Message) bool {
	if a == nil || b == nil {
		return a == b
	}
	ab, aerr := json.Marshal(a)
	bb, berr := json.Marshal(b)
	return aerr == nil && berr == nil && string(ab) == string(bb)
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
