package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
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
			b.Content = make([]llm.ContentBlock, len(b.Content))
			for i, child := range b.Content {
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
	return secrets.scrub(text)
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
	return func(yield func(llm.StreamEvent, error) bool) {
		type pendingInput struct {
			id, name string
			buf      strings.Builder
		}
		pending := map[int]*pendingInput{}
		flush := func(index int) bool {
			pendingCall := pending[index]
			if pendingCall == nil {
				return true
			}
			delete(pending, index)
			input := redact.ToolInput(pendingCall.name, []byte(pendingCall.buf.String()))
			input = []byte(scrubTranscriptText(string(input), p.secrets))
			return yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(input)}, nil)
		}
		for ev, err := range p.inner.Stream(ctx, req) {
			switch ev.Type {
			case llm.SETextDelta, llm.SEThinkingDelta:
				ev.Text = scrubTranscriptText(ev.Text, p.secrets)
			case llm.SEToolUseStart:
				pending[ev.ToolIndex] = &pendingInput{id: ev.ToolID, name: ev.ToolName}
			case llm.SEToolInputJSON:
				if p := pending[ev.ToolIndex]; p != nil {
					p.buf.WriteString(ev.Text)
					continue
				}
			default:
				if err != nil || ev.Type != llm.SEToolUseSignature {
					for i := range pending {
						if !flush(i) {
							return
						}
					}
				}
			}
			if !yield(ev, err) {
				return
			}
		}
		for i := range pending {
			if !flush(i) {
				return
			}
		}
	}
}

func (p *secretModelProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, stop, usage, err := p.inner.Complete(ctx, req)
	return redactTranscriptMessage(m, p.secrets), stop, usage, err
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
