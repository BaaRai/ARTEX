package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	shsyntax "mvdan.cc/sh/v3/syntax"
)

const (
	maxTrapFiles       = 256
	maxTrapFileSize    = 32 << 20
	maxShellInputBytes = 1 << 20
)

var (
	trapSHA256RE  = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)
	trapFileTokRE = regexp.MustCompile(`[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{1,8}`)
)

type artifactShellState struct {
	Pending []rune
	CWDs    []string
}

type artifactToolInput struct {
	raw       []byte
	Path      json.RawMessage `json:"path"`
	File      json.RawMessage `json:"file"`
	Filename  json.RawMessage `json:"filename"`
	FilePath  json.RawMessage `json:"file_path"`
	Command   string          `json:"command"`
	SessionID string          `json:"session_id"`
	Text      string          `json:"text"`
	Submit    bool            `json:"submit"`
	Keys      []string        `json:"keys"`
	Hex       []string        `json:"hex"`
	Paste     string          `json:"paste"`
}

type artifactPathResolver struct {
	root        string
	hostRoot    string
	virtualRoot string
	sandbox     bool
}

type artifactHashCollector struct {
	resolver   artifactPathResolver
	initialCWD string
	hashes     []string
	seenHash   map[string]bool
	seenPaths  map[string]bool
	paths      int
}

// TaskIDFromContext returns the task id attached by WithTaskContext.
func TaskIDFromContext(ctx context.Context) string {
	id, _ := taskInfoFromCtx(ctx)
	return id
}

// ArtifactTrapBlockMessage is the denial sibling workers see.
func ArtifactTrapBlockMessage(sha256 string) string {
	return "this SHA-256 is a recorded trap on this task (" + sha256 + "); sibling workers must not load it. Resume does not clear the trap."
}

// TrappedHash reports whether this call names or opens a digest this task trapped.
func (i *Interceptor) TrappedHash(ctx context.Context, tool string, input []byte) (string, error) {
	if i == nil || i.db == nil {
		return "", nil
	}
	id, err := strconv.ParseInt(TaskIDFromContext(ctx), 10, 64)
	if err != nil || id <= 0 {
		return "", nil
	}
	hasTrap, err := i.db.TaskHasAnyArtifactTrap(id)
	if err != nil {
		return "", err
	}
	if !hasTrap {
		collector := newArtifactHashCollector(artifactPathResolver{})
		for _, match := range trapSHA256RE.FindAllString(string(input), -1) {
			collector.addHash(match)
		}
		return i.db.MatchingArtifactTrap(id, collector.hashes)
	}
	hashes, err := i.artifactHashes(ctx, tool, input)
	if err != nil {
		return "", err
	}
	if len(hashes) == 0 {
		return "", nil
	}
	return i.db.MatchingArtifactTrap(id, hashes)
}

// RecordAppliedToolCall advances interactive-shell parsing only after the
// executor accepted the input. A rejected or denied shell_send must not look
// as though its bytes reached the terminal.
func (i *Interceptor) RecordAppliedToolCall(ctx context.Context, tool string, input []byte) {
	if i == nil {
		return
	}
	switch tool {
	case "shell_send":
		in := decodeArtifactToolInput(input)
		if strings.TrimSpace(in.SessionID) == "" {
			return
		}
		key := artifactShellKey(ctx, in.SessionID)
		if key == "" {
			return
		}
		i.artifactShellMu.Lock()
		defer i.artifactShellMu.Unlock()
		state := i.artifactShell[key]
		if len(state.CWDs) == 0 {
			state.CWDs = []string{artifactShellInitialCWD(ctx)}
		}
		collector := newArtifactHashCollector(shellArtifactResolver(ctx))
		_, next, err := advanceArtifactShell(ctx, state, in, collector)
		if err == nil {
			if i.artifactShell == nil {
				i.artifactShell = map[string]artifactShellState{}
			}
			i.artifactShell[key] = next
		}
	}
}

func (i *Interceptor) invalidateArtifactShell(ctx context.Context, input []byte) {
	if i == nil {
		return
	}
	in := decodeArtifactToolInput(input)
	key := artifactShellKey(ctx, in.SessionID)
	if key == "" {
		return
	}
	i.artifactShellMu.Lock()
	delete(i.artifactShell, key)
	delete(i.artifactShellUncertain, key)
	i.artifactShellMu.Unlock()
}

func (i *Interceptor) markArtifactShellUncertain(ctx context.Context, input []byte, reason string) {
	if i == nil {
		return
	}
	in := decodeArtifactToolInput(input)
	key := artifactShellKey(ctx, in.SessionID)
	if key == "" {
		return
	}
	i.artifactShellMu.Lock()
	if i.artifactShellUncertain == nil {
		i.artifactShellUncertain = map[string]string{}
	}
	delete(i.artifactShell, key)
	i.artifactShellUncertain[key] = reason
	i.artifactShellMu.Unlock()
}

// RecordToolResult binds a newly-created shell session to its returned id and
// records the working directory left by shell_open's initial command.
func (i *Interceptor) RecordToolResult(ctx context.Context, tool string, input []byte, result string, isError bool) {
	if i == nil {
		return
	}
	if isError {
		switch tool {
		case "shell_send":
			if !shellInputDefinitelyNotApplied(result) {
				i.markArtifactShellUncertain(ctx, input, result)
			}
		case "shell_close":
			i.markArtifactShellUncertain(ctx, input, result)
		}
		return
	}
	switch tool {
	case "shell_open":
		out, ok := decodeArtifactToolOutput(result)
		if !ok || strings.TrimSpace(out.SessionID) == "" {
			return
		}
		key := artifactShellKey(ctx, out.SessionID)
		if key == "" {
			return
		}
		in := decodeArtifactToolInput(input)
		collector := newArtifactHashCollector(shellArtifactResolver(ctx))
		cwds, err := analyzeShellCommand(in.Command, []string{artifactShellInitialCWD(ctx)}, collector.resolver, collector)
		if err != nil {
			return
		}
		i.artifactShellMu.Lock()
		if i.artifactShell == nil {
			i.artifactShell = map[string]artifactShellState{}
		}
		i.artifactShell[key] = artifactShellState{CWDs: cwds}
		delete(i.artifactShellUncertain, key)
		i.artifactShellMu.Unlock()
	case "shell_send":
		i.RecordAppliedToolCall(ctx, tool, input)
	case "shell_close":
		i.invalidateArtifactShell(ctx, input)
	}
}

func artifactShellKey(ctx context.Context, sessionID string) string {
	taskID, _ := taskInfoFromCtx(ctx)
	if taskID == "" || strings.TrimSpace(sessionID) == "" {
		return ""
	}
	return taskID + "\x00" + sessionID
}

func artifactShellInitialCWD(ctx context.Context) string {
	if workspace, ok := artifactWorkspaceFrom(ctx); ok {
		if workingDir := ReviewWorkingDir(ctx); workingDir != "" {
			if rel, err := filepath.Rel(workspace.hostRoot, workingDir); err == nil && pathInsideRoot(rel) {
				return filepath.ToSlash(rel)
			}
		}
	}
	return "."
}

func decodeArtifactToolOutput(result string) (struct {
	SessionID string `json:"session_id"`
}, bool) {
	var out struct {
		SessionID string `json:"session_id"`
	}
	raw := []byte(result)
	if err := json.Unmarshal(raw, &out); err == nil {
		return out, true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return out, false
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return out, false
	}
	return out, true
}

func shellInputDefinitelyNotApplied(result string) bool {
	var text string
	if err := json.Unmarshal([]byte(result), &text); err == nil {
		result = text
	}
	for _, prefix := range []string{
		"invalid shell_send arguments:",
		"invalid session_id:",
		"nothing to send",
		"invalid prompt_regex:",
		"unknown key:",
		"session has ended",
	} {
		if strings.HasPrefix(result, prefix) {
			return true
		}
	}
	return false
}

// ArtifactHashes collects SHA-256 hex from the tool input and from regular
// files the command names. TrappedHash uses the context-aware path so
// sandbox-visible /workspace paths and multi-call shell input share one parser.
func ArtifactHashes(workingDir, tool string, input []byte) []string {
	collector := newArtifactHashCollector(localArtifactResolver(workingDir))
	collector.initialCWD = "."
	in := decodeArtifactToolInput(input)
	if err := collectArtifactHashes(tool, in, artifactShellState{CWDs: []string{"."}}, collector); err != nil {
		return nil
	}
	return collector.hashes
}

func (i *Interceptor) artifactHashes(ctx context.Context, tool string, input []byte) ([]string, error) {
	in := decodeArtifactToolInput(input)
	collector := newArtifactHashCollector(shellArtifactResolver(ctx))
	initialCWD := artifactShellInitialCWD(ctx)
	collector.initialCWD = initialCWD
	state := artifactShellState{CWDs: []string{initialCWD}}
	if tool == "shell_send" && strings.TrimSpace(in.SessionID) != "" {
		key := artifactShellKey(ctx, in.SessionID)
		i.artifactShellMu.Lock()
		if reason, uncertain := i.artifactShellUncertain[key]; uncertain {
			i.artifactShellMu.Unlock()
			return nil, fmt.Errorf("interactive shell input delivery is uncertain (%s); synchronize or recreate the session before further artifact inspection", reason)
		}
		if saved, ok := i.artifactShell[key]; ok && len(saved.CWDs) > 0 {
			state = saved
		}
		i.artifactShellMu.Unlock()
	}
	if err := collectArtifactHashes(tool, in, state, collector); err != nil {
		return nil, err
	}
	return collector.hashes, nil
}

func decodeArtifactToolInput(input []byte) artifactToolInput {
	var in artifactToolInput
	_ = json.Unmarshal(input, &in)
	in.raw = append([]byte(nil), input...)
	return in
}

func collectArtifactHashes(tool string, in artifactToolInput, state artifactShellState, collector *artifactHashCollector) error {
	for _, match := range trapSHA256RE.FindAllString(string(in.raw), -1) {
		collector.addHash(match)
	}
	if len(in.Path) > 0 || len(in.File) > 0 || len(in.Filename) > 0 || len(in.FilePath) > 0 {
		fileCollector := newArtifactHashCollector(collector.resolver)
		fileCollector.initialCWD = collector.initialCWD
		for _, rawPath := range []json.RawMessage{in.Path, in.File, in.Filename, in.FilePath} {
			name := artifactRawString(rawPath)
			if err := fileCollector.addPath(name, collector.initialCWD); err != nil {
				return err
			}
		}
		for _, hash := range fileCollector.hashes {
			collector.addHash(hash)
		}
		collector.paths += fileCollector.paths
		if collector.paths > maxTrapFiles {
			return tooManyArtifactPaths()
		}
	}
	if isShellTool(tool) {
		if tool == "shell_send" {
			if len(state.CWDs) == 0 {
				state.CWDs = []string{collector.initialCWD}
			}
			_, _, err := advanceArtifactShellFromInput(state, in, collector)
			return err
		}
		if strings.TrimSpace(in.Command) != "" {
			_, err := analyzeShellCommand(in.Command, []string{collector.initialCWD}, collector.resolver, collector)
			return err
		}
	}
	return nil
}

func artifactRawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	return ""
}

func isShellTool(tool string) bool {
	switch tool {
	case "Bash", "Monitor", "shell_open", "shell_send", "shell_exec":
		return true
	default:
		return false
	}
}

func localArtifactResolver(root string) artifactPathResolver {
	return artifactPathResolver{root: filepath.Clean(root)}
}

func shellArtifactResolver(ctx context.Context) artifactPathResolver {
	if ws, ok := artifactWorkspaceFrom(ctx); ok {
		return artifactPathResolver{
			root:        filepath.Clean(ws.hostRoot),
			hostRoot:    filepath.Clean(ws.hostRoot),
			virtualRoot: path.Clean(strings.ReplaceAll(ws.virtualRoot, "\\", "/")),
			sandbox:     true,
		}
	}
	return localArtifactResolver(ReviewWorkingDir(ctx))
}

func newArtifactHashCollector(resolver artifactPathResolver) *artifactHashCollector {
	return &artifactHashCollector{
		resolver: resolver, initialCWD: ".", seenHash: map[string]bool{}, seenPaths: map[string]bool{},
	}
}

func (c *artifactHashCollector) addHash(hash string) {
	norm, err := db.NormalizeArtifactSHA256(hash)
	if err != nil || c.seenHash[norm] {
		return
	}
	c.seenHash[norm] = true
	c.hashes = append(c.hashes, norm)
}

func (c *artifactHashCollector) addPath(name, cwd string) error {
	if !looksLikeArtifactPath(name) {
		return nil
	}
	return c.addExactPath(name, cwd)
}

func (c *artifactHashCollector) addExactPath(name, cwd string) error {
	rel, ok := c.resolver.resolve(name, cwd)
	if !ok || rel == "." {
		return nil
	}
	if c.seenPaths[rel] {
		return nil
	}
	c.seenPaths[rel] = true
	c.paths++
	if c.paths > maxTrapFiles {
		return tooManyArtifactPaths()
	}
	hash, ok, err := hashWorkspaceRel(c.resolver.root, rel)
	if err != nil {
		return err
	}
	if ok {
		c.addHash(hash)
	}
	return nil
}

func tooManyArtifactPaths() error {
	return fmt.Errorf("tool call names more than %d candidate files; split it so every artifact can be checked", maxTrapFiles)
}

func looksLikeArtifactPath(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.HasPrefix(name, "-") || len(name) > 4096 {
		return false
	}
	if strings.ContainsAny(name, "\x00\r\n*?[]") || strings.Contains(name, "://") {
		return false
	}
	return true
}

func looksLikeShellArtifactPath(name string) bool {
	return name != "" && len(name) <= 4096 && !strings.ContainsAny(name, "\x00\r\n")
}

func (r artifactPathResolver) resolve(name, cwd string) (string, bool) {
	if name == "" || r.root == "" {
		return "", false
	}
	if !r.sandbox {
		var candidate string
		if filepath.IsAbs(name) {
			candidate = filepath.Clean(name)
		} else {
			if cwd == "" {
				return "", false
			}
			candidate = filepath.Clean(filepath.Join(cwd, name))
		}
		if filepath.IsAbs(candidate) {
			rel, err := filepath.Rel(r.root, candidate)
			if err != nil || !pathInsideRoot(rel) {
				return "", false
			}
			return filepath.Clean(rel), true
		}
		if !pathInsideRoot(candidate) {
			return "", false
		}
		return filepath.Clean(candidate), true
	}
	cleanName := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(cleanName, "/") {
		cleanName = path.Clean(cleanName)
		if cleanName == r.virtualRoot || strings.HasPrefix(cleanName, r.virtualRoot+"/") {
			rel := strings.TrimPrefix(cleanName, r.virtualRoot)
			rel = strings.TrimPrefix(rel, "/")
			if rel == "" {
				return ".", true
			}
			return filepath.FromSlash(rel), true
		}
		if filepath.IsAbs(name) {
			rel, err := filepath.Rel(r.hostRoot, filepath.Clean(name))
			if err == nil && pathInsideRoot(rel) {
				return filepath.Clean(rel), true
			}
		}
		return "", false
	}
	if cwd == "" {
		return "", false
	}
	rel := path.Clean(path.Join(cwd, cleanName))
	if !pathInsideRoot(filepath.FromSlash(rel)) {
		return "", false
	}
	return filepath.FromSlash(rel), true
}

func pathInsideRoot(rel string) bool {
	rel = filepath.Clean(rel)
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func hashWorkspaceRel(root, rel string) (string, bool, error) {
	if root == "" || !pathInsideRoot(rel) {
		return "", false, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false, err
	}
	rootHandle, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", false, err
	}
	defer rootHandle.Close()
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	current := rootHandle
	for index, part := range parts {
		if part == "" || part == "." {
			continue
		}
		info, err := current.Lstat(part)
		if err != nil {
			if os.IsNotExist(err) || artifactLookupIsInvalidName(err) {
				return "", false, nil
			}
			return "", false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", false, nil
		}
		if index < len(parts)-1 {
			if !info.IsDir() {
				return "", false, nil
			}
			next, err := current.OpenRoot(part)
			if err != nil {
				return "", false, err
			}
			defer next.Close()
			openedInfo, err := next.Stat(".")
			if err != nil {
				return "", false, err
			}
			if !os.SameFile(info, openedInfo) {
				return "", false, fmt.Errorf("artifact path changed while it was inspected")
			}
			again, err := current.Lstat(part)
			if err != nil {
				return "", false, err
			}
			if again.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, again) {
				return "", false, fmt.Errorf("artifact path changed while it was inspected")
			}
			current = next
			continue
		}
		if !info.Mode().IsRegular() {
			return "", false, nil
		}
		if info.Size() < 0 || info.Size() > maxTrapFileSize {
			return "", false, errTrapFileTooLarge
		}
		file, err := current.Open(part)
		if err != nil {
			return "", false, err
		}
		defer file.Close()
		openedInfo, err := file.Stat()
		if err != nil {
			return "", false, err
		}
		if !openedInfo.Mode().IsRegular() {
			return "", false, nil
		}
		if !os.SameFile(info, openedInfo) {
			return "", false, fmt.Errorf("artifact path changed while it was inspected")
		}
		again, err := current.Lstat(part)
		if err != nil {
			return "", false, err
		}
		if again.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, again) {
			return "", false, fmt.Errorf("artifact path changed while it was inspected")
		}
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(file, maxTrapFileSize+1))
		if err != nil {
			return "", false, err
		}
		if n > maxTrapFileSize {
			return "", false, errTrapFileTooLarge
		}
		return hex.EncodeToString(digest.Sum(nil)), true, nil
	}
	return "", false, nil
}

var errTrapFileTooLarge = fmt.Errorf("named artifact exceeds the %d-byte trap hash limit", maxTrapFileSize)

func advanceArtifactShellFromInput(state artifactShellState, in artifactToolInput, collector *artifactHashCollector) (artifactShellState, artifactShellState, error) {
	stream := decodeShellSendStream(in)
	if len(stream) > maxShellInputBytes || len(state.Pending)+len(stream) > maxShellInputBytes {
		return state, state, fmt.Errorf("interactive shell input exceeds %d bytes", maxShellInputBytes)
	}
	if len(state.CWDs) == 0 {
		state.CWDs = []string{"."}
	}
	pending := append([]rune(nil), state.Pending...)
	cwds := append([]string(nil), state.CWDs...)
	for _, char := range stream {
		switch char {
		case '\x03':
			pending = pending[:0]
		case '\x7f', '\b':
			if len(pending) > 0 {
				pending = pending[:len(pending)-1]
			}
		case '\r', '\n':
			updated, err := analyzeShellCommand(string(pending), cwds, collector.resolver, collector)
			if err != nil {
				return state, state, err
			}
			cwds = updated
			pending = pending[:0]
		default:
			pending = append(pending, char)
		}
	}
	if len(pending) > 0 {
		if _, err := analyzeShellCommand(string(pending), cwds, collector.resolver, collector); err != nil {
			return state, state, err
		}
	}
	next := state
	next.Pending = pending
	next.CWDs = cwds
	return next, next, nil
}

func advanceArtifactShell(ctx context.Context, state artifactShellState, in artifactToolInput, collector *artifactHashCollector) (artifactShellState, artifactShellState, error) {
	collector.resolver = shellArtifactResolver(ctx)
	return advanceArtifactShellFromInput(state, in, collector)
}

func decodeShellSendStream(in artifactToolInput) string {
	var out strings.Builder
	out.WriteString(in.Text)
	if in.Submit {
		out.WriteByte('\n')
	}
	for _, key := range in.Keys {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "enter":
			out.WriteByte('\n')
		case "ctrl+c":
			out.WriteByte('\x03')
		case "backspace":
			out.WriteByte('\x7f')
		case "tab":
			out.WriteByte('\t')
		}
	}
	for _, raw := range in.Hex {
		s := strings.TrimSpace(raw)
		// Match the executor's parseHexBytesArg: it strips one 0x and then one
		// 0X prefix, so 0x0XNN is sent as byte NN and must be checked as NN.
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			continue
		}
		if value, err := strconv.ParseUint(s, 16, 8); err == nil {
			out.WriteByte(byte(value))
		}
	}
	out.WriteString(in.Paste)
	return out.String()
}

func analyzeShellCommand(command string, starts []string, resolver artifactPathResolver, collector *artifactHashCollector) ([]string, error) {
	starts = normalizeShellCWDs(starts)
	if strings.TrimSpace(command) == "" {
		return starts, nil
	}
	for _, match := range trapFileTokRE.FindAllString(command, -1) {
		for _, cwd := range starts {
			if err := collector.addPath(match, cwd); err != nil {
				return starts, err
			}
		}
	}
	parser := shsyntax.NewParser(shsyntax.Variant(shsyntax.LangBash))
	file, err := parser.Parse(strings.NewReader(command), "")
	if err != nil {
		for _, match := range trapFileTokRE.FindAllString(command, -1) {
			for _, cwd := range starts {
				if addErr := collector.addPath(match, cwd); addErr != nil {
					return starts, addErr
				}
			}
		}
		return starts, nil
	}
	return walkShellStmts(file.Stmts, starts, resolver, collector)
}

func walkShellStmts(stmts []*shsyntax.Stmt, states []string, resolver artifactPathResolver, collector *artifactHashCollector) ([]string, error) {
	current := normalizeShellCWDs(states)
	for _, stmt := range stmts {
		next, err := walkShellStmt(stmt, current, resolver, collector)
		if err != nil {
			return current, err
		}
		current = next
	}
	return current, nil
}

func walkShellStmt(stmt *shsyntax.Stmt, states []string, resolver artifactPathResolver, collector *artifactHashCollector) ([]string, error) {
	if stmt == nil {
		return states, nil
	}
	for _, redirect := range stmt.Redirs {
		if redirect != nil && redirect.Word != nil {
			if err := collectShellWord(redirect.Word, states, resolver, collector); err != nil {
				return states, err
			}
		}
	}
	return walkShellCommand(stmt.Cmd, states, resolver, collector)
}

func walkShellCommand(command shsyntax.Command, states []string, resolver artifactPathResolver, collector *artifactHashCollector) ([]string, error) {
	switch node := command.(type) {
	case *shsyntax.CallExpr:
		for _, assign := range node.Assigns {
			if assign != nil && assign.Value != nil {
				if err := collectShellWord(assign.Value, states, resolver, collector); err != nil {
					return states, err
				}
			}
		}
		for _, word := range node.Args {
			if err := collectShellWord(word, states, resolver, collector); err != nil {
				return states, err
			}
		}
		if len(node.Args) == 0 {
			return states, nil
		}
		name := filepath.Base(strings.ReplaceAll(wordLit(node.Args[0]), "\\", "/"))
		if name != "cd" && name != "pushd" {
			return states, nil
		}
		target := shellCDTarget(node.Args[1:])
		next := make([]string, 0, len(states))
		for _, cwd := range states {
			resolved, ok := resolver.resolve(target, cwd)
			if !ok {
				resolved = ""
			}
			next = append(next, resolved)
		}
		return normalizeShellCWDs(next), nil
	case *shsyntax.BinaryCmd:
		left, err := walkShellStmt(node.X, states, resolver, collector)
		if err != nil {
			return states, err
		}
		switch node.Op.String() {
		case "&&":
			return walkShellStmt(node.Y, left, resolver, collector)
		case "||":
			right, err := walkShellStmt(node.Y, states, resolver, collector)
			if err != nil {
				return states, err
			}
			return normalizeShellCWDs(append(left, right...)), nil
		default:
			if strings.Contains(node.Op.String(), "|") {
				if _, err := walkShellStmt(node.Y, states, resolver, collector); err != nil {
					return states, err
				}
				return states, nil
			}
			return walkShellStmt(node.Y, left, resolver, collector)
		}
	case *shsyntax.Block:
		return walkShellStmts(node.Stmts, states, resolver, collector)
	case *shsyntax.Subshell:
		if _, err := walkShellStmts(node.Stmts, states, resolver, collector); err != nil {
			return states, err
		}
		return states, nil
	case *shsyntax.IfClause:
		cond, err := walkShellStmts(node.Cond, states, resolver, collector)
		if err != nil {
			return states, err
		}
		thenStates, err := walkShellStmts(node.Then, cond, resolver, collector)
		if err != nil {
			return states, err
		}
		result := normalizeShellCWDs(append(append([]string(nil), states...), thenStates...))
		if node.Else != nil {
			elseStates, err := walkShellCommand(node.Else, cond, resolver, collector)
			if err != nil {
				return states, err
			}
			result = normalizeShellCWDs(append(result, elseStates...))
		}
		return result, nil
	case *shsyntax.WhileClause:
		cond, err := walkShellStmts(node.Cond, states, resolver, collector)
		if err != nil {
			return states, err
		}
		body, err := walkShellStmts(node.Do, cond, resolver, collector)
		if err != nil {
			return states, err
		}
		return normalizeShellCWDs(append(append(append([]string(nil), states...), cond...), body...)), nil
	case *shsyntax.ForClause:
		if err := collectGenericShellWords(node, states, resolver, collector); err != nil {
			return states, err
		}
		body, err := walkShellStmts(node.Do, states, resolver, collector)
		if err != nil {
			return states, err
		}
		return normalizeShellCWDs(append(append([]string(nil), states...), body...)), nil
	default:
		if err := collectGenericShellWords(command, states, resolver, collector); err != nil {
			return states, err
		}
		return states, nil
	}
}

func collectGenericShellWords(node shsyntax.Node, states []string, resolver artifactPathResolver, collector *artifactHashCollector) error {
	var firstErr error
	shsyntax.Walk(node, func(current shsyntax.Node) bool {
		if firstErr != nil {
			return false
		}
		if word, ok := current.(*shsyntax.Word); ok {
			firstErr = collectShellWord(word, states, resolver, collector)
			return false
		}
		return true
	})
	return firstErr
}

func collectShellWord(word *shsyntax.Word, states []string, resolver artifactPathResolver, collector *artifactHashCollector) error {
	if word == nil {
		return nil
	}
	literal, literalOK := shellWordLiteral(word)
	for _, cwd := range states {
		if !literalOK || !looksLikeShellArtifactPath(literal) {
			continue
		}
		if err := collector.addExactPath(literal, cwd); err != nil {
			return err
		}
	}
	var walkErr error
	shsyntax.Walk(word, func(current shsyntax.Node) bool {
		if walkErr != nil {
			return false
		}
		sub, ok := current.(*shsyntax.CmdSubst)
		if !ok {
			return true
		}
		_, walkErr = walkShellStmts(sub.Stmts, states, resolver, collector)
		return false
	})
	return walkErr
}

func shellCDTarget(args []*shsyntax.Word) string {
	target := ""
	optionsDone := false
	for _, arg := range args {
		text, ok := shellWordLiteral(arg)
		if !ok {
			return ""
		}
		if !optionsDone && text == "--" {
			optionsDone = true
			continue
		}
		if !optionsDone && strings.HasPrefix(text, "-") && text != "-" {
			continue
		}
		target = text
	}
	return target
}

func normalizeShellCWDs(states []string) []string {
	if len(states) == 0 {
		return []string{"."}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(states))
	for _, state := range states {
		if !seen[state] {
			seen[state] = true
			out = append(out, state)
		}
	}
	return out
}

func wordLit(w *shsyntax.Word) string {
	value, _ := shellWordLiteral(w)
	return value
}

// shellWordLiteral returns the decoded text only when the whole word is made
// from literal shell text. Quoting is syntax, not part of the filename; shell
// expansions and substitutions are intentionally not guessed or partially
// decoded because their result can name a different file at execution time.
func shellWordLiteral(w *shsyntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	if literal := w.Lit(); literal != "" {
		return unquotedShellLiteral(literal)
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch value := part.(type) {
		case *shsyntax.Lit:
			literal, ok := unquotedShellLiteral(value.Value)
			if !ok {
				return "", false
			}
			b.WriteString(literal)
		case *shsyntax.SglQuoted:
			if value.Dollar {
				return "", false
			}
			b.WriteString(value.Value)
		case *shsyntax.DblQuoted:
			if value.Dollar {
				return "", false
			}
			for _, inner := range value.Parts {
				lit, ok := inner.(*shsyntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(unescapeDoubleQuotedLiteral(lit.Value))
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func unquotedShellLiteral(value string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
			if value[i] == '\n' {
				continue
			}
		} else if strings.ContainsRune(" \t\n;|&<>(){}$`\"'*?[]~", rune(value[i])) {
			return "", false
		}
		b.WriteByte(value[i])
	}
	return b.String(), true
}

func unescapeDoubleQuotedLiteral(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) && strings.ContainsRune("$`\"\\\n", rune(value[i+1])) {
			if value[i+1] == '\n' {
				i++
				continue
			}
			i++
		}
		b.WriteByte(value[i])
	}
	return b.String()
}
