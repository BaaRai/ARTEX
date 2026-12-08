package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	shsyntax "mvdan.cc/sh/v3/syntax"
)

const (
	maxTrapFiles    = 16
	maxTrapFileSize = 32 << 20
)

var (
	trapSHA256RE  = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)
	trapFileTokRE = regexp.MustCompile(`[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{1,8}`)
)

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
	hashes := ArtifactHashes(ReviewWorkingDir(ctx), tool, input)
	if len(hashes) == 0 {
		return "", nil
	}
	return i.db.MatchingArtifactTrap(id, hashes)
}

// ArtifactHashes collects SHA-256 hex from the tool input and from regular
// files the command names under workingDir. Symlinks are refused.
func ArtifactHashes(workingDir, tool string, input []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		n, err := db.NormalizeArtifactSHA256(h)
		if err != nil || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, m := range trapSHA256RE.FindAll(input, 8) {
		add(string(m))
	}
	var paths struct {
		Path     string `json:"path"`
		File     string `json:"file"`
		Filename string `json:"filename"`
		Command  string `json:"command"`
	}
	_ = json.Unmarshal(input, &paths)
	for _, p := range []string{paths.Path, paths.File, paths.Filename} {
		if h, ok := hashWorkspaceFile(workingDir, p); ok {
			add(h)
		}
	}
	if tool == "Bash" || tool == "shell_open" || tool == "shell_exec" {
		n := 0
		for _, p := range commandPathWords(paths.Command) {
			if n >= maxTrapFiles {
				break
			}
			if h, ok := hashWorkspaceFile(workingDir, p); ok {
				add(h)
				n++
			}
		}
	}
	return out
}

func commandPathWords(command string) []string {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "-") || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, tok := range trapFileTokRE.FindAllString(command, maxTrapFiles) {
		add(tok)
	}
	f, err := shsyntax.NewParser(shsyntax.Variant(shsyntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return out
	}
	shsyntax.Walk(f, func(n shsyntax.Node) bool {
		w, ok := n.(*shsyntax.Word)
		if !ok {
			return true
		}
		s := wordLit(w)
		if strings.ContainsAny(s, `/\.`) {
			add(s)
		}
		return true
	})
	return out
}

func wordLit(w *shsyntax.Word) string {
	if w == nil {
		return ""
	}
	if s := w.Lit(); s != "" {
		return s
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch t := p.(type) {
		case *shsyntax.Lit:
			b.WriteString(t.Value)
		case *shsyntax.SglQuoted:
			b.WriteString(t.Value)
		case *shsyntax.DblQuoted:
			for _, pp := range t.Parts {
				if lit, ok := pp.(*shsyntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func hashWorkspaceFile(root, name string) (string, bool) {
	if root == "" || strings.TrimSpace(name) == "" {
		return "", false
	}
	p := name
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	p = filepath.Clean(p)
	root = filepath.Clean(root)
	rel, err := filepath.Rel(root, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", false
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxTrapFileSize {
		return "", false
	}
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, fi.Size()); err != nil && err != io.EOF {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
