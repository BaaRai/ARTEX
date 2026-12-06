package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Repo hygiene guards (onda 13). Both exist because the same drift happened
// twice: a digest copied by hand into eight files, and the god-file register in
// docs/ARCHITECTURE.md going stale inside the very wave that recomputed it.
// The rule they enforce is cheap — measure the artifact, do not transcribe it.

const goPinRel = "../scripts/pins/go-image.txt"

var goImageRe = regexp.MustCompile(`golang:[0-9][A-Za-z0-9._-]*(?:@sha256:[0-9a-f]{64})?`)

// TestGoImagePinSingleSource: every golang image reference in the build surface
// must BE scripts/pins/go-image.txt (digest included), and every PowerShell
// harness must read that file instead of hard-coding it.
func TestGoImagePinSingleSource(t *testing.T) {
	raw, err := os.ReadFile(goPinRel)
	if err != nil {
		t.Fatalf("read %s: %v", goPinRel, err)
	}
	pin := strings.TrimSpace(string(raw))
	at := strings.Index(pin, "@")
	if at <= 0 {
		t.Fatalf("pin %q carries no @sha256 digest — the point of the file is reproducibility", pin)
	}
	pinBase := pin[:at]

	var files []string
	for _, pat := range []string{"../Dockerfile*", "../docker-compose*.yml", "../scripts/**/*.ps1"} {
		matches, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		t.Fatal("no build-surface files found — the guard would be vacuous")
	}

	digested := 0
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		lines := strings.Split(string(body), "\n")
		for i, line := range lines {
			for _, m := range goImageRe.FindAllString(line, -1) {
				switch {
				case strings.Contains(m, "@"):
					digested++
					if m != pin {
						t.Errorf("%s:%d image %q != pin %q", filepath.ToSlash(f), i+1, m, pin)
					}
				case m != pinBase:
					t.Errorf("%s:%d bare %q != pin tag %q", filepath.ToSlash(f), i+1, m, pinBase)
				}
			}
			// A harness that builds or tests must source the pin, not retype it.
			if strings.HasSuffix(f, ".ps1") && strings.Contains(line, "$goimg") &&
				(strings.Contains(line, "golang:") || strings.HasPrefix(strings.TrimSpace(line), "$goimg = '")) {
				t.Errorf("%s:%d assigns $goimg literally; read %s instead", filepath.ToSlash(f), i+1, goPinRel)
			}
		}
	}
	if digested < 4 {
		t.Errorf("only %d digested references seen — expected the panel, runner, worker and egress-proxy Dockerfiles", digested)
	}
}

var (
	registerRowRe = regexp.MustCompile("(?m)^\\| `([^`|]+\\.go)` \\| ~?(\\d+) \\|")
	exceptionRe   = regexp.MustCompile("`([A-Za-z0-9_./]+\\.go)` \\(~(\\d+)")
)

func goFileLines(t *testing.T, rel string) int {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	// wc -l semantics: newline count. Every tracked .go file ends with one, so
	// this equals the number of lines a reader sees.
	return strings.Count(string(body), "\n")
}

// TestGodFileRegisterMatchesReality keeps the ARCHITECTURE.md register honest:
// table rows are exact, the "~N" documented exceptions get a tolerance.
func TestGodFileRegisterMatchesReality(t *testing.T) {
	raw, err := os.ReadFile("../docs/ARCHITECTURE.md")
	if err != nil {
		t.Fatalf("read docs/ARCHITECTURE.md: %v", err)
	}
	doc := string(raw)

	rows := registerRowRe.FindAllStringSubmatch(doc, -1)
	if len(rows) < 10 {
		t.Fatalf("parsed %d register rows — expected the whole god-file table", len(rows))
	}
	for _, r := range rows {
		rel, want := r[1], r[2]
		got := goFileLines(t, rel)
		wantN, _ := strconv.Atoi(want)
		if got != wantN {
			t.Errorf("register says %s = %d lines, reality is %d — recount and update the table", rel, wantN, got)
		}
	}

	exceptions := exceptionRe.FindAllStringSubmatch(doc, -1)
	if len(exceptions) < 3 {
		t.Fatalf("parsed %d documented exceptions — expected traffic/db/agent entries", len(exceptions))
	}
	for _, e := range exceptions {
		rel, approx := e[1], e[2]
		if _, err := os.Stat(filepath.Join("..", filepath.FromSlash(rel))); err != nil {
			t.Errorf("exception cites missing file %s: %v", rel, err)
			continue
		}
		got := goFileLines(t, rel)
		wantN, _ := strconv.Atoi(approx)
		diff := got - wantN
		if diff < 0 {
			diff = -diff
		}
		if diff > 40 {
			t.Errorf("exception says %s ~%d lines, reality is %d (delta %d)", rel, wantN, got, got-wantN)
		}
	}
}
