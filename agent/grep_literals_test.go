package agent

import (
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGrepLiteralMatcherMatchesExistingSemantics(t *testing.T) {
	patterns := []string{`audit-marker-42|trace-canary-one|trace-canary-two`, `https://example\.test/a\?q=audit-marker-42&x=1`, `foo|foobar`, `(prefix)(alpha|bravo)`, `你好|hello`, `a\nb`, `foo\rbar`, `\x{1F600}`, `a|b`}
	fixtures := [][]byte{nil, []byte(""), []byte("foo\nbar"), []byte("xxaudit-marker-42yy"), []byte("prefixalpha"), []byte("foo\rbar"), []byte("a\nb"), []byte("你好😀"), []byte{0xff, 'f', 'o', 'o', 0xfe}}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		b := make([]byte, rng.Intn(200))
		for j := range b {
			b[j] = byte(rng.Intn(256))
		}
		fixtures = append(fixtures, b)
	}
	for _, multiline := range []bool{false, true} {
		for _, pattern := range patterns {
			match := grepLiteralFileMatcher(pattern, multiline)
			if match == nil {
				continue
			}
			re := regexp.MustCompile(pattern)
			for _, data := range fixtures {
				want := grepScan(data, "x", re, "files_with_matches", true, multiline, 0, 0) != nil
				if got := match(data); got != want {
					t.Fatalf("%q multiline=%v data=%q got=%v want=%v", pattern, multiline, data, got, want)
				}
			}
		}
	}
}
func TestGrepLiteralMatcherFallsBackForRegexSemantics(t *testing.T) {
	for _, pattern := range []string{``, `foo|`, `(?i)needle`, `(?i:foo)|bar`, `a.*b`, `^foo$`, `a+`, `\bfoo\b`, `\x{FFFD}`, strings.Repeat("a", 4097)} {
		if grepLiteralFileMatcher(pattern, false) != nil {
			t.Fatalf("must retain regexp semantics: %q", pattern)
		}
	}
	if grepLiteralFileMatcher(`foo|foobar`, false) == nil {
		t.Fatal("factored literal alternation should be supported")
	}
	if grepLiteralFileMatcher(`a\nb`, false) != nil {
		t.Fatal("single-line matching must not cross newline")
	}
}
func TestConfinedGrepLiteralModesAndCancellation(t *testing.T) {
	f := newConfinedFixture(t)
	if err := os.WriteFile(filepath.Join(f.work, "repeat.txt"), []byte("needle\nneedle\n"), 0600); err != nil {
		t.Fatal(err)
	}
	files := f.call(t, "Grep", map[string]any{"pattern": "needle", "output_mode": "files_with_matches"})
	if strings.TrimSpace(files.Flatten()) != "repeat.txt" {
		t.Fatal(files.Flatten())
	}
	counts := f.call(t, "Grep", map[string]any{"pattern": "needle", "output_mode": "count"})
	if !strings.Contains(counts.Flatten(), "repeat.txt: 2") {
		t.Fatal(counts.Flatten())
	}
	content := f.call(t, "Grep", map[string]any{"pattern": "needle", "output_mode": "content"})
	if !strings.Contains(content.Flatten(), "repeat.txt:1:needle") || !strings.Contains(content.Flatten(), "repeat.txt:2:needle") {
		t.Fatal(content.Flatten())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"pattern": "needle"})
	res, err := f.tools["Grep"].Call(ctx, raw, f.tc)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "Search incomplete") {
		t.Fatalf("%v %v %s", err, res.IsError, res.Flatten())
	}
}
