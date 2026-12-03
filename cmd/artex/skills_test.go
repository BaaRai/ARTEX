package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillsSyncCommand(t *testing.T) {
	base := t.TempDir()
	dist, live := filepath.Join(base, "dist"), filepath.Join(base, "live")
	os.MkdirAll(filepath.Join(dist, "a"), 0o755)
	os.WriteFile(filepath.Join(dist, "a", "SKILL.md"), []byte("a"), 0o644)

	var out, errb bytes.Buffer
	if code := runSkillsCommand([]string{"sync", "--dry-run", "--skills-dir", live, "--dist", dist}, &out, &errb); code != 0 {
		t.Fatalf("dry run exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "dry run") || !strings.Contains(out.String(), "added=1[a]") {
		t.Fatalf("summary %q", out.String())
	}
	if _, err := os.Stat(live); err == nil {
		t.Fatal("dry run created the live directory")
	}
	out.Reset()
	if code := runSkillsCommand([]string{"sync", "--skills-dir", live, "--dist", dist}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(live, "a", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	if code := runSkillsCommand([]string{"sync", "--dist", filepath.Join(base, "nope"), "--skills-dir", live}, &out, &errb); code != 1 {
		t.Fatalf("missing dist exit %d", code)
	}
	if code := runSkillsCommand([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("usage exit %d", code)
	}
}

func TestSyncSkillsAtStartOff(t *testing.T) {
	base := t.TempDir()
	dist, live := filepath.Join(base, "dist"), filepath.Join(base, "live")
	os.MkdirAll(filepath.Join(dist, "a"), 0o755)
	os.WriteFile(filepath.Join(dist, "a", "SKILL.md"), []byte("a"), 0o644)
	os.MkdirAll(live, 0o755)
	t.Setenv("ARTEX_SKILLS_DIST", dist)

	t.Setenv("ARTEX_SKILLS_SYNC", "off")
	syncSkillsAtStart(live)
	if _, err := os.Stat(filepath.Join(live, "a")); err == nil {
		t.Fatal("sync ran although switched off")
	}
	t.Setenv("ARTEX_SKILLS_SYNC", "")
	syncSkillsAtStart(live)
	if _, err := os.Stat(filepath.Join(live, "a", "SKILL.md")); err != nil {
		t.Fatalf("start-up sync did not run: %v", err)
	}
}
