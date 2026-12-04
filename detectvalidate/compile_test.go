package detectvalidate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func script(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "sigmac.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExecCompilerSuccessAndStdinOnly(t *testing.T) {
	// The script echoes its stdin back as the "KQL" and the count of its arguments: the rule must not be an argument.
	p := script(t, `cat; echo "// args=$#"`)
	k, err := ExecCompiler{Path: p, Args: []string{"--pipeline", "x.yml"}}.Compile(context.Background(), "title: a\n")
	if err != nil || !strings.Contains(k, "title: a") || !strings.Contains(k, "args=2") {
		t.Errorf("k=%q err=%v", k, err)
	}
}

func TestExecCompilerSyntaxErrorLeaksNoPathsOrEnv(t *testing.T) {
	p := script(t, `echo "Traceback: File /home/op/.venv/lib/x.py line 3: bad detection at TOKEN=abc123xyz" >&2; exit 2`)
	_, err := ExecCompiler{Path: p}.Compile(context.Background(), "x")
	var ce *CompileError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v", err)
	}
	for _, leak := range []string{"/home/op", ".venv", "abc123xyz"} {
		if strings.Contains(ce.Message, leak) {
			t.Errorf("message leaks %q: %s", leak, ce.Message)
		}
	}
}

func TestExecCompilerFailuresAreNotSyntaxErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (ExecCompiler{Path: script(t, `exit 1`)}).Compile(ctx, "x"); err == nil || errors.As(err, new(*CompileError)) {
		t.Errorf("tool failure: %v", err)
	}
	if _, err := (ExecCompiler{Path: filepath.Join(t.TempDir(), "missing")}).Compile(ctx, "x"); err == nil {
		t.Error("missing binary accepted")
	}
	if _, err := (ExecCompiler{Path: script(t, `exit 0`)}).Compile(ctx, "x"); err == nil {
		t.Error("empty output accepted")
	}
	if _, err := (ExecCompiler{Path: script(t, `head -c 200000 /dev/zero | tr '\0' 'a'`)}).Compile(ctx, "x"); err == nil {
		t.Error("oversized output accepted")
	}
	start := time.Now()
	if _, err := (ExecCompiler{Path: script(t, `sleep 5`), Timeout: 200 * time.Millisecond}).Compile(ctx, "x"); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("timeout: %v after %s", err, time.Since(start))
	}
	if _, err := (ExecCompiler{Path: script(t, `cat`)}).Compile(ctx, strings.Repeat("a", MaxSigmaBytes+1)); !errors.As(err, new(*CompileError)) {
		t.Errorf("oversize input: %v", err)
	}
	if _, err := (ExecCompiler{}).Compile(ctx, "x"); !errors.Is(err, ErrCompilerUnavailable) {
		t.Errorf("no path: %v", err)
	}
}

func TestExecCompilerEnvironmentIsEmpty(t *testing.T) {
	t.Setenv("ARTEX_DETECT_CLIENT_SECRET", "leak-me")
	t.Setenv("SOME_OTHER", "leak-me")
	k, err := ExecCompiler{Path: script(t, `env`)}.Compile(context.Background(), "x")
	if err != nil || strings.Contains(k, "leak-me") {
		t.Errorf("env reached the compiler: %v %q", err, k)
	}
}
