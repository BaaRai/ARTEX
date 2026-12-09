package sandbox

import (
	"slices"
	"testing"
)

func TestKubeMkdirWorkdirArgv(t *testing.T) {
	// /workspace and the empty workdir already exist: no pre-exec mkdir.
	if got := kubeMkdirWorkdirArgv("/workspace"); got != nil {
		t.Fatalf("/workspace should need no mkdir, got %v", got)
	}
	if got := kubeMkdirWorkdirArgv(""); got != nil {
		t.Fatalf("empty workdir should need no mkdir, got %v", got)
	}

	// A per-intent workdir (agent.containerWorkdir -> /workspace/i<intentID>) is
	// created so `env -C <workdir>` later succeeds. Regression for the pod-side of
	// the "chdir ... no such file or directory" worker failure.
	got := kubeMkdirWorkdirArgv("/workspace/i4083")
	want := []string{
		"/usr/bin/env", "-i",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"mkdir", "-p", "/workspace/i4083",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("kubeMkdirWorkdirArgv = %v, want %v", got, want)
	}
}
