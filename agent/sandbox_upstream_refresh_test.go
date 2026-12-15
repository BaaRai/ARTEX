package agent

import (
	"context"
	"errors"
	"testing"
)

// TestCurrentSandboxRunInfoRefreshesUpstream pins the documented behaviour:
// a Settings change to global_proxy applies on the running task's NEXT
// policy check (like scope and block rules), and a read failure fails
// closed instead of keeping the previously stamped transport.
func TestCurrentSandboxRunInfoRefreshesUpstream(t *testing.T) {
	up := "http://corp-a:8080"
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:          "901-refresh",
		EgressUpstream:  up,
		ResolveUpstream: func(context.Context) (string, error) { return up, nil },
	})
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.EgressUpstream != "http://corp-a:8080" {
		t.Fatalf("initial upstream = %q", info.EgressUpstream)
	}
	up = "http://corp-b:3128"
	info, err = CurrentSandboxRunInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.EgressUpstream != "http://corp-b:3128" {
		t.Fatalf("upstream after mid-run change = %q, want the new value", info.EgressUpstream)
	}
	up = ""
	info, err = CurrentSandboxRunInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.EgressUpstream != "" {
		t.Fatalf("cleared upstream = %q, want direct", info.EgressUpstream)
	}

	ctxErr := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:         "902-refresh",
		EgressUpstream: "http://corp-a:8080",
		ResolveUpstream: func(context.Context) (string, error) {
			return "", errors.New("db down")
		},
	})
	if _, err := CurrentSandboxRunInfo(ctxErr); err == nil {
		t.Fatal("an unreadable upstream setting must fail closed, not keep the stale transport")
	}
}
