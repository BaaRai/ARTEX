package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSandboxWebFetchAndWireDialPortScope(t *testing.T) {
	auditDir := t.TempDir()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srvAllowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ALLOWED_PORT_OK"))
	}))
	t.Cleanup(srvAllowed.Close)

	srvDenied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DENIED_PORT_SECRET"))
	}))
	t.Cleanup(srvDenied.Close)

	host, portAllowed, err := net.SplitHostPort(strings.TrimPrefix(srvAllowed.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_, portDenied, err := net.SplitHostPort(strings.TrimPrefix(srvDenied.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	auditFile := filepath.Join(auditDir, "egress.jsonl")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-port-scope",
		ScopeCIDRs:   []string{fmt.Sprintf("%s/32:%s", host, portAllowed)},
		AuditLogPath: auditFile,
	})

	// 1. WebFetch allows the scoped port and blocks the other port on the same IP.
	tools := withWebFetch(ctx, nil, "", "")
	wf := tools[len(tools)-1]

	rawOK, _ := json.Marshal(map[string]any{"url": srvAllowed.URL + "/ok"})
	resOK, err := wf.Call(ctx, rawOK, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch allowed port error: %v", err)
	}
	if resOK.IsError || !strings.Contains(resOK.Flatten(), "ALLOWED_PORT_OK") {
		t.Fatalf("WebFetch allowed port failed: isError=%v text=%q", resOK.IsError, resOK.Flatten())
	}

	rawDeny, _ := json.Marshal(map[string]any{"url": srvDenied.URL + "/secret"})
	resDeny, err := wf.Call(ctx, rawDeny, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch denied port error: %v", err)
	}
	if !resDeny.IsError || !strings.Contains(resDeny.Flatten(), "sandbox WebFetch blocked") {
		t.Fatalf("WebFetch denied port should have been blocked, got isError=%v text=%q", resDeny.IsError, resDeny.Flatten())
	}

	// 2. Panel wire dialer (RawHTTP / RaceHTTP / etc.) enforces the exact same port restriction.
	dial := wirePolicyDialFor(ctx, "RawHTTP", "rawhttp")
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, portAllowed))
	if err != nil {
		t.Fatalf("wirePolicyDialFor allowed port failed: %v", err)
	}
	_ = conn.Close()

	if c, err := dial(ctx, "tcp", net.JoinHostPort(host, portDenied)); err == nil {
		_ = c.Close()
		t.Fatal("wirePolicyDialFor denied port succeeded, want ErrEgressDenied")
	} else if !errors.Is(err, sandbox.ErrEgressDenied) {
		t.Fatalf("wirePolicyDialFor denied port err = %v, want ErrEgressDenied", err)
	}

	// 3. Audit log records deny_port for the refused port.
	f, err := os.Open(auditFile)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	var sawDenyPort bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e sandbox.EgressLogEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err == nil {
			if e.Decision == sandbox.EgressDecisionDenyPort && e.Protocol == "panel-rawhttp" {
				sawDenyPort = true
			}
		}
	}
	if !sawDenyPort {
		t.Fatalf("expected panel-rawhttp deny_port entry in %s", auditFile)
	}
}
