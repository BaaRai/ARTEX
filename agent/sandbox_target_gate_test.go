package agent

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxedWebFetchHonorsHostnamePin is a regression test for the sandbox
// dialer conflating "what address do we dial" with "what identity does the
// target gate check". Before the fix, ARTEX_SANDBOX=required mode resolved
// the target hostname and handed PinnedDialer the resolved IP instead of the
// hostname: an operator approval granted for the hostname (exactly how an
// approval is granted today, by hostname) could never match a pin check that
// only ever saw a literal IP, so a previously-approved, gated WebFetch call
// failed under sandbox mode even though the identical call succeeds with the
// sandbox off.
func TestSandboxedWebFetchHonorsHostnamePin(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("SANDBOXED_PIN_OK")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("sandboxed pin probe", "prove a hostname pin is honored under ARTEX_SANDBOX=required", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	// httptest.NewServer always binds 127.0.0.1 specifically, but "localhost"
	// resolves to whichever loopback family the host's resolver lists first -
	// 127.0.0.1 here, ::1 on some CI runners - and only one of them has
	// anything listening. Approval (pinTarget/Decide, below) still resolves
	// "localhost" for real through the OS resolver, which always succeeds one
	// way or another and - since the fix under test makes the gate check
	// hostname-based, not IP-based - doesn't need to agree with what's
	// actually dialed. The dial itself does need to land on the real
	// listener, so pin the sandbox's own resolution of "localhost" (the seam
	// sandbox.WithResolver provides) to the server's actual bound address,
	// independent of the host's resolver order.
	srvIP, _, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	scope := gatedScope(t, d, taskID)
	pinTarget(t, d, scope, target+"/ok") // approves the request by hostname, as the decide API does

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		ScopeCIDRs:   []string{srvAddr.String() + "/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"localhost": srvAddr.String()}))

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if isErr || !strings.Contains(body, "SANDBOXED_PIN_OK") {
		t.Fatalf("sandboxed WebFetch to a hostname-approved target: isError=%v body=%q, want the pin to be honored", isErr, body)
	}
}
