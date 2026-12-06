package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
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

	scope := gatedScope(t, d, taskID)
	pinTarget(t, d, scope, target+"/ok") // approves the request by hostname, as the decide API does

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		// "localhost" resolution order is environment-dependent: this sandbox
		// resolves it to 127.0.0.1 first, but some CI runners resolve it to
		// ::1 first. Allow both loopback forms so the test exercises the
		// hostname-pin behavior under test, not the host's resolver order.
		ScopeCIDRs: []string{"127.0.0.1/32", "::1/128"},
	})

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if isErr || !strings.Contains(body, "SANDBOXED_PIN_OK") {
		t.Fatalf("sandboxed WebFetch to a hostname-approved target: isError=%v body=%q, want the pin to be honored", isErr, body)
	}
}
