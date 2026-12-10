package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

type captureRunner struct{ got []sandbox.ExecRequest }

func (r *captureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.got = append(r.got, req)
	return sandbox.ExecResponse{}, nil
}

// Each exec request carries the recording CA while capture is on, and no
// capture state while it is off.
func TestExecInSandboxCarriesCaptureCA(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(caPath, []byte(pem), 0o644); err != nil {
		t.Fatal(err)
	}
	captureOn := true
	runner := &captureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner, CaptureCACert: func() string {
		if captureOn {
			return caPath
		}
		return ""
	}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "cap-exec"})

	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	captureOn = false
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.got) != 2 {
		t.Fatalf("%d exec requests", len(runner.got))
	}
	if c := runner.got[0].Capture; c == nil || c.CACertPEM != pem {
		t.Fatalf("capture on: Capture = %+v, want the CA", c)
	}
	if c := runner.got[1].Capture; c != nil {
		t.Fatalf("capture off: Capture = %+v, want none", c)
	}
}
