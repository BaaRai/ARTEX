package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type captureRunner struct{ got []sandbox.ExecRequest }

func (r *captureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.got = append(r.got, req)
	return sandbox.ExecResponse{}, nil
}

func (r *captureRunner) CancelExec(context.Context, string, string) error { return nil }

func captureTestCert(t *testing.T, isCA bool) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "capture test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func writeCaptureTestFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecInSandboxCarriesCaptureCA(t *testing.T) {
	ca, _ := captureTestCert(t, true)
	path, token := writeCaptureTestFile(t, ca), "capture-token"
	runner := &captureRunner{}
	old := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(old) })
	SetSandboxExecutor(&SandboxExecutor{
		Mode: sandbox.ModeRequired, Runner: runner,
		CaptureSnapshot: func() (string, string) { return path, token },
	})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "cap-exec"})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	token = ""
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
		t.Fatal("capture on without a token succeeded")
	}
	path = ""
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.got) != 2 {
		t.Fatalf("runner received %d requests, want 2", len(runner.got))
	}
	if got := runner.got[0].Capture; got == nil || got.CACertPEM != ca || got.Token != "capture-token" {
		t.Fatalf("capture on: state = %+v, want CA and token", got)
	}
	if got := runner.got[1].Capture; got != nil {
		t.Fatalf("capture off: state = %+v, want nil", got)
	}
}

// Each exec reads one capture snapshot. The callback toggles capture off after
// the first snapshot, so the next request must carry explicit off rather than a
// CA and token assembled from separate reads.
func TestExecInSandboxCarriesCaptureSnapshot(t *testing.T) {
	ca, _ := captureTestCert(t, true)
	caPath := writeCaptureTestFile(t, ca)
	captureOn, calls := true, 0
	runner := &captureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner, CaptureSnapshot: func() (string, string) {
		calls++
		if !captureOn {
			return "", ""
		}
		captureOn = false
		return caPath, "capture-token"
	}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "cap-exec"})

	for range 2 {
		if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("CaptureState called %d times for two requests, want once per request", calls)
	}
	if len(runner.got) != 2 {
		t.Fatalf("%d exec requests", len(runner.got))
	}
	if got := runner.got[0].Capture; got == nil || got.CACertPEM != ca || got.Token != "capture-token" {
		t.Fatalf("capture on: Capture = %+v, want the CA and token", got)
	}
	if got := runner.got[1].Capture; got != nil {
		t.Fatalf("capture off: Capture = %+v, want none", got)
	}
}

func TestExecInSandboxRejectsInvalidCaptureBeforeRunner(t *testing.T) {
	ca, _ := captureTestCert(t, true)
	leaf, _ := captureTestCert(t, false)
	_, key := captureTestCert(t, true)
	missing := filepath.Join(t.TempDir(), "missing.pem")
	old := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(old) })
	for _, tc := range []struct {
		name, path, token string
	}{
		{name: "garbage PEM", path: writeCaptureTestFile(t, "not a certificate"), token: "capture-token"},
		{name: "non-CA certificate", path: writeCaptureTestFile(t, leaf), token: "capture-token"},
		{name: "private key block", path: writeCaptureTestFile(t, key), token: "capture-token"},
		{name: "unreadable path", path: missing, token: "capture-token"},
		{name: "invalid token", path: writeCaptureTestFile(t, ca), token: "bad token"},
		{name: "inconsistent snapshot", path: missing, token: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &captureRunner{}
			unavailable := false
			SetSandboxExecutor(&SandboxExecutor{
				Mode: sandbox.ModeRequired, Runner: runner,
				CaptureSnapshot: func() (string, string) { return tc.path, tc.token },
				OnUnavailable:   func(string, error) { unavailable = true },
			})
			ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "cap-invalid"})
			if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
				t.Fatal("invalid capture state succeeded")
			}
			if len(runner.got) != 0 {
				t.Fatalf("runner received %d requests, want none", len(runner.got))
			}
			if unavailable {
				t.Fatal("invalid local capture state triggered OnUnavailable")
			}
		})
	}
}
