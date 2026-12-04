package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// TestReadGlobalProxy pins review blocker 2: the global_proxy setting read
// must report failures through the sentinel instead of silently degrading
// the operator's configured egress transport to a direct dial.

type fakeSettingGetter struct {
	val string
	ok  bool
	err error
}

func (f fakeSettingGetter) GetSetting(string) (string, bool, error) {
	return f.val, f.ok, f.err
}

func TestReadGlobalProxy(t *testing.T) {
	up, err := readGlobalProxy(fakeSettingGetter{val: " http://proxy:3128 ", ok: true})
	if err != nil || up != "http://proxy:3128" {
		t.Fatalf("ok read = %q, %v; want trimmed URL, nil", up, err)
	}
	up, err = readGlobalProxy(fakeSettingGetter{})
	if err != nil || up != "" {
		t.Fatalf("missing row = %q, %v; want empty, nil", up, err)
	}
	_, err = readGlobalProxy(fakeSettingGetter{err: errors.New("db down")})
	if err == nil || !errors.Is(err, errGlobalProxyRead) {
		t.Fatalf("read failure must fail closed on the sentinel, got %v", err)
	}
	if !errors.Is(errors.Join(nil, errGlobalProxyRead), errGlobalProxyRead) {
		t.Fatal("sentinel must survive errors.Join (taskSandboxRunInfoChecked path)")
	}
}

// TestSetGlobalProxySizeCap: the Settings entry point must enforce the same
// byte cap as the exec wire and the per-task proxy. A value accepted here
// but rejected downstream is an unusable poison pill: it disables every
// sandboxed exec while the UI still shows the proxy as configured.
func TestSetGlobalProxySizeCap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()
	oversized := "http://proxy-" + strings.Repeat("a", sandbox.MaxUpstreamURLBytes) + ".test:3128"
	if err := m.SetGlobalProxy(oversized); err == nil {
		t.Fatal("oversized global_proxy must be rejected at entry, not poison execs later")
	}
	// Just below the cap: the shape rules (scheme/host) are unchanged.
	body := strings.Repeat("b", sandbox.MaxUpstreamURLBytes-len("http://proxy-.test:3128"))
	ok := fmt.Sprintf("http://proxy-%s.test:3128", body)
	if err := m.SetGlobalProxy(ok); err != nil {
		t.Fatalf("within-cap URL rejected: %v", err)
	}
	if err := m.SetGlobalProxy(""); err != nil {
		t.Fatalf("clear: %v", err)
	}
}
