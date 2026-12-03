package server

import (
	"errors"
	"testing"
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
