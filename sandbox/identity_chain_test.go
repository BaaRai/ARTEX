package sandbox_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// TestIdentityChainEmitterFilterShim walks the whole identity lane end to end:
// the emitter (intercept.IdentityEnvFor) builds the env from the task scope,
// the panel filter (sandbox.FilterPanelEnv) keeps exactly the ARTEX_IDENTITY_*
// names through its ARTEX_* ban, and the worker shim (identity.ApplyBinIdentity)
// turns the surviving env into per-bin argv flags gated on the argv's origins.
func TestIdentityChainEmitterFilterShim(t *testing.T) {
	var tas config.TaskUserAgents
	if err := json.Unmarshal([]byte(`{"1":{"reference":"FS-17","origins":["https://a.com"]}}`), &tas); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:             "t-1",
		AssessmentIdentity: tas["1"],
	})

	env := intercept.IdentityEnvFor(ctx)
	if env == nil {
		t.Fatal("emitter produced no env for a scoped task lane")
	}

	kvs := []string{"PATH=/usr/bin", "HOME=/root", "ARTEX_OTHER=1"}
	for k, v := range env {
		kvs = append(kvs, k+"="+v)
	}
	kept := sandbox.FilterPanelEnv(kvs)
	if kept[intercept.EnvIdentityUserAgent] != env[intercept.EnvIdentityUserAgent] {
		t.Fatalf("filter dropped the UA: %v", kept)
	}
	if kept[intercept.EnvIdentityOrigins] != env[intercept.EnvIdentityOrigins] {
		t.Fatalf("filter dropped the origins: %v", kept)
	}
	if _, ok := kept["ARTEX_OTHER"]; ok {
		t.Fatalf("filter kept a non-allowlisted ARTEX_* var: %v", kept)
	}

	out := identity.ApplyBinIdentity(
		kept[intercept.EnvIdentityUserAgent],
		kept[intercept.EnvIdentityOrigins],
		"nuclei", "-u", "https://a.com/x",
	)
	want := "User-Agent: ARTEX-Assessment/1.0 (engagement=FS-17)"
	found := false
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "-H" && out[i+1] == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("shim did not inject %q: %v", want, out)
	}

	out = identity.ApplyBinIdentity(
		kept[intercept.EnvIdentityUserAgent],
		kept[intercept.EnvIdentityOrigins],
		"nuclei", "-u", "https://b.com/x",
	)
	if len(out) != 3 {
		t.Fatalf("out-of-scope target should passthrough: %v", out)
	}
}
