package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// GateDomainLookup decides the panel-side DNS lookup of a name a tool has just
// declared (#1025): a name nothing approves is dropped without a lookup — its
// labels are an exfil channel like any other connection — and a name the gate
// covers (a pin, an egress grant) is allowed and resolved once by the check.
func TestGateDomainLookup(t *testing.T) {
	newGated := func(t *testing.T) *gateFixture {
		t.Helper()
		g := newGate(t)
		g.res.set("lab.test", "203.0.113.9")
		return g
	}

	t.Run("gate off allows at once", func(t *testing.T) {
		g := newGated(t)
		off := g.scope
		off.Enabled = func() bool { return false }
		if res := GateDomainLookup(WithTargetScope(context.Background(), off), "insert_assets", "unapproved.example"); res.Code != "" {
			t.Fatalf("gate off: %+v, want an empty result", res)
		}
		if g.res.total() != 0 {
			t.Fatalf("%d lookups with the gate off, want none", g.res.total())
		}
	})

	t.Run("no scope in ctx allows at once", func(t *testing.T) {
		if res := GateDomainLookup(context.Background(), "insert_assets", "unapproved.example"); res.Code != "" {
			t.Fatalf("no scope: %+v, want an empty result", res)
		}
	})

	t.Run("unapproved name is dropped unresolved", func(t *testing.T) {
		g := newGated(t)
		res := GateDomainLookup(g.ctx(), "insert_assets", "exfil.unapproved.example")
		if res.Code != TargetApprovalPending {
			t.Fatalf("unapproved name: %+v, want %s", res, TargetApprovalPending)
		}
		if res.Host != "exfil.unapproved.example" {
			t.Fatalf("dropped target = %q, want the name as declared", res.Host)
		}
		// The core of #1025: the panel resolver must not have seen the name.
		if n := g.res.total(); n != 0 {
			t.Fatalf("%d lookups for an unapproved name, want none", n)
		}
	})

	t.Run("block rule wins before any lookup", func(t *testing.T) {
		g := newGated(t)
		g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example", Note: "out of scope"}}
		res := GateDomainLookup(g.ctx(), "insert_assets", "blocked.example")
		if res.Code != TargetRuleBlocked {
			t.Fatalf("block-ruled name: %+v, want %s", res, TargetRuleBlocked)
		}
		if n := g.res.total(); n != 0 {
			t.Fatalf("%d lookups for a block-ruled name, want none", n)
		}
	})

	t.Run("pinned name is allowed and resolved once", func(t *testing.T) {
		g := newGated(t)
		g.pin("lab.test", 0, "203.0.113.9")
		if res := GateDomainLookup(g.ctx(), "insert_assets", "lab.test"); res.Code != "" {
			t.Fatalf("pinned name: %+v, want an empty result", res)
		}
		if n := g.res.total(); n != 1 {
			t.Fatalf("%d lookups for a pinned name, want the check's own one", n)
		}
	})

	t.Run("egress grant covers the name", func(t *testing.T) {
		g := newGated(t)
		g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}
		if res := GateDomainLookup(g.ctx(), "insert_assets", "lab.test"); res.Code != "" {
			t.Fatalf("granted name: %+v, want an empty result", res)
		}
	})

	t.Run("name is normalized like every target", func(t *testing.T) {
		g := newGated(t)
		g.pin("lab.test", 0, "203.0.113.9")
		if res := GateDomainLookup(g.ctx(), "insert_assets", "  Lab.Test. "); res.Code != "" {
			t.Fatalf("mixed-case pinned name: %+v, want an empty result", res)
		}
	})

	t.Run("unreadable name fails closed", func(t *testing.T) {
		g := newGated(t)
		if res := GateDomainLookup(g.ctx(), "insert_assets", "   "); res.Code != TargetGateUnavailable {
			t.Fatalf("empty name: %+v, want %s", res, TargetGateUnavailable)
		}
	})

	t.Run("scope without a gate fails closed", func(t *testing.T) {
		g := newGated(t)
		scope := g.scope
		scope.Interceptor = nil
		res := GateDomainLookup(WithTargetScope(context.Background(), scope), "insert_assets", "lab.test")
		if res.Code != TargetGateUnavailable {
			t.Fatalf("no gate on the scope: %+v, want %s", res, TargetGateUnavailable)
		}
	})
}
