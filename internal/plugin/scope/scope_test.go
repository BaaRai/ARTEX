package scope

import (
	"testing"

	"github.com/Autumn-27/artex/internal/plugin/store"
)

func TestCheckPrecedence(t *testing.T) {
	m := New([]store.ScopeRule{
		{ID: 1, RuleType: "allow_domain", Pattern: "example.com"},
		{ID: 2, RuleType: "allow_url", Pattern: "https://partner.test/api"},
		{ID: 3, RuleType: "deny_domain", Pattern: "admin.example.com"},
		{ID: 4, RuleType: "deny_path", Pattern: "/logout"},
		{ID: 5, RuleType: "ignored_vendor", Pattern: "ignored.test"},
	})
	cases := []struct{ url, want string }{
		{"https://api.example.com/v1/users", InScope},
		{"example.com", InScope},
		{"https://sub.example.com:8443/x", InScope},
		{"https://admin.example.com/", OutOfScope},
		{"https://example.com/logout?next=1", OutOfScope},
		{"https://partner.test/api/x", InScope},
		{"https://partner.test/other", OutOfScope},
		{"https://ignored.test/", IgnoredVendor},
		{"https://sub.ignored.test/", IgnoredVendor},
		{"https://other.test/", OutOfScope},
	}
	for _, c := range cases {
		if got := m.Check(c.url).Status; got != c.want {
			t.Errorf("Check(%q) = %s, want %s", c.url, got, c.want)
		}
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	m := New([]store.ScopeRule{
		{RuleType: "allow_domain", Pattern: "example.com"},
		{RuleType: "deny_domain", Pattern: "admin.example.com"},
	})
	v := m.Check("https://admin.example.com/")
	if v.Status != OutOfScope || v.RuleID != 0 {
		t.Fatalf("deny must win over allow: %+v", v)
	}
}

func TestNoAllowRulesAuthorizesNothing(t *testing.T) {
	m := New([]store.ScopeRule{{RuleType: "deny_domain", Pattern: "x.test"}})
	if got := m.Check("https://anything.test/").Status; got != OutOfScope {
		t.Fatalf("empty allowlist must authorize nothing, got %s", got)
	}
}

func TestUnparseableTarget(t *testing.T) {
	m := New(nil)
	if got := m.Check("http://[::1").Status; got != OutOfScope {
		t.Fatalf("unparseable target must be out of scope, got %s", got)
	}
}
