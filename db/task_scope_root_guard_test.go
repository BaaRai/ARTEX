package db

import (
	"strings"
	"testing"
)

// TestSubdomainRootGuard pins the onda-21 ghost-host guard: 'subdomain' scope
// writes must sit under a root_domain already declared by the task. Bootstrap
// tasks (no roots yet) accept anything; roots, non-domain kinds and auto-scopes
// bypass the check. bet065.bet resurfaced three times inside task 24 — after
// this guard it dies at the write instead of in the operator's scope card.
func TestSubdomainRootGuard(t *testing.T) {
	dsn := scratchDSN(t, "scope_root_guard")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('guard fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('guard', 'guard', 'guard', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	as := d.Assets()

	// Bootstrap: no roots declared yet → anything goes.
	if _, err := as.AddAgentScope(taskID, "subdomain", "first-look.example", "", "agent"); err != nil {
		t.Errorf("bootstrap subdomain rejected: %v", err)
	}

	// Declare the roots through the operator path.
	if _, err := as.AddOperatorScope(taskID, "root_domain", "nexo.com", "seed"); err != nil {
		t.Fatalf("seed root nexo.com: %v", err)
	}
	if _, err := as.AddOperatorScope(taskID, "root_domain", "dnexo.net", "seed"); err != nil {
		t.Fatalf("seed root dnexo.net: %v", err)
	}

	okCases := []struct{ kind, value string }{
		{"subdomain", "platform.nexo.com"}, // under root
		{"subdomain", "deep.x.dnexo.net"},  // under second root, nested
		{"subdomain", "nexo.com"},          // equal to a root is allowed
		{"subdomain", "WWW.NEXO.COM"},      // case-insensitive
		{"ip", "192.0.2.5"},                // non-domain kind bypasses
	}
	for _, c := range okCases {
		if _, err := as.AddOperatorScope(taskID, c.kind, c.value, "ok case"); err != nil {
			t.Errorf("%s %q rejected: %v", c.kind, c.value, err)
		}
	}

	badCases := []struct {
		add   func() error
		value string
	}{
		{func() error { _, err := as.AddOperatorScope(taskID, "subdomain", "bet065.bet", "ghost"); return err }, "bet065.bet"},
		{func() error { _, err := as.AddAgentScope(taskID, "subdomain", "https", "", "agent"); return err }, "https"},
	}
	for _, c := range badCases {
		err := c.add()
		if err == nil || !strings.Contains(err.Error(), "not under any root domain") {
			t.Errorf("%s: want 'not under any root domain' error, got %v", c.value, err)
		}
	}

	// Auto-scopes bypass the guard: a host discovered in the task's own traffic
	// is real egress even off-root; the turbo coverage seeding keeps it out of
	// the frontier instead of blocking the write.
	if err := as.AddAutoScope(taskID, "subdomain", "ghost-of-nexo.example", "", ""); err != nil {
		t.Errorf("auto off-root subdomain rejected: %v", err)
	}
}
