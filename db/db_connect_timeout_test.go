package db

import (
	"net/url"
	"testing"
	"time"
)

// A stalled connect must be bounded while starting, so an unreachable database
// is reported instead of leaving the process waiting (#1874).
func TestStartupConnectTimeoutDefaultAndOverride(t *testing.T) {
	t.Setenv(startupConnectTimeoutEnv, "")
	if got := StartupConnectTimeout(); got != DefaultStartupConnectTimeout {
		t.Fatalf("default = %v, want %v", got, DefaultStartupConnectTimeout)
	}
	for raw, want := range map[string]time.Duration{
		"30s":    30 * time.Second,
		"2m":     2 * time.Minute,
		"5":      5 * time.Second,
		"1500ms": 1500 * time.Millisecond,
		// Invalid, zero and negative values keep the default rather than
		// removing the bound.
		"0":    DefaultStartupConnectTimeout,
		"-3s":  DefaultStartupConnectTimeout,
		"soon": DefaultStartupConnectTimeout,
		"0.1":  DefaultStartupConnectTimeout,
		"  ":   DefaultStartupConnectTimeout,
	} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(startupConnectTimeoutEnv, raw)
			if got := StartupConnectTimeout(); got != want {
				t.Fatalf("%q = %v, want %v", raw, got, want)
			}
		})
	}
}

// withConnectTimeout fills the driver's connect_timeout only when the DSN does
// not already set one, and never touches a DSN it cannot parse as a URL.
func TestWithConnectTimeout(t *testing.T) {
	const dsn = "postgres://artex:pw@db.example:5432/artex?sslmode=disable"
	got := withConnectTimeout(dsn, 30*time.Second)
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("connect_timeout") != "30" || q.Get("sslmode") != "disable" {
		t.Fatalf("query = %v, want connect_timeout=30 and sslmode kept", q)
	}
	if u.Host != "db.example:5432" || u.User.String() != "artex:pw" {
		t.Fatalf("withConnectTimeout changed the DSN: %s", got)
	}

	// A sub-second bound rounds up: 0 would mean "no timeout" to the driver.
	if q, _ := url.Parse(withConnectTimeout(dsn, 300*time.Millisecond)); q.Query().Get("connect_timeout") != "1" {
		t.Fatalf("connect_timeout = %q, want 1", q.Query().Get("connect_timeout"))
	}

	// An operator's own value wins.
	if got := withConnectTimeout(dsn+"&connect_timeout=2", time.Minute); got != dsn+"&connect_timeout=2" {
		t.Fatalf("existing connect_timeout rewritten: %s", got)
	}

	// Key/value DSN form and an empty timeout are left as they are.
	for _, d := range []string{"host=db.example port=5432 dbname=artex", ""} {
		if got := withConnectTimeout(d, time.Minute); got != d {
			t.Fatalf("withConnectTimeout(%q) = %q, want unchanged", d, got)
		}
	}
	if got := withConnectTimeout(dsn, 0); got != dsn {
		t.Fatalf("zero timeout changed the DSN: %s", got)
	}
}
