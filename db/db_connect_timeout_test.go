package db

import (
	"math"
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
		// Values that would overflow a time.Duration keep the default instead
		// of wrapping to a negative bound.
		"9223372037":               DefaultStartupConnectTimeout, // seconds * time.Second overflows int64
		"2562047h47m16.854775807s": DefaultStartupConnectTimeout, // time.Duration max
		"100000h":                  DefaultStartupConnectTimeout,
	} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(startupConnectTimeoutEnv, raw)
			if got := StartupConnectTimeout(); got != want {
				t.Fatalf("%q = %v, want %v", raw, got, want)
			}
		})
	}
	// The cap itself is still accepted.
	t.Setenv(startupConnectTimeoutEnv, "24h")
	if got := StartupConnectTimeout(); got != maxStartupConnectTimeout {
		t.Fatalf("24h = %v, want %v", got, maxStartupConnectTimeout)
	}
}

// withConnectTimeout appends connect_timeout to the raw query without
// re-encoding it, so the rest of the DSN reaches pgx byte for byte.
func TestWithConnectTimeout(t *testing.T) {
	const dsn = "postgres://artex:pw@db.example:5432/artex?sslmode=disable"
	got := withConnectTimeout(dsn, 30*time.Second)
	if want := dsn + "&connect_timeout=30"; got != want {
		t.Fatalf("withConnectTimeout = %q, want %q", got, want)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "db.example:5432" || u.User.String() != "artex:pw" {
		t.Fatalf("withConnectTimeout changed the DSN: %s", got)
	}

	// No query at all: the parameter introduces the '?'.
	const bare = "postgres://artex:pw@db.example:5432/artex"
	if got, want := withConnectTimeout(bare, time.Minute), bare+"?connect_timeout=60"; got != want {
		t.Fatalf("withConnectTimeout(%q) = %q, want %q", bare, got, want)
	}

	// The query is preserved verbatim: order, escapes and ';'-bearing values
	// are exactly what pgx will read.
	for _, raw := range []string{
		"password=p%20w&sslmode=disable&ssl=true", // re-encode would reorder and turn %20 into '+'
		"password=a;b&sslmode=disable",            // url.Query() would drop password=a;b
		"sslmode=disable&ssl=true",
	} {
		d := "postgres://artex:pw@db.example:5432/artex?" + raw
		if got, want := withConnectTimeout(d, time.Minute), d+"&connect_timeout=60"; got != want {
			t.Fatalf("withConnectTimeout(%q) = %q, want %q", d, got, want)
		}
	}

	// The parameter may hide in a ';' separated tail, be escaped, or be empty;
	// all count as already set.
	for _, raw := range []string{
		"sslmode=disable&connect_timeout=2",
		"sslmode=disable;connect_timeout=2",
		"sslmode=disable&connect%5Ftimeout=2",
		"sslmode=disable&connect_timeout=",
	} {
		d := "postgres://artex:pw@db.example:5432/artex?" + raw
		if got := withConnectTimeout(d, time.Minute); got != d {
			t.Fatalf("existing connect_timeout in %q rewritten: %s", raw, got)
		}
	}

	// A multi-host URL is rejected by net/url but accepted by pgx; the
	// parameter is still appended, and before any '#' fragment.
	const multi = "postgres://artex:pw@h1:5432,h2:5432/artex?sslmode=disable"
	if got, want := withConnectTimeout(multi, time.Minute), multi+"&connect_timeout=60"; got != want {
		t.Fatalf("multi-host = %q, want %q", got, want)
	}
	const withFragment = "postgres://artex:pw@h1:5432,h2:5432/artex?sslmode=disable#frag"
	if got, want := withConnectTimeout(withFragment, time.Minute), "postgres://artex:pw@h1:5432,h2:5432/artex?sslmode=disable&connect_timeout=60#frag"; got != want {
		t.Fatalf("fragment = %q, want %q", got, want)
	}
	const bareFragment = "postgres://artex:pw@db.example:5432/artex#frag"
	if got, want := withConnectTimeout(bareFragment, time.Minute), "postgres://artex:pw@db.example:5432/artex?connect_timeout=60#frag"; got != want {
		t.Fatalf("bare fragment = %q, want %q", got, want)
	}

	// A sub-second bound rounds up: 0 would mean "no timeout" to the driver.
	if got, want := withConnectTimeout(dsn, 300*time.Millisecond), dsn+"&connect_timeout=1"; got != want {
		t.Fatalf("sub-second = %q, want %q", got, want)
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
	// An overflowing timeout is dropped rather than written as a negative.
	if got := withConnectTimeout(dsn, time.Duration(math.MaxInt64)); got != dsn {
		t.Fatalf("max timeout changed the DSN: %s", got)
	}
}
