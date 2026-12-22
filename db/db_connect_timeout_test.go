package db

import (
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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

// assertPGXIdentity parses dsn with the driver and checks that the fields a
// textual insertion could corrupt survive: user, password, database, host and
// application_name.
func assertPGXIdentity(t *testing.T, dsn string, want pgxConnIdentity) {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("pgx.ParseConfig(%q): %v", dsn, err)
	}
	got := pgxConnIdentity{
		Host:            cfg.Host,
		Port:            cfg.Port,
		Database:        cfg.Database,
		User:            cfg.User,
		Password:        cfg.Password,
		ApplicationName: cfg.RuntimeParams["application_name"],
	}
	if got != want {
		t.Fatalf("pgx parsed %q as %+v, want %+v", dsn, got, want)
	}
}

type pgxConnIdentity struct {
	Host, Database, User, Password, ApplicationName string
	Port                                            uint16
}

// withConnectTimeout appends connect_timeout to the query without re-encoding
// it, so the rest of the DSN reaches pgx byte for byte, and the result still
// parses to the same connection identity.
func TestWithConnectTimeout(t *testing.T) {
	const dsn = "postgres://artex:pw@db.example:5432/artex?sslmode=disable"
	got := withConnectTimeout(dsn, 30*time.Second)
	if want := dsn + "&connect_timeout=30"; got != want {
		t.Fatalf("withConnectTimeout = %q, want %q", got, want)
	}
	base := pgxConnIdentity{Host: "db.example", Port: 5432, Database: "artex", User: "artex", Password: "pw"}
	assertPGXIdentity(t, got, base)
	if cfg, _ := pgx.ParseConfig(got); cfg.ConnectTimeout != 30*time.Second {
		t.Fatalf("connect_timeout = %v, want 30s", cfg.ConnectTimeout)
	}

	// No query at all: the parameter introduces the '?'.
	const bare = "postgres://artex:pw@db.example:5432/artex"
	if got, want := withConnectTimeout(bare, time.Minute), bare+"?connect_timeout=60"; got != want {
		t.Fatalf("withConnectTimeout(%q) = %q, want %q", bare, got, want)
	}

	// The query is preserved verbatim: order, escapes and ';'-bearing values
	// are exactly what pgx will read.
	for _, tc := range []struct {
		dsn  string
		want pgxConnIdentity
	}{
		{"postgres://artex:pw@db.example:5432/artex?password=p%20w&sslmode=disable&ssl=true", pgxConnIdentity{Host: "db.example", Port: 5432, Database: "artex", User: "artex", Password: "p w"}},
		{"postgres://artex:pw@db.example:5432/artex?password=a;b&sslmode=disable", pgxConnIdentity{Host: "db.example", Port: 5432, Database: "artex", User: "artex", Password: "a;b"}},
		{"postgres://artex:pw@db.example:5432/artex?sslmode=disable&ssl=true", base},
	} {
		got := withConnectTimeout(tc.dsn, time.Minute)
		if want := tc.dsn + "&connect_timeout=60"; got != want {
			t.Fatalf("withConnectTimeout(%q) = %q, want %q", tc.dsn, got, want)
		}
		assertPGXIdentity(t, got, tc.want)
	}

	// '#' and '?' are data in pgx (inside userinfo and query values), not a
	// fragment: the parameter goes after them and the identity is unchanged.
	for _, tc := range []struct {
		dsn  string
		want pgxConnIdentity
	}{
		{"postgres://u:a#b@h/db", pgxConnIdentity{Host: "h", Port: 5432, Database: "db", User: "u", Password: "a#b"}},
		{"postgres://u:a?b@h/db", pgxConnIdentity{Host: "h", Port: 5432, Database: "db", User: "u", Password: "a?b"}},
		{"postgres://u:p@h/db?application_name=a#b", pgxConnIdentity{Host: "h", Port: 5432, Database: "db", User: "u", Password: "p", ApplicationName: "a#b"}},
		// A '#' with no '?' before it stays part of the database name; the
		// appended '?' then starts the query, and the name is unchanged.
		{"postgres://u:p@h/db#frag", pgxConnIdentity{Host: "h", Port: 5432, Database: "db#frag", User: "u", Password: "p"}},
	} {
		got := withConnectTimeout(tc.dsn, time.Minute)
		assertPGXIdentity(t, got, tc.want)
		if cfg, _ := pgx.ParseConfig(got); cfg.ConnectTimeout != time.Minute {
			t.Fatalf("%q: connect_timeout = %v, want 1m", got, cfg.ConnectTimeout)
		}
	}

	// A trailing separator is joined, not doubled: pgx rejects an empty pair.
	const trailing = "postgres://u:p@h/db?x=1&"
	if got, want := withConnectTimeout(trailing, time.Minute), "postgres://u:p@h/db?x=1&connect_timeout=60"; got != want {
		t.Fatalf("trailing separator = %q, want %q", got, want)
	}
	assertPGXIdentity(t, withConnectTimeout(trailing, time.Minute), pgxConnIdentity{Host: "h", Port: 5432, Database: "db", User: "u", Password: "p"})

	// A ';' is data inside a URL query value: it is not an option boundary.
	const semi = "postgres://u:p@h/db?password=a;b"
	if got, want := withConnectTimeout(semi, time.Minute), semi+"&connect_timeout=60"; got != want {
		t.Fatalf("semicolon = %q, want %q", got, want)
	}

	// Existing values are left alone, whatever their spelling or source.
	for _, raw := range []string{
		"sslmode=disable&connect_timeout=2",
		"sslmode=disable&connect%5Ftimeout=2",
		"sslmode=disable&connect_timeout=",
	} {
		d := "postgres://artex:pw@db.example:5432/artex?" + raw
		if got := withConnectTimeout(d, time.Minute); got != d {
			t.Fatalf("existing connect_timeout in %q rewritten: %s", raw, got)
		}
	}
	// PGCONNECT_TIMEOUT already bounds the connection; do not override it.
	t.Setenv("PGCONNECT_TIMEOUT", "7")
	if d := "postgres://artex:pw@db.example:5432/artex"; withConnectTimeout(d, time.Minute) != d {
		t.Fatalf("PGCONNECT_TIMEOUT=7 overridden")
	}
	t.Setenv("PGCONNECT_TIMEOUT", "")

	// The multi-host form is parsed by pgx (host list), not net/url.
	const multi = "postgres://artex:pw@h1:5432,h2:5432/artex?sslmode=disable"
	if got, want := withConnectTimeout(multi, time.Minute), multi+"&connect_timeout=60"; got != want {
		t.Fatalf("multi-host = %q, want %q", got, want)
	}
	assertPGXIdentity(t, withConnectTimeout(multi, time.Minute), pgxConnIdentity{Host: "h1", Port: 5432, Database: "artex", User: "artex", Password: "pw"})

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
