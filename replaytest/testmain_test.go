package replaytest

import (
	"fmt"
	"os"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// ripgrepGuard is the variable that stops the SDK from running an npm install of ripgrep from the
// network the first time a scripted Grep needs it. The tool isolation of the product, which
// sets it, is off under go test.
const ripgrepGuard = "NORMA_RIPGREP_NO_INSTALL"

// ripgrepGuardSet reports an error when the guard is not in force.
func ripgrepGuardSet() error {
	if os.Getenv(ripgrepGuard) == "" {
		return fmt.Errorf("%s is not set: a scripted Grep could install ripgrep from the network", ripgrepGuard)
	}
	return nil
}

// sharedDB is the package's database handle, nil when no database is
// configured (the tests that need one then skip, and the gate script fails on
// a skip).
var sharedDB *db.DB

// TestMain gives this package its own database, as the agent and server
// packages have theirs, and refuses to fall back to the operator's config file.
func TestMain(m *testing.M) {
	// With ARTEX_PG_DSN unset, db.DSN() would fall back to the config file, which
	// names the operator's own database. Tests must never use it.
	dbtest.MustIsolateFromConfigFile()
	if err := os.Setenv(ripgrepGuard, "1"); err != nil {
		fmt.Fprintf(os.Stderr, "replaytest: %v\n", err)
		os.Exit(1)
	}
	db.SuffixTestDatabase("replay")
	if dsn, _, err := db.DSN(); err == nil {
		d, err := db.Open(dsn)
		if err != nil {
			if os.Getenv("ARTEX_PG_DSN") != "" {
				fmt.Fprintf(os.Stderr, "replaytest: ARTEX_PG_DSN is set but the database is unusable: %v\n", err)
				os.Exit(1)
			}
		} else {
			sharedDB = d
		}
	}
	code := m.Run()
	if sharedDB != nil {
		if err := sharedDB.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "replaytest: closing the database: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}
	os.Exit(code)
}
