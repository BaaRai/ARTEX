package intercept

import (
	"os"
	"testing"
	"time"

	"github.com/Rhodawk-AI/platform/db"
)

func TestMain(m *testing.M) {
	// Own database per package (#80), as in db, agent, server and evidence.
	db.SuffixTestDatabase("intercept")
	// A short poll keeps the cross-instance tests fast; production uses 2 s.
	targetPollInterval = 50 * time.Millisecond
	os.Exit(m.Run())
}
