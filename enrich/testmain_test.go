package enrich

import (
	"os"
	"testing"

	"github.com/Rhodawk-AI/platform/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
