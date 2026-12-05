package detectvalidate

import (
	"testing"
	"time"
)

func TestStandardNamesItsIngestionDelay(t *testing.T) {
	if got := NewStandard(nil, nil, Options{}).IngestDelay(); got != 10*time.Minute {
		t.Fatalf("default ingestion delay = %s", got)
	}
	if got := NewStandard(nil, nil, Options{MinAge: 3 * time.Minute}).IngestDelay(); got != 3*time.Minute {
		t.Fatalf("configured ingestion delay = %s", got)
	}
}
