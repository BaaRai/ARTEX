package traffic

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// realBodies is a sample of bodies captured by a live install, used to keep the
// ratio claim honest: a change that shrinks the index must be measured against
// what the tool actually recorded, not only against fixtures.
type realBody struct {
	CT   string `json:"ct"`
	Body string `json:"body"`
}

func loadRealBodies(t *testing.T) []realBody {
	t.Helper()
	path := os.Getenv("ARTEX_REAL_BODIES")
	if path == "" {
		t.Skip("set ARTEX_REAL_BODIES to a JSON sample to run this comparison")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	var out []realBody
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("parse sample: %v", err)
	}
	return out
}

func TestIndexTextForRealBodiesRatio(t *testing.T) {
	sample := loadRealBodies(t)

	var rawBytes, indexedBytes int
	var htmlCount int
	for _, s := range sample {
		body, err := base64.StdEncoding.DecodeString(s.Body)
		if err != nil {
			t.Fatalf("decode sample body: %v", err)
		}
		rawBytes += len(body)
		indexed := indexTextFor(body, s.CT)
		indexedBytes += len(indexed)
		if looksLikeHTML(body, s.CT) {
			htmlCount++
		}
	}
	if rawBytes == 0 {
		t.Fatal("empty sample")
	}
	ratio := float64(indexedBytes) / float64(rawBytes)
	t.Logf("sample=%d html=%d raw=%d indexed=%d ratio=%.1f%%",
		len(sample), htmlCount, rawBytes, indexedBytes, ratio*100)

	// The measurement that motivated the change was 29% of the original size on
	// HTML-heavy captures. Anything near parity means the extraction stopped
	// working and the index would grow back.
	if htmlCount > 0 && ratio > 0.6 {
		t.Errorf("indexed text is %.0f%% of the raw bytes; expected well under 60%% on a sample with %d HTML bodies",
			ratio*100, htmlCount)
	}
}
