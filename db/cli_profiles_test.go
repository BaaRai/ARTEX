package db

import (
	"fmt"
	"testing"
	"time"
)

// The subscription-CLI formats ('claude-cli', 'antigravity-cli') carry no key and no
// URL: they must pass the format CHECK, round-trip, and still enter the failover pool.
func TestCLIProfilesAreKeylessAndPooled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	for _, format := range []string{"claude-cli", "antigravity-cli"} {
		id, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("t-%s-%d", format, time.Now().UnixNano()), Format: format, Model: "test-model"})
		if err != nil {
			t.Fatalf("%s: save: %v", format, err)
		}
		defer deleteTestProfile(t, d, id)
		p, err := d.ProfileByID(id)
		if err != nil || p == nil || p.Format != format || p.Model != "test-model" || p.APIKey != "" || p.BaseURL != "" {
			t.Fatalf("%s: round trip = %+v, %v", format, p, err)
		}
		pool, err := d.PoolProfiles()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range pool {
			found = found || m.ID == id
		}
		if !found {
			t.Errorf("%s: keyless CLI profile missing from the failover pool", format)
		}
	}
}
