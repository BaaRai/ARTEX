package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExactHostGrantDoesNotCoverSiblingOrParent(t *testing.T) {
	grants := []db.ScopeEgress{{Kind: "exact_host", Value: "a.example.test"}}
	exact := &checkedTarget{Target: Target{Kind: TargetDomain, Host: "a.example.test"}}
	if !scopeGrantCover(grants, exact) {
		t.Fatal("exact host not covered")
	}
	for _, host := range []string{"b.example.test", "example.test", "www.a.example.test"} {
		if scopeGrantCover(grants, &checkedTarget{Target: Target{Kind: TargetDomain, Host: host}}) {
			t.Fatalf("exact grant covered %s", host)
		}
	}
}
