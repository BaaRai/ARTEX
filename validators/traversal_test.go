package validators

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"testing"
)

// The exact probe shapes: the marker replaces the last segment (keeping its
// separator), the dots variant names a file, and the query value is encoded once.
func TestBuildTravProbesShape(t *testing.T) {
	probes := buildTravProbes(getSnapshot("http://t.example/files/doc?ref=1"))
	want := []string{
		"http://t.example/files/..%2f..%2f..%2fetc%2fpasswd?ref=1",
		"http://t.example/files/....//....//....//etc/passwd?ref=1",
		"http://t.example/files/doc?ref=..%2F..%2F..%2Fetc%2Fpasswd",
	}
	if len(probes) != len(want) {
		t.Fatalf("got %d probes, want %d", len(probes), len(want))
	}
	for i, p := range probes {
		if p.snap.URL != want[i] {
			t.Errorf("probe %d (%s) URL = %q, want %q", i, p.label, p.snap.URL, want[i])
		}
	}
}

// TP via the query candidate: ?file= is joined onto the document root, so the
// decoded ../../../etc/passwd reaches /etc/passwd (a double-encoded ..%252f
// never would).
func TestValidateTraversalConfirmsViaQueryParam(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if path.Join("/srv/www/files", r.URL.Query().Get("file")) == "/etc/passwd" {
			fmt.Fprint(w, passwdBody)
			return
		}
		fmt.Fprint(w, "no file\n")
	})
	res := ValidateTraversal(context.Background(), testClient(), getSnapshot(cs.URL+"/view?file=doc.txt"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed via the query probe", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 6 {
		t.Fatalf("target received %d requests; want 6 (confirmed on the third probe)", n)
	}
}
