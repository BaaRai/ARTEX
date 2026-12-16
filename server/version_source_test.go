package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// GET /api/version/source is the AGPL §13 source-disclosure route. Anyone who
// interacts with a deployed build must be able to fetch its source offer, so
// it answers 200 with the repo/license/commit JSON and NO session: the test
// drives the same middleware chain production wires up (cors → requireAuth →
// requirePerm → apiRoutes mux) over a bare Server, which needs no database —
// route registration only records closures.
func TestVersionSourcePublicNoToken(t *testing.T) {
	s := &Server{}
	h := cors(s.requireAuth(s.requirePerm(s.apiRoutes())))

	r := httptest.NewRequest(http.MethodGet, "/api/version/source", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/version/source without token: status = %d, want 200; body %q", w.Code, w.Body.String())
	}
	var body struct {
		Repo    string `json:"repo"`
		License string `json:"license"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not valid JSON: %v; body %q", err, w.Body.String())
	}
	if body.Repo != sourceRepoURL {
		t.Errorf("repo = %q, want %q", body.Repo, sourceRepoURL)
	}
	if body.License != "AGPL-3.0" {
		t.Errorf("license = %q, want AGPL-3.0", body.License)
	}
	if body.Commit == "" {
		t.Error("commit is empty: the disclosure must name the build's source revision")
	}
}

// The exemption must be scoped to this one route: without a token an
// authenticated neighbour on the same mux stays denied, proving requireAuth
// did not stop enforcing sessions elsewhere.
func TestVersionSourceExemptionIsScoped(t *testing.T) {
	s := &Server{}
	h := cors(s.requireAuth(s.requirePerm(s.apiRoutes())))

	r := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code == http.StatusOK {
		t.Fatalf("GET /api/stats without token: status = 200, want a non-200 denial; body %q", w.Body.String())
	}
}
