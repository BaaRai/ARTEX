package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/intercept"
)

// Onda-4 reviewer fix (ruling 1): an off-origin redirect hop sheds the WHOLE
// session identity — assessment UA plus every pinned engagement header —
// atomically. A same-origin hop keeps the face untouched, and headers the
// request itself owns when the identity never applied survive as before.

func redirectTestIdentity(t *testing.T) config.AssessmentIdentity {
	t.Helper()
	var ids map[string]config.AssessmentIdentity
	raw := `{"9":{"reference":"X9","origins":["https://target.example"],
		"headers":{"X-Engagement-Ref":"x9","Accept-Language":"pt-BR"}}}`
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatal(err)
	}
	return ids["9"]
}

func scopedHopRequest(url string, id config.AssessmentIdentity) *http.Request {
	r := httptest.NewRequest(http.MethodGet, url, nil)
	return r.WithContext(intercept.WithTargetScope(r.Context(),
		intercept.TargetScope{TaskID: "9", AssessmentIdentity: id}))
}

// cloneLikeClient mimics net/http: the redirect request starts as a header
// copy of the previous one (minus the hop-by-hop strips the client owns).
func cloneLikeClient(prev *http.Request, target string) *http.Request {
	nr := prev.Clone(prev.Context())
	nr.URL, _ = url.Parse(target)
	return nr
}

func TestAssessmentRedirectCheckShedsWholeIdentity(t *testing.T) {
	id := redirectTestIdentity(t)
	var saw struct{ ua, ref, lang string }
	check := assessmentRedirectCheck(func(req *http.Request, _ []*http.Request) error {
		saw.ua, saw.ref, saw.lang =
			req.Header.Get("User-Agent"), req.Header.Get("X-Engagement-Ref"), req.Header.Get("Accept-Language")
		return nil
	})

	prev := scopedHopRequest("https://target.example/p", id)
	if !intercept.ApplyTargetIdentity(prev) {
		t.Fatal("setup: identity must apply to the origin request")
	}

	// Same-origin hop: the identity face continues untouched.
	same := cloneLikeClient(prev, "https://target.example/q")
	if err := check(same, []*http.Request{prev}); err != nil {
		t.Fatal(err)
	}
	if saw.ua != id.UserAgent() || saw.ref != "x9" || saw.lang != "pt-BR" {
		t.Fatalf("same-origin hop shed identity: ua=%q ref=%q lang=%q", saw.ua, saw.ref, saw.lang)
	}

	// Off-origin hop: the entire identity comes off.
	out := cloneLikeClient(prev, "https://elsewhere.test/r")
	if err := check(out, []*http.Request{prev}); err != nil {
		t.Fatal(err)
	}
	if saw.ua != "" || saw.ref != "" || saw.lang != "" {
		t.Fatalf("off-origin hop kept identity: ua=%q ref=%q lang=%q", saw.ua, saw.ref, saw.lang)
	}

	// Explicit UA case: identity never applied; legacy behavior still sheds
	// the UA across origins but the caller's own headers are untouched.
	prev2 := scopedHopRequest("https://target.example/p2", id)
	prev2.Header.Set("User-Agent", "curl/8")
	prev2.Header.Set("X-Own", "v")
	out2 := cloneLikeClient(prev2, "https://elsewhere.test/r2")
	if err := check(out2, []*http.Request{prev2}); err != nil {
		t.Fatal(err)
	}
	if saw.ua != "" {
		t.Fatalf("explicit UA must still shed on origin change, got %q", saw.ua)
	}
	if got := out2.Header.Get("X-Own"); got != "v" {
		t.Fatalf("caller-owned header mutated: %q", got)
	}
}
