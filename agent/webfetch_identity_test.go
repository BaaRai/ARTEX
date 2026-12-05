package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// Onda 4.1: the WebFetch lane (norma v0.4.14 hooks) must carry the task's
// session identity on in-scope origins and fall back to the norm default
// elsewhere — the per-URL decision happens through UAFunc/HeadersFunc so the
// origin allowlist survives the coherence push.

type captureSrv struct {
	*httptest.Server
	ua, ref string
}

func newCaptureSrv(t *testing.T) *captureSrv {
	t.Helper()
	c := &captureSrv{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.ua, c.ref = r.Header.Get("User-Agent"), r.Header.Get("X-Engagement-Ref")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(c.Close)
	return c
}

func identityFrom(t *testing.T, body string) config.AssessmentIdentity {
	t.Helper()
	var ids map[string]config.AssessmentIdentity
	if err := json.Unmarshal([]byte(body), &ids); err != nil {
		t.Fatal(err)
	}
	id, ok := ids["9"]
	if !ok {
		t.Fatal("identity missing")
	}
	return id
}

func TestWebFetchCarriesSessionIdentityPerOrigin(t *testing.T) {
	inSrv := newCaptureSrv(t)
	outSrv := newCaptureSrv(t)

	id := identityFrom(t, `{"9":{"reference":"X9","origins":["`+inSrv.URL+`"],
		"headers":{"X-Engagement-Ref":"x9","User-Agent":"map-says-so"}}}`)
	ctx := intercept.WithTargetScope(context.Background(),
		intercept.TargetScope{TaskID: "9", AssessmentIdentity: id})
	tools := withWebFetch(ctx, nil, "", "")
	if len(tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(tools))
	}

	call := func(srv *captureSrv) {
		t.Helper()
		input, _ := json.Marshal(map[string]any{"url": srv.URL + "/p"})
		if _, err := tools[0].Call(ctx, input, &actool.ToolContext{}); err != nil {
			t.Fatalf("Call(%s): %v", srv.URL, err)
		}
	}

	call(inSrv)
	// The pinned map carries "User-Agent":"map-says-so"; the UA rule owns that
	// header on BOTH lanes, so the assessment identity must still win here.
	if got := inSrv.ua; got != "ARTEX-Assessment/1.0 (engagement=X9)" {
		t.Fatalf("in-scope WebFetch UA = %q, want the assessment identity (map UA is a no-op)", got)
	}
	if got := inSrv.ref; got != "x9" {
		t.Fatalf("in-scope pinned header = %q, want x9", got)
	}

	call(outSrv)
	if got := outSrv.ua; got != "norma/0.4" {
		t.Fatalf("out-of-scope WebFetch UA = %q, want the norm default fallback", got)
	}
	if got := outSrv.ref; got != "" {
		t.Fatalf("out-of-scope pinned header = %q, want none", got)
	}
}
