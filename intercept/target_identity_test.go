package intercept

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/config"
)

// Onda 4.1: ApplyTargetIdentity is the SINGLE decision point for the
// user-agent on target-facing stdlib requests. Pinned precedence:
// explicit (tool/curl) > assessment identity > profile env UA (the last one
// lives in egress and only fires on an empty header — temporal layering).
// Pinned identity HEADERS follow the same gate (origin allowlist, task scope,
// non-conversation) and never override explicit per-request headers.

func identityFor(t *testing.T, taskID, body string) config.AssessmentIdentity {
	t.Helper()
	var ids map[string]config.AssessmentIdentity
	if err := json.Unmarshal([]byte(body), &ids); err != nil {
		t.Fatal(err)
	}
	id, ok := ids[taskID]
	if !ok {
		t.Fatal("identity missing")
	}
	return id
}

const scopeIdentityBody = `{"9":{"reference":"X9","origins":["https://target.example"],
	"headers":{"X-Engagement-Ref":"x9"}}}`

func scopeReq(t *testing.T, url, conversation string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, url, nil)
	id := identityFor(t, "9", scopeIdentityBody)
	scope := TargetScope{TaskID: "9", AssessmentIdentity: id}
	if conversation != "" {
		scope.ConversationID = 7 // non-zero flips to conversation lane
	}
	return r.WithContext(WithTargetScope(r.Context(), scope))
}

func TestApplyTargetIdentityMatrix(t *testing.T) {
	// Zero-value identity + bare request: nothing applied, nothing claimed.
	bare := httptest.NewRequest(http.MethodGet, "https://target.example/p", nil)
	bare = bare.WithContext(WithTargetScope(bare.Context(), TargetScope{TaskID: "9"}))
	if ApplyTargetIdentity(bare) {
		t.Fatal("zero identity must not claim a request")
	}
	if _, ok := bare.Header["User-Agent"]; ok {
		t.Fatal("zero identity inserted a UA")
	}

	// Explicit UA wins (presence counts, even empty — mirrors the old rule).
	expl := httptest.NewRequest(http.MethodGet, "https://target.example/p", nil)
	expl.Header.Set("User-Agent", "curl/8.0")
	id := identityFor(t, "9", scopeIdentityBody)
	expl = expl.WithContext(WithTargetScope(expl.Context(), TargetScope{TaskID: "9", AssessmentIdentity: id}))
	if ApplyTargetIdentity(expl) {
		t.Fatal("explicit UA must win over identity")
	}
	if got := expl.Header.Get("User-Agent"); got != "curl/8.0" {
		t.Fatalf("explicit UA mutated: %q", got)
	}

	// In-scope origin: assessment identity applies WITH its pinned headers.
	in := scopeReq(t, "https://target.example/p", "")
	if !ApplyTargetIdentity(in) {
		t.Fatal("in-scope request must take the identity")
	}
	if got := in.Header.Get("User-Agent"); got != "ARTEX-Assessment/1.0 (engagement=X9)" {
		t.Fatalf("assessment UA = %q", got)
	}
	if got := in.Header.Get("X-Engagement-Ref"); got != "x9" {
		t.Fatalf("pinned header = %q, want x9", got)
	}

	// Out-of-list origin: identity stays out entirely (incl. pinned headers).
	out := scopeReq(t, "https://elsewhere.example/p", "")
	if ApplyTargetIdentity(out) {
		t.Fatal("out-of-origin request must not take the identity")
	}
	if _, ok := out.Header["User-Agent"]; ok {
		t.Fatal("out-of-origin request got a UA")
	}

	// Conversation lane: identity is task-scoped, chats keep their own face.
	conv := scopeReq(t, "https://target.example/p", "conv")
	if ApplyTargetIdentity(conv) {
		t.Fatal("conversation scope must not take the identity")
	}

	// Pinned header never overrides an explicit per-request header.
	coll := scopeReq(t, "https://target.example/p", "")
	coll.Header.Set("X-Engagement-Ref", "explicit-wins")
	if !ApplyTargetIdentity(coll) {
		t.Fatal("identity still applies for the UA on this request")
	}
	if got := coll.Header.Get("X-Engagement-Ref"); got != "explicit-wins" {
		t.Fatalf("pinned header overrode an explicit one: %q", got)
	}
}

func TestApplyTargetIdentityConsecutiveConsistency(t *testing.T) {
	// AC da spec: requests consecutivos da MESMA sessão-alvo carregam o mesmo
	// conjunto de identidade (byte-a-byte nos headers que a identidade dona).
	first := scopeReq(t, "https://target.example/a", "")
	second := scopeReq(t, "https://target.example/b?x=1", "")
	if !ApplyTargetIdentity(first) || !ApplyTargetIdentity(second) {
		t.Fatal("both consecutive requests must take the identity")
	}
	keys := []string{"User-Agent", "X-Engagement-Ref"}
	for _, k := range keys {
		if first.Header.Get(k) != second.Header.Get(k) {
			t.Fatalf("%s diverged inside one session: %q vs %q", k, first.Header.Get(k), second.Header.Get(k))
		}
	}
}
