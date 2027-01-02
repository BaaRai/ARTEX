package traffic

import (
	"net/http"
	"strings"
	"testing"
)

func TestSessionHistoryDoesNotMatchSubstringOr404Logout(t *testing.T) {
	tr, _ := openTraffic(t)
	// Seed a repeatable login issuing sid=abcd1234 so SessionHistory resolves h.Login.
	seedStateExchange(t, tr, "1", "POST", "https://app.example/login",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte("username=alice&password=hunter22"),
		302, http.Header{"Location": {"/dashboard"}, "Set-Cookie": {"sid=abcd1234; Path=/"}}, nil)
	// Record one valid page for sid=abcd1234.
	seedStateExchange(t, tr, "1", "GET", "https://app.example/dashboard",
		http.Header{"Cookie": {"sid=abcd1234"}}, nil, 200, http.Header{"Content-Type": {"text/plain"}}, []byte("ok"))
	// Record 64 non-matching rows with an overlapping token and large headers.
	pad := strings.Repeat("x", 1024)
	for range 64 {
		seedStateExchange(t, tr, "1", "GET", "https://app.example/noise",
			http.Header{"Cookie": {"sid=abcd1234567890"}, "X-Pad": {pad}}, nil, 200, http.Header{"Content-Type": {"text/plain"}}, []byte("ok"))
	}
	// Record a 200 /logout carrying a longer token that merely contains abcd1234.
	seedStateExchange(t, tr, "1", "GET", "https://app.example/logout",
		http.Header{"Cookie": {"sid=abcd1234567890"}}, nil, 200, http.Header{"Content-Type": {"text/plain"}}, []byte("bye"))
	// Record a 404 /logout carrying the exact session token.
	seedStateExchange(t, tr, "1", "GET", "https://app.example/logout",
		http.Header{"Cookie": {"sid=abcd1234"}}, nil, 404, http.Header{"Content-Type": {"text/plain"}}, []byte("not found"))

	h, err := tr.SessionHistory(t.Context(), 1, "https://app.example/dashboard", []HARHeader{{Name: "Cookie", Value: "sid=abcd1234"}})
	if err != nil {
		t.Fatal(err)
	}
	if h.Login == nil || h.Session.Value != "abcd1234" {
		t.Fatalf("expected login and session abcd1234, got %+v", h)
	}
	if h.LoggedOut {
		t.Fatalf("expected LoggedOut=false, got %+v", h)
	}
	if len(h.Pages) != 1 || h.Pages[0].URL != "https://app.example/dashboard" {
		t.Fatalf("expected dashboard page to be kept, got %+v", h)
	}
}
