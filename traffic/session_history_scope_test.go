package traffic

import "testing"

func TestFromBrowserEnforcesScopeWithSingleCookieValue(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	if _, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"admin.example.com", "app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: "admin-old-sess", Domain: "admin.example.com", Path: "/", HostOnly: true},
			{Name: "sid", Value: "app-other-sess", Domain: "app.example.com", Path: "/", HostOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Replace with only app.example.com cookie remaining.
	if _, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"admin.example.com", "app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: "app-other-sess", Domain: "app.example.com", Path: "/", HostOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	old := SessionCredential{Cookie: "sid", Value: "admin-old-sess"}
	creds := []HARHeader{{Name: "Cookie", Value: "sid=app-other-sess"}}
	if swap, ok := (SessionHistory{Session: old}).FromBrowser(v, "alice", creds); ok {
		t.Fatalf("expected cross-domain single-value swap to be rejected, got replacement=%q", swap.Session(old).Value)
	}
}
