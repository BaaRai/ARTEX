package db

import "testing"

// An explicit default port names the same origin as no port at all, so both
// spellings must normalize to one asset URL.
func TestNormalizeURLDropsDefaultPort(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"http://example.com:80", "http://example.com"},
		{"http://example.com:80/", "http://example.com"},
		{"https://Example.com:443/app?x=1", "https://example.com/app?x=1"},
		{"HTTPS://example.com:443/", "https://example.com"},
		{"http://10.0.0.5:80/login", "http://10.0.0.5/login"},
		{"https://[2001:db8::1]:443/", "https://[2001:db8::1]"},
		{"https://u:p@example.com:443/a", "https://example.com/a"},
		// Non-default ports, and a default port of the other scheme, stay.
		{"http://example.com:443/", "http://example.com:443"},
		{"https://example.com:80/", "https://example.com:80"},
		{"https://example.com:8443/", "https://example.com:8443"},
		{"http://[2001:db8::1]:8080/x", "http://[2001:db8::1]:8080/x"},
	}
	for _, tc := range tests {
		if got := normalizeURL(tc.raw); got != tc.want {
			t.Errorf("normalizeURL(%q): want %q, got %q", tc.raw, tc.want, got)
		}
	}
}

func TestUpsertHTTPServiceDefaultPortIsOneAsset(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()
	cleanup := func() {
		d.Exec(`DELETE FROM assets WHERE domain = 'svc.defaultport-asset.com' OR root_domain = 'defaultport-asset.com'`)
	}
	cleanup()
	defer cleanup()

	// nmap ingestion writes scheme://host:port; httpx and the agent write the
	// bare origin. Both are the same HTTP service.
	id1, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://svc.defaultport-asset.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://svc.defaultport-asset.com/"})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Errorf("https :443 and bare origin stored as two assets: %d vs %d", id1, id2)
	}
	u, domain, port := storedURLRow(t, d, id1)
	if u != "https://svc.defaultport-asset.com" || domain != "svc.defaultport-asset.com" || port != 443 {
		t.Errorf("stored url=%q domain=%q port=%d", u, domain, port)
	}
	var n int
	d.QueryRow(`SELECT count(*) FROM assets WHERE type = 'service' AND domain = 'svc.defaultport-asset.com'`).Scan(&n)
	if n != 1 {
		t.Errorf("want 1 service row, got %d", n)
	}
}

func TestUpsertEndpointDefaultPortIsOneAsset(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()
	cleanup := func() {
		d.Exec(`DELETE FROM assets WHERE domain = 'api.defaultport-asset.com' OR root_domain = 'defaultport-asset.com'`)
	}
	cleanup()
	defer cleanup()

	id1, err := av2.UpsertEndpoint(UpsertEndpointReq{URL: "http://api.defaultport-asset.com:80/users?id=1", Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := av2.UpsertEndpoint(UpsertEndpointReq{URL: "http://api.defaultport-asset.com/users?id=1", Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Errorf("http :80 and bare origin stored as two endpoints: %d vs %d", id1, id2)
	}
}
