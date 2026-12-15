package fingerprint

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRoundTripSetsClientHints drives every profile in the pool through the
// round tripper against a plain HTTP server — the hints are written at
// RoundTrip time, before any dial — and checks the Sec-CH-UA family arrives
// exactly when the profile declares it, carrying the profile's own values.
func TestRoundTripSetsClientHints(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rt := RoundTripper(nil, nil, false)
	for i, b := range browsers {
		rotateMu.Lock()
		rotateIdx = i
		rotateMu.Unlock()

		req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("profile %d: %v", i, err)
		}
		resp.Body.Close()

		if has := got.Get("Sec-Ch-UA") != ""; has != (b.chUa != "") {
			t.Errorf("profile %d: client hints sent = %v, want %v", i, has, b.chUa != "")
			continue
		}
		// The Priority header rides on the same Chromium-only signal as the
		// Client Hints, so it must be present exactly when chUa is.
		if has := got.Get("Priority") != ""; has != (b.chUa != "") {
			t.Errorf("profile %d: Priority sent = %v, want %v", i, has, b.chUa != "")
			continue
		}
		if b.chUa == "" {
			continue
		}
		if v := got.Get("Priority"); v != "u=0, i" {
			t.Errorf("profile %d: Priority = %q, want %q", i, v, "u=0, i")
		}
		if v := got.Get("Sec-Ch-UA"); v != b.chUa {
			t.Errorf("profile %d: Sec-Ch-UA = %q, want %q", i, v, b.chUa)
		}
		if v := got.Get("Sec-Ch-UA-Mobile"); v != b.mobile {
			t.Errorf("profile %d: Sec-Ch-UA-Mobile = %q, want %q", i, v, b.mobile)
		}
		if v := got.Get("Sec-Ch-UA-Platform"); v != b.platform {
			t.Errorf("profile %d: Sec-Ch-UA-Platform = %q, want %q", i, v, b.platform)
		}
	}
}

// TestClientHintsMatchUserAgent checks the brand major version in Sec-CH-UA is
// the one the same profile advertises in its User-Agent — a checker comparing
// the two must not find a mismatch.
func TestClientHintsMatchUserAgent(t *testing.T) {
	for i, b := range browsers {
		if b.chUa == "" {
			continue
		}
		// First brand looks like: "Google Chrome";v="131" → major 131.
		v := b.chUa[strings.Index(b.chUa, "v=\"")+3:]
		v = v[:strings.IndexByte(v, '"')]
		if !strings.Contains(b.ua, "/"+v) {
			t.Errorf("profile %d: CH version %q not found in UA %q", i, v, b.ua)
		}
	}
}
