package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestSetGlobalProxyValidationErrorsAreTyped: a value the manager refuses
// for its own shape or size is a client error, so the failure carries the
// typed sentinel the handler maps to 400 with a credential-free
// explanation. Persistence and apply failures stay on the 500 path.
func TestSetGlobalProxyValidationErrorsAreTyped(t *testing.T) {
	m := &Manager{}
	// Over the cap as typed. The padding rides the userinfo so the URL
	// shape stays valid and only the byte cap fires.
	big := "http://u:" + strings.Repeat("p", sandbox.MaxUpstreamURLBytes) + "@h.example:3128"
	if err := m.SetGlobalProxy(big); !errors.Is(err, errGlobalProxyValidation) {
		t.Errorf("oversize raw value = %v; want the typed validation error", err)
	}
	// A normalization failure is validation too.
	if err := m.SetGlobalProxy("ftp://h.example:21"); !errors.Is(err, errGlobalProxyValidation) {
		t.Errorf("bad scheme = %v; want the typed validation error", err)
	}
	// At the cap as typed, but normalization makes the default port
	// explicit and pushes it over: still validation, not a save failure.
	prefix, suffix := "http://u:", "@h.example"
	atCap := prefix + strings.Repeat("p", sandbox.MaxUpstreamURLBytes-len(prefix)-len(suffix)) + suffix
	if len(atCap) != sandbox.MaxUpstreamURLBytes {
		t.Fatalf("fixture length %d, want %d", len(atCap), sandbox.MaxUpstreamURLBytes)
	}
	if err := m.SetGlobalProxy(atCap); !errors.Is(err, errGlobalProxyValidation) {
		t.Errorf("over-cap normalized value = %v; want the typed validation error", err)
	}
}

// TestPutSettingsMapsProxyValidationTo400: the Settings PUT maps a
// validation refusal from the manager to 400; only persistence and apply
// failures stay on the 500 path. The explanation never echoes the value.
func TestPutSettingsMapsProxyValidationTo400(t *testing.T) {
	s := &Server{m: &Manager{}}
	put := func(value string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		body := fmt.Sprintf(`{"global_proxy":"%s"}`, value)
		s.putSettings(rec, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body)))
		return rec
	}
	// Over the cap as typed (the handler's URL pre-check passes: the
	// padding rides the userinfo, the URL shape stays valid).
	big := "http://u:" + strings.Repeat("p", sandbox.MaxUpstreamURLBytes) + "@h.example:3128"
	if rec := put(big); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversize value = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// At the cap as typed but over after normalization.
	prefix, suffix := "http://u:", "@h.example"
	atCap := prefix + strings.Repeat("p", sandbox.MaxUpstreamURLBytes-len(prefix)-len(suffix)) + suffix
	if rec := put(atCap); rec.Code != http.StatusBadRequest {
		t.Fatalf("over-cap normalized value = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if rec := put(big); strings.Contains(rec.Body.String(), strings.Repeat("p", 64)) {
		t.Fatalf("the 400 explanation echoes the value: %s", rec.Body.String())
	}
}

// TestPutSettingsRejectsProxyBeforePersistingOtherFields: a multi-field
// PUT that toggles traffic capture and carries a proxy value the stricter
// normalizer refuses must be rejected before ANY field is persisted.
// Before the up-front validation the capture branch ran first: with the
// handler's zero-value Manager it panics on the nil pg there, proving the
// toggle was reached; after the fix the request is a 400 and the capture
// path is never entered.
func TestPutSettingsRejectsProxyBeforePersistingOtherFields(t *testing.T) {
	s := &Server{m: &Manager{}}
	body := `{"traffic_capture": true, "global_proxy": "http://proxy.example:3128/?ignored=1"}`
	w := httptest.NewRecorder()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("the traffic-capture branch ran before the proxy was validated (recovered %v): a refused proxy must not leave another field persisted", r)
			}
		}()
		s.putSettings(w, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body)))
	}()
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", w.Code, w.Body.String())
	}
}

// The masked placeholder echoes back as "keep": a multi-field PUT that
// echoes it must not be refused as a proxy value, or the panel's own
// read-modify-write cycle is locked out of its stored proxy.
func TestPutSettingsAcceptsMaskedProxyEcho(t *testing.T) {
	s := &Server{m: &Manager{}}
	body := `{"traffic_capture": true, "global_proxy": "__masked__"}`
	w := httptest.NewRecorder()
	func() {
		// Reaching the traffic-capture branch (which panics without a
		// database here) is the pass: the echo was not refused.
		defer func() { _ = recover() }()
		s.putSettings(w, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body)))
	}()
	if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "invalid global_proxy") {
		t.Fatalf("a masked echo was refused as a proxy value: HTTP %d %s", w.Code, w.Body.String())
	}
}
