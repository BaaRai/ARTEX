package vpn

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

func call(l *lab, method, path, auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	ControlHandler(testToken, l.m).ServeHTTP(w, r)
	return w
}

func errorText(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] == "" {
		t.Fatalf("body = %s", w.Body)
	}
	return body["error"]
}

func TestControlRequiresBearer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		body, _ := json.Marshal(wgRequest())
		for _, auth := range []string{"", "Bearer ", "Bearer wrong", testToken, "Basic " + testToken, "Bearer " + testToken + "x"} {
			for path, method := range map[string]string{"/v1/connect": "POST", "/v1/disconnect": "POST", "/v1/status": "GET", "/": "GET"} {
				w := call(l, method, path, auth, string(body))
				if w.Code != http.StatusUnauthorized {
					t.Errorf("%s with %q: HTTP %d", path, auth, w.Code)
				}
				if strings.Contains(errorText(t, w), testToken) {
					t.Error("the answer holds the token")
				}
			}
		}
		if l.tunnelCount() != 0 {
			t.Error("a tunnel was started")
		}
	})
}

func TestControlConnectStatusDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		const auth = "Bearer " + testToken
		body, _ := json.Marshal(wgRequest())
		if w := call(l, "POST", "/v1/connect", auth, string(body)); w.Code != http.StatusAccepted {
			t.Fatalf("connect: HTTP %d %s", w.Code, w.Body)
		}
		l.tunnel().result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnected)

		w := call(l, "GET", "/v1/status", auth, "")
		var status vpnapi.Status
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != http.StatusOK {
			t.Fatalf("status: HTTP %d %s", w.Code, w.Body)
		}
		if status.State != vpnapi.StateConnected || status.ProfileID != 7 || status.Instance == "" || status.RxBytes != 11 {
			t.Errorf("status = %+v", status)
		}
		for _, secret := range []string{testPrivateKey, testPresharedK, testToken} {
			if strings.Contains(w.Body.String(), secret) {
				t.Error("the status holds a secret")
			}
		}
		for range 2 {
			if w := call(l, "POST", "/v1/disconnect", auth, ""); w.Code != http.StatusOK {
				t.Errorf("disconnect: HTTP %d", w.Code)
			}
			l.wantState(vpnapi.StateDisconnected)
		}
	})
}

// The limit is on the file, not on how JSON writes it.
func TestControlTakesEscapedConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		req := wgRequest()
		req.Config += "# " + strings.Repeat("<", vpnconf.MaxConfigBytes-len(req.Config)-2)
		body, _ := json.Marshal(req)
		if w := call(l, "POST", "/v1/connect", "Bearer "+testToken, string(body)); w.Code != 202 {
			t.Errorf("HTTP %d: %s", w.Code, w.Body)
		}
	})
}

func TestControlRefusals(t *testing.T) {
	const secret = "hunter2-secret"
	badFile, _ := json.Marshal(vpnapi.ConnectRequest{Config: "client\n" + secret + " x\n", Password: secret})
	tests := map[string]struct {
		method, path, body string
		code               int
		text               string
	}{
		"bad file":     {"POST", "/v1/connect", string(badFile), 400, "The VPN file is not valid."},
		"bad JSON":     {"POST", "/v1/connect", `{"config":` + secret, 400, "The request is not valid."},
		"bad DNS":      {"POST", "/v1/connect", `{"dns":["` + secret + `"]}`, 400, "The request is not valid."},
		"too large":    {"POST", "/v1/connect", `{"config":"` + strings.Repeat("x", maxControlBody) + `"}`, 413, "The request is too large."},
		"wrong method": {"GET", "/v1/connect", "", 405, "The method is not allowed."},
		"POST status":  {"POST", "/v1/status", "", 405, "The method is not allowed."},
		"unknown path": {"GET", "/v1/" + secret, "", 404, "There is no such endpoint."},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				w := call(l, tt.method, tt.path, "Bearer "+testToken, tt.body)
				if text := errorText(t, w); w.Code != tt.code || text != tt.text {
					t.Errorf("HTTP %d %q, want %d %q", w.Code, text, tt.code, tt.text)
				}
				if l.tunnelCount() != 0 {
					t.Error("a tunnel was started")
				}
			})
		})
	}
}
