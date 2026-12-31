package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

func vpnBody(t testing.TB, fields map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestVPNProfileAPI(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	decode := func(raw []byte) (p vpnProfileDTO) {
		t.Helper()
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("%v in %s", err, raw)
		}
		return p
	}
	w := r.request("POST", "/api/vpn/profiles", vpnBody(t, map[string]any{"label": " NL ", "config": wgTestFile, "dns": "9.9.9.9 , 2620:fe::fe"}))
	p := decode(w.Body.Bytes())
	if w.Code != 200 || p.ID == 0 || p.Label != "NL" || p.Kind != "wireguard" || p.DNS != "9.9.9.9, 2620:fe::fe" || !p.ConfigSet || p.UsernameSet || p.PasswordSet || p.NeedsLogin || p.Active {
		t.Fatalf("create: HTTP %d %s", w.Code, w.Body)
	}
	path := fmt.Sprintf("/api/vpn/profiles/%d", p.ID)
	ovpn := "client\ndev tun\nremote vpn.example 1194 udp\nauth-user-pass\nremote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
	if _, err := vpnconf.Parse([]byte(ovpn)); err != nil {
		t.Fatalf("the test file: %v", err)
	}
	w = r.request("PATCH", path, vpnBody(t, map[string]any{"config": ovpn, "username": vpnTestUser, "password": vpnTestPass}))
	if p = decode(w.Body.Bytes()); w.Code != 200 || p.Kind != "openvpn" || !p.NeedsLogin || !p.UsernameSet || !p.PasswordSet || p.Label != "NL" || p.DNS == "" {
		t.Fatalf("update: HTTP %d %s", w.Code, w.Body)
	}
	// What a form leaves out is kept; an empty config is no config.
	w = r.request("PATCH", path, `{"label":"NL 2","config":"","password":""}`)
	if p = decode(w.Body.Bytes()); w.Code != 200 || p.Label != "NL 2" || !p.UsernameSet || p.PasswordSet || p.Kind != "openvpn" {
		t.Fatalf("partial update: HTTP %d %s", w.Code, w.Body)
	}
	var list struct{ Profiles []vpnProfileDTO }
	if w = r.request("GET", "/api/vpn/profiles", ""); json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Profiles) != 1 || list.Profiles[0] != p {
		t.Errorf("list = %s, want %+v", w.Body, p)
	}

	for name, fields := range map[string]map[string]any{
		"label":        {"label": strings.Repeat("ä", 101)},
		"file":         {"config": "[Interface]\nPostUp = " + vpnTestPass},
		"dns":          {"dns": "9.9.9.9, " + vpnTestPass},
		"dns zone":     {"dns": "fe80::1%eth0"},
		"username":     {"username": strings.Repeat("u", 256)},
		"password":     {"password": "a\nb"},
		"wrong type":   {"config": 12345},
		"size":         {"config": strings.Repeat("#", vpnconf.MaxConfigBytes+1)},
		"size, no VPN": {"config": strings.Repeat("\x01", vpnconf.MaxConfigBytes+1)},
	} {
		t.Run(name, func(t *testing.T) {
			for _, c := range [][2]string{{"PATCH", path}, {"POST", "/api/vpn/profiles"}} {
				body := map[string]any{}
				if c[0] == "POST" {
					body = map[string]any{"label": "x", "config": wgTestFile}
				}
				for k, v := range fields {
					body[k] = v
				}
				w := r.request(c[0], c[1], vpnBody(t, body))
				if w.Code != 400 || strings.Contains(w.Body.String(), vpnTestPass) || w.Body.Len() > 300 {
					t.Errorf("%s: HTTP %d %.300s", c[0], w.Code, w.Body)
				}
				if strings.HasPrefix(name, "size") && !strings.Contains(w.Body.String(), "large") {
					t.Errorf("%s: %s", c[0], w.Body)
				}
			}
		})
	}
	r.do(400, "POST", "/api/vpn/profiles", `{"label":"x"}`)
	r.do(400, "POST", "/api/vpn/profiles", vpnBody(t, map[string]any{"config": wgTestFile}))
	r.do(400, "DELETE", "/api/vpn/profiles/x", "")
	r.do(200, "DELETE", path, "")
	r.do(404, "DELETE", path, "")
	r.do(404, "PATCH", path, `{"label":"x"}`)
}

func TestVPNAPIHidesSecrets(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	r := newVPNRig(t, vpnRigOpts{})
	secrets := []string{vpnTestKey, "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=", "PrivateKey", vpnTestUser, vpnTestPass, routetest.Token}
	check := func(where, text string) {
		t.Helper()
		for i, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains secret %d", where, i)
			}
		}
	}
	call := func(method, path, body string) string {
		t.Helper()
		w := r.request(method, path, body)
		check(fmt.Sprintf("%s %s (HTTP %d)", method, path, w.Code), w.Body.String()+fmt.Sprint(w.Header()))
		return w.Body.String()
	}
	fields := map[string]any{"label": "a", "config": wgTestFile, "username": vpnTestUser, "password": vpnTestPass}
	var p vpnProfileDTO
	if err := json.Unmarshal([]byte(call("POST", "/api/vpn/profiles", vpnBody(t, fields))), &p); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/vpn/profiles/%d", p.ID)
	call("GET", "/api/vpn/profiles", "")
	call("PATCH", path, vpnBody(t, fields))
	fields["config"] = wgTestFile + "PostUp = " + vpnTestPass + "\n"
	call("PATCH", path, vpnBody(t, fields))
	call("POST", "/api/vpn/profiles", `{"label":"x","config":"`+vpnTestPass)

	// The container is trusted to remove secrets from its texts. If it does not,
	// the panel does.
	all := strings.Join(secrets[3:], " ")
	r.container.set(func(st *vpnapi.Status) {
		st.Error, st.Log = "failed: "+all, []vpnapi.LogLine{{At: time.Now(), Text: "line " + all}}
	})
	call("POST", path+"/connect", "")
	r.container.set(func(st *vpnapi.Status) { st.State, st.Error = vpnapi.StateError, "failed: "+all })
	r.tick()
	if got := call("GET", "/api/vpn/status", ""); !strings.Contains(got, "failed: ") || !strings.Contains(got, "line ") {
		t.Errorf("status = %s", got)
	}
	call("DELETE", path, "")
	for _, err := range []error{errors.New(all), &vpnapi.AnswerError{Status: 400, Text: all}} {
		r.container.connectErr = err
		call("POST", path+"/connect", "")
		r.container.fail(err)
		r.tick()
		call("GET", "/api/vpn/status", "")
		r.container.fail(nil)
	}
	r.runner.fail(errors.New(all))
	r.container.set(func(st *vpnapi.Status) { st.Instance = "two" })
	r.tick()
	call("GET", "/api/vpn/status", "")
	call("PUT", "/api/vpn/options", `{"llm":true,"services":true}`)
	call("POST", "/api/vpn/disconnect", "")
	call("GET", "/api/settings", "")
	call("GET", "/api/mcp", "")
	log.SetOutput(os.Stderr) // ends the writes to logged
	check("the log", logged.String())
	if !strings.Contains(logged.String(), "[vpn]") {
		t.Error("nothing was logged: the check above proves nothing")
	}
}
