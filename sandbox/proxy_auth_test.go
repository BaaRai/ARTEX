package sandbox

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
)

func TestTaskProxyCredentialsPreventCrossTaskAttribution(t *testing.T) {
	token, err := taskProxyToken(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var hits, observations atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("credential leaked upstream")
		}
		w.WriteHeader(204)
	}))
	defer target.Close()
	p, client, proxyURL := auditTestProxy(t)
	p.ProxyToken = token
	p.Audit = func(accessaudit.Event) { observations.Add(1) }
	for _, credential := range []string{"", "Basic " + base64.StdEncoding.EncodeToString([]byte("artex:another-task-token"))} {
		req, _ := http.NewRequest("GET", target.URL, nil)
		req.Header.Set("Proxy-Authorization", credential)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 407 {
			t.Fatal(res.Status)
		}
	}
	if hits.Load() != 0 || observations.Load() != 0 {
		t.Fatal("another task forged a network observation")
	}
	pu, _ := url.Parse(proxyURL)
	pu.User = url.UserPassword("artex", token)
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	defer tr.CloseIdleConnections()
	authorized := &http.Client{Transport: tr}
	res, err := authorized.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 || hits.Load() != 1 || observations.Load() != 2 {
		t.Fatal(res.Status, hits.Load(), observations.Load())
	}
}

func TestTaskProxySOCKSRequiresOwnCredentials(t *testing.T) {
	policy, err := NewEgressPolicy("task-a", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(policy)
	p.ProxyToken = strings.Repeat("A", 26)
	for _, tc := range []struct {
		name     string
		method   byte
		password string
		status   byte
	}{{"no-auth", 0, "", 255}, {"wrong-task", 2, "wrong", 1}, {"own-task", 2, p.ProxyToken, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			done := make(chan struct{})
			go func() { p.handleSOCKS5Conn(t.Context(), server); close(done) }()
			_, _ = client.Write([]byte{5, 1, tc.method})
			reply := make([]byte, 2)
			if _, err := io.ReadFull(client, reply); err != nil {
				t.Fatal(err)
			}
			if tc.method == 0 {
				if reply[1] != 255 {
					t.Fatal(reply)
				}
			} else {
				if reply[1] != 2 {
					t.Fatal(reply)
				}
				auth := append([]byte{1, 5}, []byte("artex")...)
				auth = append(auth, byte(len(tc.password)))
				auth = append(auth, tc.password...)
				_, _ = client.Write(auth)
				if _, err := io.ReadFull(bufio.NewReader(client), reply); err != nil || reply[1] != tc.status {
					t.Fatal(reply, err)
				}
			}
			client.Close()
			<-done
		})
	}
}

func TestTaskProxyCredentialPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	first, err := taskProxyToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := taskProxyToken(dir)
	if err != nil || first != next || !proxyTokenRE.MatchString(first) {
		t.Fatal(first, next, err)
	}
	other, err := taskProxyToken(t.TempDir())
	if err != nil || first == other {
		t.Fatal("credential shared between tasks", err)
	}
}
