// Command fpdiag exercises the fingerprint transport the same way the http
// tool and the IP-rotation campaign do, and prints which HTTP version each
// request actually used. Run it inside the artex container to diagnose the
// recording-proxy path.
//
// Usage: fpdiag [ca-cert-path] [proxy-url]
package main

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/Autumn-27/artex/fingerprint"
)

func main() {
	caPath := "/app/data/traffic/_ca/mitmproxy-ca.pem"
	proxy := "http://127.0.0.1:8788"
	if len(os.Args) > 1 {
		caPath = os.Args[1]
	}
	if len(os.Args) > 2 {
		proxy = os.Args[2]
	}

	var pool *x509.CertPool
	if pem, err := os.ReadFile(caPath); err == nil {
		pool = x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		fmt.Println("CA loaded:", caPath)
	} else {
		fmt.Println("CA not loaded from", caPath, "-", err)
	}

	targets := []string{
		"https://api.ipify.org?format=json",
		"https://httpbin.org/ip",
	}

	run := func(label string, tr *http.Transport, n int) {
		client := &http.Client{Transport: tr, Timeout: 25 * time.Second}
		for i := 0; i < n; i++ {
			for _, u := range targets {
				start := time.Now()
				resp, err := client.Get(u)
				if err != nil {
					fmt.Printf("%-28s %-40s ERR %v\n", label, u, err)
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				fmt.Printf("%-28s %-40s %s proto=%s %dms body=%s\n",
					label, u, resp.Status, resp.Proto, time.Since(start).Milliseconds(), truncate(string(body), 80))
			}
		}
	}

	// 1. Direct (no proxy) — baseline for the uTLS stack itself.
	run("direct", fingerprint.Transport(nil, pool, false), 1)

	// 2. Via recording proxy, bare transport — exactly what the http tool uses.
	run("via-mitm", fingerprint.Transport(fingerprint.Proxy(proxy), pool, false), 2)

	// 3. Via recording proxy, cloned transport — exactly what the campaign uses
	//    (Clone then DisableKeepAlives).
	tr := fingerprint.Transport(fingerprint.Proxy(proxy), pool, false)
	cloned := tr.Clone()
	cloned.DisableKeepAlives = true
	run("via-mitm-cloned", cloned, 2)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}