// Command fp-probe makes real HTTPS requests through the fingerprint package
// and prints, for each connection, the browser profile the transport picked,
// the TLS ClientHello fingerprint a remote observer would see (JA3/JA4/ALPN),
// and the request headers a server would receive.
//
// Usage:
//
//	go run ./cmd/fp-probe            # 5 TLS probes (cycles all profiles) + 1 header probe
//	go run ./cmd/fp-probe -n 10      # 10 TLS probes
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/fingerprint"
)

func main() {
	n := flag.Int("n", 5, "number of TLS ClientHello probes (cycles browser profiles)")
	flag.Parse()

	// Capture which profile the transport picks per request. The transport logs
	// "[fingerprint] request <method> <url> uses profile <name>"; we keep the
	// last one so each printed line can be attributed.
	var lastProfile string
	fingerprint.Logf = func(format string, v ...any) {
		msg := fmt.Sprintf(format, v...)
		if i := strings.LastIndex(msg, "uses profile "); i >= 0 {
			lastProfile = strings.TrimSpace(msg[i+len("uses profile "):])
		}
	}

	client := &http.Client{
		Transport: fingerprint.RoundTripper(fingerprint.Direct(), nil, false),
		Timeout:   30 * time.Second,
	}

	fmt.Println("== TLS ClientHello fingerprint (observed by tls.peet.ws) ==")
	for i := 0; i < *n; i++ {
		lastProfile = ""
		resp, err := client.Get("https://tls.peet.ws/api/all")
		if err != nil {
			fmt.Printf("  [%2d] error: %v\n", i+1, err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		var m map[string]any
		_ = json.Unmarshal(body, &m)
		ja3 := pickNested(m, "tls", "ja3_hash")
		ja4 := pickNested(m, "tls", "ja4")
		alpn := pick(m, "http_version")
		tlsver := pickNested(m, "tls", "tls_version_negotiated")
		fmt.Printf("  [%2d] profile=%-12s ja3=%-34s ja4=%-14s alpn=%-4s %s\n",
			i+1, orDash(lastProfile), ja3, ja4, orDash(alpn), orDash(tlsver))
		time.Sleep(250 * time.Millisecond)
	}

	fmt.Println("\n== Request headers (observed by httpbin.org) ==")
	// postman-echo.com normalizes Accept-Encoding down to "gzip, br" on its
	// side, so it cannot verify the AE value; httpbin echoes it verbatim.
	lastProfile = ""
	resp, err := client.Get("https://httpbin.org/headers")
	if err != nil {
		fmt.Println("  error:", err)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	var m map[string]any
	_ = json.Unmarshal(body, &m)
	if headers, ok := m["headers"].(map[string]any); ok {
		// Echo services canonicalize header-name case, so print everything
		// the server saw instead of matching a fixed key list.
		names := make([]string, 0, len(headers))
		for k := range headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Printf("  %-24s %v\n", k+":", headers[k])
		}
		fmt.Printf("  %-24s %s\n", "(profile):", orDash(lastProfile))
	} else {
		fmt.Printf("  unexpected response: %s\n", truncate(string(body), 200))
	}
}

func pick(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return truncate(fmt.Sprint(v), 40)
		}
	}
	return "-"
}

func pickNested(m map[string]any, outer, inner string) string {
	if v, ok := m[outer].(map[string]any); ok {
		if iv, ok := v[inner]; ok && iv != nil {
			return fmt.Sprint(iv)
		}
	}
	return "-"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
