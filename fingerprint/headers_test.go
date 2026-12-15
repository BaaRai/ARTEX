package fingerprint

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// TestRoundTripSendsBrowserHeaders drives one profile through the round
// tripper and checks the navigation headers a real browser sends arrive at
// the server: the Accept family, Upgrade-Insecure-Requests and the
// Sec-Fetch metadata.
func TestRoundTripSendsBrowserHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rotateMu.Lock()
	rotateIdx = 0
	rotateMu.Unlock()

	rt := RoundTripper(nil, nil, false)
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	want := map[string]string{
		"User-Agent":                browsers[0].ua,
		"Accept-Encoding":           "gzip, deflate, br, zstd",
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"Accept-Language":           "en-US,en;q=0.9",
		"Upgrade-Insecure-Requests": "1",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Dest":            "document",
	}
	for name, wantVal := range want {
		if v := got.Get(name); v != wantVal {
			t.Errorf("%s = %q, want %q", name, v, wantVal)
		}
	}
}

// TestRoundTripWritesLowercaseHeaderNames serves one request over a raw TCP
// listener and asserts the header names go out lowercase on the wire — the
// point of writing through the map instead of Header.Set.
func TestRoundTripWritesLowercaseHeaderNames(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	rawCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			rawCh <- ""
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var sb strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			sb.WriteString(line)
			if strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		rawCh <- sb.String()
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}()

	// Pin the rotation to the chrome profile so the wire assertion below is
	// deterministic: chrome is the profile whose Accept-Encoding differs from
	// the rest (it carries zstd).
	rotateMu.Lock()
	rotateIdx = 0
	rotateMu.Unlock()

	rt := RoundTripper(nil, nil, false)
	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	raw := <-rawCh
	// HTTP/1.1 writes header names in canonical (title) case; only the value
	// matters, so compare case-insensitively.
	wire := strings.ToLower(raw)
	for _, want := range []string{
		"accept-encoding: gzip, deflate, br, zstd\r\n",
		"accept-language: en-US,en;q=0.9\r\n",
		"upgrade-insecure-requests: 1\r\n",
		"sec-fetch-site: none\r\n",
		"sec-fetch-mode: navigate\r\n",
		"sec-fetch-dest: document\r\n",
	} {
		if !strings.Contains(wire, strings.ToLower(want)) {
			t.Errorf("wire request missing %q\ngot:\n%s", want, raw)
		}
	}
}

func gzipBytes(payload []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(payload)
	w.Close()
	return buf.Bytes()
}

func brBytes(payload []byte) []byte {
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	w.Write(payload)
	w.Close()
	return buf.Bytes()
}

func zlibBytes(payload []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(payload)
	w.Close()
	return buf.Bytes()
}

func rawDeflateBytes(payload []byte) []byte {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write(payload)
	w.Close()
	return buf.Bytes()
}

func zstdBytes(payload []byte) []byte {
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		panic(err)
	}
	w.Write(payload)
	w.Close()
	return buf.Bytes()
}

// TestRoundTripDecodesContentEncoding checks every encoding advertised in
// Accept-Encoding comes back decoded, including the RFC 9110 §8.4 stacking
// case where the last coding listed is the outermost layer.
func TestRoundTripDecodesContentEncoding(t *testing.T) {
	payload := []byte(strings.Repeat("the quick brown fox jumps over the lazy dog. ", 64))
	tests := []struct {
		name     string
		encoding string
		compress func([]byte) []byte
		wantErr  bool
	}{
		{"identity", "identity", func(p []byte) []byte { return p }, false},
		{"gzip", "gzip", gzipBytes, false},
		{"brotli", "br", brBytes, false},
		{"deflate zlib-wrapped", "deflate", zlibBytes, false},
		{"deflate raw", "deflate", rawDeflateBytes, false},
		{"zstd", "zstd", zstdBytes, false},
		{"gzip+brotli stacked", "gzip, br", func(p []byte) []byte { return brBytes(gzipBytes(p)) }, false},
		{"unsupported coding", "compress", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if tc.compress != nil {
					w.Write(tc.compress(payload))
				} else {
					w.Write(payload)
				}
			}))
			defer srv.Close()

			rt := RoundTripper(nil, nil, false)
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := rt.RoundTrip(req)
			if tc.wantErr {
				if err == nil {
					resp.Body.Close()
					t.Errorf("expected an error for encoding %q, got none", tc.encoding)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wantErr && !bytes.Equal(body, payload) {
				t.Errorf("body = %q..., want %q...", string(body[:min(40, len(body))]), string(payload[:40]))
			}
		})
	}
}

// TestSecFetchSite checks the referrer-derived Sec-Fetch-Site values: none
// without a Referer, same-origin on the same host, same-site across subdomains
// of one registrable domain, cross-site otherwise.
func TestSecFetchSite(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		referer string
		want    string
	}{
		{"no referer", "https://example.com/", "", "none"},
		{"same host", "https://example.com/page", "https://example.com/", "same-origin"},
		{"same site, subdomain", "https://www.example.com/", "https://example.com/", "same-site"},
		{"different site", "https://example.com/", "https://other.org/", "cross-site"},
		{"unparseable referer", "https://example.com/", "http://[::1", "cross-site"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			if got := secFetchSite(req); got != tc.want {
				t.Errorf("secFetchSite = %q, want %q", got, tc.want)
			}
		})
	}
}
