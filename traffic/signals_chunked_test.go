package traffic

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"slices"
	"testing"
)

// wireNoise is text that gzip cannot make much shorter.
func wireNoise(n int) string {
	noise := make([]byte, n)
	r := rand.New(rand.NewSource(1))
	for i := range noise {
		noise[i] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"[r.Intn(64)]
	}
	return string(noise)
}

const chunkedTestSecret = "AKIAIOSFODNN7EXAMPLE"

func recordWirePage(t *testing.T, tr *Traffic, taskID, rawURL, mime, respHead string, body []byte) {
	t.Helper()
	_, err := tr.RecordWireExchange(WireExchange{
		TaskID: taskID, Method: "GET", URL: rawURL,
		RequestHead:  []byte("GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: " + mime + "\r\n" + respHead + "\r\n"),
		ResponseBody: body,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func wireSignalKinds(t *testing.T, tr *Traffic) []string {
	t.Helper()
	rep, err := tr.Signals(context.Background(), "app.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, s := range rep.Signals {
		kinds = append(kinds, s.Kind)
	}
	return kinds
}

// A raw_http recording keeps its chunk framing. The body is stored inline or, above
// maxInlineBody, in the blob store.
func TestSignalsDecodeWireResponse(t *testing.T) {
	for _, size := range []struct {
		name, pad string
	}{{"inline", ""}, {"blob", wireNoise(600 << 10)}} {
		for _, f := range wireFramings(`{"key":"` + chunkedTestSecret + `","pad":"` + size.pad + `"}`) {
			t.Run(size.name+"/"+f.name, func(t *testing.T) {
				tr, _ := openTraffic(t)
				recordWirePage(t, tr, "1", "https://app.test/config", "application/json", f.head, f.body)
				if kinds := wireSignalKinds(t, tr); !slices.Contains(kinds, "secret_leak") {
					t.Fatalf("signals = %v, want secret_leak", kinds)
				}
			})
		}
	}
}

// A chunk boundary can fall inside the value that a detector looks for.
func TestSignalsJoinSplitChunks(t *testing.T) {
	tr, _ := openTraffic(t)
	a, b := chunkedTestSecret[:9], chunkedTestSecret[9:]
	body := fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", len(a), a, len(b), b)
	recordWirePage(t, tr, "1", "https://app.test/config", "text/plain", "Transfer-Encoding: chunked\r\n", []byte(body))
	if kinds := wireSignalKinds(t, tr); !slices.Contains(kinds, "secret_leak") {
		t.Fatalf("signals = %v, want secret_leak", kinds)
	}
}

// The scan reads signalMaxBodyParse bytes of the framed body, which are fewer
// bytes of the script. Its end must still be read.
func TestSignalsReadEndOfChunkedScript(t *testing.T) {
	for _, size := range []struct {
		name     string
		n        int
		min, max int
	}{{"inline", 180 << 10, signalMaxBodyParse, maxInlineBody}, {"blob", 600 << 10, maxInlineBody, identityBodyLimit}} {
		for _, f := range wireFramings("var a='" + wireNoise(size.n) + "';\n//# sourceMappingURL=app.js.map\n") {
			t.Run(size.name+"/"+f.name, func(t *testing.T) {
				if len(f.body) <= size.min || len(f.body) > size.max {
					t.Fatalf("body of %d bytes, want more than %d and at most %d", len(f.body), size.min, size.max)
				}
				tr, _ := openTraffic(t)
				recordWirePage(t, tr, "1", "https://app.test/app.js", "application/javascript", f.head, f.body)
				if kinds := wireSignalKinds(t, tr); !slices.Contains(kinds, "sourcemap_exposed") {
					t.Fatalf("signals = %v, want sourcemap_exposed", kinds)
				}
			})
		}
	}
}

// The end of a script in the blob store is read whatever its size, where its chunks
// are cut, and whether the recording kept the framing at all.
func TestSignalsReadEndOfChunkedBlobScript(t *testing.T) {
	const comment = "\n//# sourceMappingURL=app.js.map\n"
	script := "var a='" + wireNoise(2<<20) + "';" + comment
	gz := gzipBytes(t, script)
	split := func(s string, at int) []byte {
		return []byte(fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", at, s[:at], len(s)-at, s[at:]))
	}
	const chunked, gzipped = "Transfer-Encoding: chunked\r\n", "Content-Encoding: gzip\r\n"
	for _, tc := range []struct {
		name, head string
		body       []byte
	}{
		{"cut in the comment", chunked, split(script, len(script)-len(comment)+10)},
		{"gzip", chunked + gzipped, split(gz, len(gz)/2)},
		{"gzip stored without framing", chunked + gzipped, []byte(gz)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			recordWirePage(t, tr, "1", "https://app.test/app.js", "application/javascript", tc.head, tc.body)
			if kinds := wireSignalKinds(t, tr); !slices.Contains(kinds, "sourcemap_exposed") {
				t.Fatalf("signals = %v, want sourcemap_exposed", kinds)
			}
		})
	}
}

// A route that a script of the application calls is no decoy, however the script was
// framed.
func TestDecoyChecksDecodeWireResponse(t *testing.T) {
	script := `fetch("/api/me");`
	framings := wireFramings(script)
	for _, f := range wireFramings(script + "var a='" + wireNoise(600<<10) + "'") {
		f.name = "blob_" + f.name
		framings = append(framings, f)
	}
	for _, f := range framings {
		t.Run(f.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			ctx := context.Background()
			recordDeceptionExchange(t, tr, "11", "GET", "/", 200, nil, decoyBaselineHeaders(), `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a><script src="/app.js"></script>`)
			for _, p := range []string{"/a", "/b", "/c", "/d"} {
				recordDeceptionExchange(t, tr, "11", "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
			}
			recordWirePage(t, tr, "11", "http://app.example.test/app.js", "application/javascript", "Server: real-backend/1.0\r\n"+f.head, f.body)
			recordDeceptionExchange(t, tr, "11", "GET", "/api/me", 200, nil, http.Header{"Content-Type": {"application/json"}, "Server": {"uvicorn"}}, `{"user":"alice"}`)
			id := exchangeIDOf(t, tr, "11", "/api/me")

			got, err := tr.SuspectedDecoys(ctx, 11, []string{id})
			if err != nil {
				t.Fatal(err)
			}
			if got[id] != "" {
				t.Errorf("SuspectedDecoys: %s", got[id])
			}
			// The same check for a host with more exchanges than one scan reads.
			var rowID int64
			if err := tr.db.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, id).Scan(&rowID); err != nil {
				t.Fatal(err)
			}
			if reason, err := tr.guessedDecoyWithBaseline(ctx, 11, "app.example.test", id, rowID); err != nil || reason != "" {
				t.Errorf("guessedDecoyWithBaseline: %q, %v", reason, err)
			}
			if len(f.body) > maxInlineBody {
				return // the surface reads inline bodies only
			}
			surface, err := tr.SurfaceForTasks(ctx, "app.example.test", 50, []int64{11})
			if err != nil {
				t.Fatal(err)
			}
			if surface.QuarantinedRoutes != 0 {
				t.Errorf("surface quarantined %d routes", surface.QuarantinedRoutes)
			}
		})
	}
}
