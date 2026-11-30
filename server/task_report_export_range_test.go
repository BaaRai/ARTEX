package server

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
)

func TestReportExportAnswersRangeRequests(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_range")
	x := e.buildExportFixture()

	full := e.export(x.task, "")
	if full.Code != 200 {
		t.Fatalf("full request: status %d", full.Code)
	}
	whole := full.Body.Bytes()
	if len(whole) < 200 {
		t.Fatalf("fixture bundle too small for the test: %d bytes", len(whole))
	}

	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	withRange := func(v string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Range", v) }
	}

	w := e.export(x.task, "", withRange("bytes=0-99"))
	if w.Code != http.StatusPartialContent {
		t.Fatalf("range request: status %d, want 206", w.Code)
	}
	part := w.Body.Bytes()
	if len(part) != 100 {
		t.Fatalf("range body is %d bytes, want 100", len(part))
	}
	if got := w.Header().Get("Content-Range"); !strings.HasPrefix(got, "bytes 0-99/") {
		t.Fatalf("Content-Range = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control on 206 = %q, want no-store", got)
	}
	// every request builds its own archive: the entry timestamps (bytes 10-13 of the first local
	// header) and the generated_at text inside the first member may differ. The local header and
	// the member name (the first 43 bytes: 30 fixed, 13 for manifest.json) must match the full response.
	const headerLen = 30 + len("manifest.json")
	a, b := append([]byte(nil), part[:headerLen]...), append([]byte(nil), whole[:headerLen]...)
	if !bytes.HasPrefix(a, []byte("PK\x03\x04")) {
		t.Fatalf("range body does not start with a ZIP local header: % x", a[:4])
	}
	for i := 10; i < 14; i++ {
		a[i], b[i] = 0, 0
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("range body header differs from the first %d bytes of the full response", headerLen)
	}
	if !bytes.Contains(part[:headerLen], []byte("manifest.json")) {
		t.Fatalf("first member name missing from the range body")
	}
	if lines := auditLines(buf.String()); len(lines) != 1 {
		t.Fatalf("%d audit lines for the range request:\n%s", len(lines), buf.String())
	}

}

func TestReportExportAnswersAnUnsatisfiableRangeWithNoStore(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_range416")
	x := e.buildExportFixture()
	whole := e.export(x.task, "").Body.Bytes()
	w := e.export(x.task, "", func(r *http.Request) { r.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(whole)+1000000)) })
	if w.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("unsatisfiable range: status %d, want 416", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control on 416 = %q, want no-store", got)
	}
	e.assertNoStaging()
}
