package server

import (
	"net/http"
	"testing"
)

// Every answer of the report export carries no-store, including the ones net/http writes itself
// for conditional, multi-range and HEAD requests.
func TestReportExportKeepsNoStoreOnConditionalAndRangeAnswers(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_cond")
	x := e.buildExportFixture()

	cases := []struct {
		name   string
		method string
		header map[string]string
		want   int
	}{
		{"if-none-match any", http.MethodGet, map[string]string{"If-None-Match": "*"}, http.StatusNotModified},
		{"if-match other", http.MethodGet, map[string]string{"If-Match": `"x"`}, http.StatusPreconditionFailed},
		{"two ranges", http.MethodGet, map[string]string{"Range": "bytes=0-1,5-9"}, http.StatusPartialContent},
		{"head", http.MethodHead, nil, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := e.export(x.task, "", func(r *http.Request) {
				r.Method = c.method
				for k, v := range c.header {
					r.Header.Set(k, v)
				}
			})
			if w.Code != c.want {
				t.Fatalf("status %d, want %d", w.Code, c.want)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
		})
	}
	e.assertNoStaging()
}
