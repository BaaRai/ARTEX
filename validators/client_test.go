package validators

import (
	"compress/gzip"
	"context"
	"net/http"
	"strings"
	"testing"
)

// A recorded browser request carries Accept-Encoding: gzip. Replayed verbatim,
// that header stops the transport from decoding the gzipped answer, so every
// body check reads compressed bytes and a leaked canary looks absent.
func TestReplayDecodesGzipDespiteRecordedAcceptEncoding(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = w.Write([]byte("token=SECRET-CANARY-0123456789"))
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte("token=SECRET-CANARY-0123456789"))
		_ = zw.Close()
	})
	snap := Snapshot{Method: http.MethodGet, URL: cs.URL + "/account/2", Headers: map[string][]string{"Accept-Encoding": {"gzip, deflate"}}}
	res := ValidateCanary(context.Background(), testClient(), snap, CanarySpec{Token: "SECRET-CANARY-0123456789"})
	if res.Outcome != Confirmed {
		t.Fatalf("outcome=%q ev=%v; want confirmed (the gzipped body carries the token)", res.Outcome, res.Evidence)
	}
}
