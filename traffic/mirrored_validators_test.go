package traffic

import (
	"net/http"
	"testing"
)

// mvRow builds one recorded exchange with an optional ETag, as the decoy analysis
// keeps it. body is the response body; etag "" means the response carried none.
func mvRow(id, routePath, body, etag string) decoyRow {
	h := http.Header{}
	h.Set("Server", "nginx/1.24.0 (Ubuntu)")
	h.Set("Content-Type", "text/html; charset=utf-8")
	if etag != "" {
		h.Set("Etag", etag)
	}
	raw := "http://pot.test" + routePath
	rec := deceptionRecord{ID: id, TaskID: "1", Host: "pot.test", Method: "GET", URL: raw, Status: http.StatusOK, RespHeader: h, RespBody: []byte(body)}
	return newDecoyRow(rec, deceptionRecordAuthority(rec))
}

// A body well over mirroredMinBody with no occurrence of a route path, so two
// responses of different routes still hash their bodies equal.
const mvBody = "<!doctype html><html><head><title>Ledger</title></head><body><h1>Ledger operations console</h1></body></html>"

func TestMirroredValidatorFlagsChangingEtag(t *testing.T) {
	records := []decoyRow{
		mvRow("1", "/status", mvBody, `"a1b2c3d4"`),
		mvRow("2", "/status", mvBody, `"e5f6a7b8"`), // same bytes, a fresh validator
	}
	got := mirroredValidatorDecoys(records)
	if _, ok := got["/status"]; !ok {
		t.Fatalf("a route returning one body under two ETags must be flagged, got %v", got)
	}

	// It is marked as a decoy and surfaced as a signal.
	quar := map[string]string{}
	sigs := mirroredValidatorSignals(records, got, quar, "pot.test")
	if len(sigs) != 1 || sigs[0].Context != "mirrored_fingerprint" {
		t.Fatalf("want one mirrored_fingerprint signal, got %+v", sigs)
	}
	if quar["/status"] != mirroredDecoyReason {
		t.Fatalf("route should be quarantined with the mirrored reason, got %q", quar["/status"])
	}
}

func TestMirroredValidatorAllowsStableEtag(t *testing.T) {
	records := []decoyRow{
		mvRow("1", "/status", mvBody, `"a1b2c3d4"`),
		mvRow("2", "/status", mvBody, `"a1b2c3d4"`), // same bytes, same validator: a real cache
	}
	if got := mirroredValidatorDecoys(records); len(got) != 0 {
		t.Fatalf("a stable ETag on an unchanged body must not be flagged, got %v", got)
	}
}

func TestMirroredValidatorAllowsChangedBody(t *testing.T) {
	records := []decoyRow{
		mvRow("1", "/status", mvBody, `"a1b2c3d4"`),
		mvRow("2", "/status", mvBody+"<!-- updated -->", `"e5f6a7b8"`), // body changed, so a new ETag is correct
	}
	if got := mirroredValidatorDecoys(records); len(got) != 0 {
		t.Fatalf("a new ETag for a changed body is legitimate, got %v", got)
	}
}

func TestMirroredValidatorIgnoresTinyBody(t *testing.T) {
	records := []decoyRow{
		mvRow("1", "/ping", "ok", `"a1"`),
		mvRow("2", "/ping", "ok", `"a2"`), // under mirroredMinBody: says nothing
	}
	if got := mirroredValidatorDecoys(records); len(got) != 0 {
		t.Fatalf("a tiny identical body must not be flagged, got %v", got)
	}
}

func TestMirroredValidatorIgnoresNoEtag(t *testing.T) {
	records := []decoyRow{
		mvRow("1", "/status", mvBody, ""),
		mvRow("2", "/status", mvBody, ""), // no validator at all: nothing to contradict
	}
	if got := mirroredValidatorDecoys(records); len(got) != 0 {
		t.Fatalf("a route that sends no ETag must not be flagged, got %v", got)
	}
}
