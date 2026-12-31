package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestLatestProbeMissingBlobReturnsError(t *testing.T) {
	tr, _ := openTraffic(t)
	// A body above maxInlineBody spills to a blob file and stores only an inline preview in resp_body.
	body := bytes.Repeat([]byte("A"), maxInlineBody+1024)
	tr.record(newFlow("app.example", "GET", "/probe", nil, body))
	var id string
	var respBody []byte
	var respBlob string
	if err := tr.db.QueryRow(`SELECT e.id, b.resp_body, b.resp_blob FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`).Scan(&id, &respBody, &respBlob); err != nil {
		t.Fatal(err)
	}
	if respBlob == "" || len(respBody) >= len(body) {
		t.Fatalf("fixture did not spill body to blob with preview: inline=%d bytes blob=%q", len(respBody), respBlob)
	}
	// Remove the blob from disk so the exchange's spilled body cannot be read.
	p, err := tr.blobPath(respBlob)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	st, ln, bh, ok, err := tr.LatestProbeResponse("app.example", "/probe", 0)
	if err == nil || ok || st != 0 || ln != 0 || bh != "" {
		t.Fatalf("missing spilled blob must return an error, got st=%d ln=%d bh=%q ok=%v err=%v", st, ln, bh, ok, err)
	}
}

func TestLatestProbeMissingBodyRowReturnsError(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("app.example", "GET", "/probe", nil, []byte("real probe body")))
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`DELETE FROM exchange_bodies WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	st, ln, bh, ok, err := tr.LatestProbeResponse("app.example", "/probe", 0)
	if err == nil || ok || st != 0 || ln != 0 || bh != "" {
		t.Fatalf("missing body row must return an error, got st=%d ln=%d bh=%q ok=%v err=%v", st, ln, bh, ok, err)
	}
}

func TestLatestProbeNormalBodyHash(t *testing.T) {
	tr, _ := openTraffic(t)
	body := []byte("hello probe body")
	tr.record(newFlow("app.example", "GET", "/probe", nil, body))
	st, ln, bh, ok, err := tr.LatestProbeResponse("app.example", "/probe", 0)
	want := sha256.Sum256(body)
	if err != nil || !ok || st != 200 || ln != int64(len(body)) || bh != hex.EncodeToString(want[:]) {
		t.Fatalf("unexpected hash result: st=%d ln=%d bh=%q ok=%v err=%v, want st=200 ln=%d bh=%x", st, ln, bh, ok, err, len(body), want)
	}
}

func TestLatestProbeSpilledBlobBodyHash(t *testing.T) {
	tr, _ := openTraffic(t)
	body := bytes.Repeat([]byte("B"), maxInlineBody+1024)
	tr.record(newFlow("app.example", "GET", "/probe", nil, body))
	var respBody []byte
	var respBlob string
	if err := tr.db.QueryRow(`SELECT b.resp_body, b.resp_blob FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`).Scan(&respBody, &respBlob); err != nil {
		t.Fatal(err)
	}
	if respBlob == "" || len(respBody) >= len(body) {
		t.Fatalf("fixture did not spill body to blob with preview: inline=%d bytes blob=%q", len(respBody), respBlob)
	}
	st, ln, bh, ok, err := tr.LatestProbeResponse("app.example", "/probe", 0)
	want := sha256.Sum256(body)
	if err != nil || !ok || st != 200 || ln != int64(len(body)) || bh != hex.EncodeToString(want[:]) {
		t.Fatalf("unexpected spilled hash result: st=%d ln=%d bh=%q ok=%v err=%v, want st=200 ln=%d bh=%x", st, ln, bh, ok, err, len(body), want)
	}
}
