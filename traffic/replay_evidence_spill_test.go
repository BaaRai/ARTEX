package traffic

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordReplayRejectsBodySpillErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		request  []byte
		response []byte
		wantErr  string
	}{
		{name: "request", request: bytes.Repeat([]byte("r"), maxInlineBody+1), response: []byte("small"), wantErr: "spilling request body"},
		{name: "response", request: []byte("small"), response: bytes.Repeat([]byte("s"), maxInlineBody+1), wantErr: "spilling response body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, dir := openTraffic(t)
			blobs := filepath.Join(dir, "_blobs")
			if err := os.RemoveAll(blobs); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(blobs, []byte("not a directory"), 0o600); err != nil {
				t.Fatal(err)
			}
			id, err := tr.RecordReplay(ReplayExchange{
				TaskID: 42, Method: "POST", URL: "https://api.example.test/proof", Status: 200,
				ContentType: "text/plain", ReqHead: "POST /proof HTTP/1.1\nContent-Type: text/plain\n", RespHead: "HTTP/1.1 200 OK\n",
				Request: tc.request, Response: tc.response,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RecordReplay = (id=%q, err=%v), want %q", id, err, tc.wantErr)
			}
			if id != "" {
				t.Fatalf("failed replay commit returned exchange ID %q", id)
			}
			var count int
			if queryErr := tr.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE task_id='42'`).Scan(&count); queryErr != nil {
				t.Fatal(queryErr)
			}
			if count != 0 {
				t.Fatalf("spill failure committed %d incomplete replay exchanges", count)
			}
		})
	}
}
