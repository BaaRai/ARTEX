package traffic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func readTrafficArchive(t *testing.T, dir string) (string, ArchiveSnapshot) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	return string(raw), snapshot
}

// Archiving a task exports the traffic of its hosts and then deletes it from the
// live store. The recorded messages of a WebSocket or SSE exchange must come
// back with the exchange, large payloads and the limit marker included.
func TestArchiveRoundTripKeepsStreamMessages(t *testing.T) {
	const host = "stream.example.com"
	tr, _ := openTraffic(t)
	tr.record(newFlow(host, "GET", "/events", nil, nil, withRespType("text/event-stream")))
	id := onlyExchangeID(t, tr)
	big := strings.Repeat("B", maxStreamInline+1) // goes to the blob store
	st := &streamState{id: id}
	tr.persistStream(st, []streamRow{
		{ts: 1, direction: "s2c", event: "delta", eventID: "e1", retry: 3, size: 5, payload: []byte("hello"), ctype: "text/plain"},
		{ts: 2, direction: "s2c", size: len(big), payload: []byte(big), truncated: true, ctype: "text/plain"},
		{ts: 3, direction: "c2s", kind: 2, size: 3, payload: []byte{0xff, 0x00, 0xfe}},
		{ts: 4, direction: "c2s", kind: 1, size: 0},
	})
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,99,5,'meta',0,2,?)`, id, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	dump := func() []string {
		t.Helper()
		rows, err := tr.DB().Query(`SELECT json_array(seq,ts,direction,kind,event,event_id,retry,size,typeof(payload),hex(payload),payload_blob,truncated,
 EXISTS(SELECT 1 FROM blob_refs r WHERE r.hash=payload_blob AND r.exchange_id=m.exchange_id)) FROM stream_messages m WHERE exchange_id=? ORDER BY seq`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rowsBefore := dump()
	if len(rowsBefore) != 5 {
		t.Fatalf("recorded %d rows, want 5", len(rowsBefore))
	}
	_, before, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("transcript before archiving: ok=%v err=%v", ok, err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 1 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	raw, snapshot := readTrafficArchive(t, dir)
	if snapshot.Version != archiveVersionV3 {
		t.Fatalf("version = %d, want %d", snapshot.Version, archiveVersionV3)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if left := dump(); len(left) != 0 {
		t.Fatalf("archiving left %d messages behind", len(left))
	}
	// The second import finds the exchange and must not add its messages again.
	for i, want := range []int64{1, 0} {
		if n, err := tr.ImportArchive(dir); err != nil || n != want {
			t.Fatalf("import %d = %d, %v; want %d", i+1, n, err, want)
		}
	}

	if got := dump(); !reflect.DeepEqual(got, rowsBefore) {
		t.Fatalf("rows after restore:\n%.600q\nwant:\n%.600q", got, rowsBefore)
	}
	_, after, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || string(after) != string(before) {
		t.Fatalf("transcript after restore has %d bytes (found: %v), want the %d recorded", len(after), ok, len(before))
	}
	again := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{host}, again); err != nil {
		t.Fatal(err)
	}
	if second, _ := readTrafficArchive(t, again); second != raw {
		t.Fatal("exporting the restored exchange gives another traffic.json")
	}
}

// Without stream messages the archive stays at version 2, which older builds read.
func TestArchiveWithoutStreamMessagesStaysVersion2(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("plain.example.com", "GET", "/", nil, nil))
	dir := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{"plain.example.com"}, dir); err != nil {
		t.Fatal(err)
	}
	raw, snapshot := readTrafficArchive(t, dir)
	if snapshot.Version != archiveVersionV2 || strings.Contains(raw, "stream_messages") {
		t.Fatalf("version = %d, want %d without stream_messages: %s", snapshot.Version, archiveVersionV2, raw)
	}
}
