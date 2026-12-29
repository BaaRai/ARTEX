package traffic

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// urlsByTime reads the whole list in small pages, sorted by time.
func urlsByTime(t *testing.T, tr *Traffic, order string) []string {
	t.Helper()
	var urls []string
	for page := 0; ; page++ {
		rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: order}, page, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			urls = append(urls, r.URL)
		}
		if (page+1)*2 >= total {
			return urls
		}
	}
}

// checkOrder compares both directions of the list and the HAR export with want,
// oldest first.
func checkOrder(t *testing.T, tr *Traffic, when string, want []string) {
	t.Helper()
	asc, desc := urlsByTime(t, tr, "asc"), urlsByTime(t, tr, "desc")
	slices.Reverse(desc)
	doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var exported []string
	for _, e := range doc.Log.Entries {
		exported = append(exported, e.Request.URL)
	}
	// The rows tie in this column, so they go by their order, newest first.
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "status", Order: "asc"}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var tied, searched []string
	for _, r := range rows {
		tied = append(tied, r.URL)
	}
	slices.Reverse(tied)
	for page := 0; page*3 < len(want); page++ { // the list the agents search
		rows, err := tr.queryForTasks("", "", "", page, 3, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			searched = append(searched, r.URL)
		}
	}
	slices.Reverse(searched)
	for name, got := range map[string][]string{"asc": asc, "desc": desc, "HAR export": exported, "tied": tied, "agent search": searched} {
		if !slices.Equal(got, want) {
			t.Errorf("%s, %s (oldest first):\n got %v\nwant %v", when, name, got, want)
		}
	}
}

func purgeHost(t *testing.T, tr *Traffic, host string) {
	t.Helper()
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
}

func importHAR(t *testing.T, tr *Traffic, doc HAR, want int) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.ImportHAR(raw, HARImportOptions{}); err != nil || res.Imported != want {
		t.Fatalf("ImportHAR = %+v, %v, want %d imported", res, err, want)
	}
}

// oneSecond records n exchanges on two hosts in turn, all in one second, while
// the counter of the ids rolls over from 9999 to 0000.
func oneSecond(t *testing.T, tr *Traffic, n int) []string {
	t.Helper()
	tr.seq.Store(9999 - int64(n)/2)
	var urls []string
	for i := range n {
		host := []string{"a.example", "b.example"}[i%2]
		tr.record(newFlow(host, "GET", fmt.Sprintf("/step%d", i), nil, nil))
		urls = append(urls, fmt.Sprintf("http://%s/step%d", host, i))
	}
	// The test may cross a second. The id stays as it is, only its counter counts.
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=1700000000`); err != nil {
		t.Fatal(err)
	}
	return urls
}

func TestOrderSurvivesCounterRollover(t *testing.T) {
	tr, _ := openTraffic(t)
	checkOrder(t, tr, "recorded", oneSecond(t, tr, 8))
}

// Exporting, purging and importing one host gives its rows new rowids. Every
// exchange must go back to its place between those of the other host.
func TestOrderSurvivesPartialRestore(t *testing.T) {
	for _, way := range []string{"HAR", "archive"} {
		t.Run(way, func(t *testing.T) {
			tr, _ := openTraffic(t)
			want := oneSecond(t, tr, 8)
			var restore func(*Traffic)
			if way == "HAR" {
				doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1, Host: "a.example"}, HARExportOptions{})
				if err != nil {
					t.Fatal(err)
				}
				slices.Reverse(doc.Log.Entries) // the place in the file must not matter
				restore = func(tr *Traffic) { importHAR(t, tr, doc, 4) }
			} else {
				dir := filepath.Join(t.TempDir(), "traffic")
				if n, err := tr.ExportHosts([]string{"a.example"}, dir); err != nil || n != 4 {
					t.Fatalf("ExportHosts = %d, %v", n, err)
				}
				restore = func(tr *Traffic) {
					if n, err := tr.ImportArchive(dir); err != nil || n != 4 {
						t.Fatalf("ImportArchive = %d, %v", n, err)
					}
				}
			}
			purgeHost(t, tr, "a.example")
			restore(tr)
			checkOrder(t, tr, "restored", want)

			other, _ := openTraffic(t)
			restore(other)
			checkOrder(t, other, "restored elsewhere", []string{want[0], want[2], want[4], want[6]})
		})
	}
}

// A capture of another tool has no ordinals. Importing it again after a purge of
// one host puts the exchanges back too, with and without fractions of a second.
func TestOrderSurvivesPartialImportOfForeignHAR(t *testing.T) {
	for name, start := range map[string]string{"fractions": "2026-01-02T03:04:05.%d00Z", "whole seconds": "2026-01-02T03:04:05Z"} {
		t.Run(name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			doc := HAR{Log: &HARLog{Version: HARVersion}}
			var want []string
			for i := range 8 {
				at := start
				if name == "fractions" {
					at = fmt.Sprintf(start, i/2) // two share one, there the place decides
				}
				u := fmt.Sprintf("https://%s/step%d", []string{"a.example", "b.example"}[i%2], i)
				want = append(want, u)
				doc.Log.Entries = append(doc.Log.Entries, HAREntry{
					StartedDateTime: at,
					Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
					Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
				})
			}
			if name == "fractions" { // the time decides, not the place in the file
				doc.Log.Entries[1], doc.Log.Entries[6] = doc.Log.Entries[6], doc.Log.Entries[1]
			}
			importHAR(t, tr, doc, 8)
			checkOrder(t, tr, "imported", want)
			purgeHost(t, tr, "a.example")
			importHAR(t, tr, doc, 4)
			checkOrder(t, tr, "imported again", want)
		})
	}
}

// An ordinal from a file is only a number somebody wrote. A bad one is ignored.
func TestImportIgnoresInvalidOrdinal(t *testing.T) {
	for _, stored := range []any{nil, "", "0", "-5", "x", "9223372036854775807", "99999999999999999999", 1767323045000000001, true, []int{1}} {
		tr, _ := openTraffic(t)
		importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: []HAREntry{{
			StartedDateTime: "2026-01-02T03:04:05Z", ArtexExchangeID: "1767323045-0042", ArtexOrdinal: stored,
			Request: HARRequest{Method: "GET", URL: "http://a.example/", HTTPVersion: "HTTP/1.1"}, Response: HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		}}}}, 1)
		var got int64
		if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges`).Scan(&got); err != nil || got != 1767323045*ordinalSecond+legacyOrdinalSlot+42 {
			t.Errorf("ordinal %v was stored as %d, %v", stored, got, err)
		}
	}
}

// A database from before the ordinal: recorded rows go by their id, imported ones
// by the order in which they were stored. An archive written at that time gives
// the same ordinals, and so does a row an older build adds after the upgrade.
func TestOrdinalsOfLegacyRows(t *testing.T) {
	dir := t.TempDir()
	insert := func(q *sql.DB, id string, ts any) {
		t.Helper()
		if _, err := q.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,'a.example','GET','/','http://a.example/',200,'',0,0,'')`, id, ts); err != nil {
			t.Fatal(err)
		}
	}
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(`ALTER TABLE exchanges DROP COLUMN ordinal; CREATE INDEX idx_ex_ts ON exchanges(ts)`); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		id       string
		ts       any
		position int64
	}{
		{"1700000000-0007", 1700000000, 1}, {"har-ff", 1700000000, 2}, {"har-00", 1700000000, 3}, {"1700000000-0003", 1700000000, 4},
		{"1700000001-123456789012345678901234567890", 1700000001, 1}, {"1-2-3", 1700000001, 2}, {"1700000001-", 1700000001, 3}, {"-7", 1700000001, 4},
		{"no-time", nil, 1}, {"har-late", int64(253402300799), 1}, {"har-early", -5, 1},
	}
	for _, r := range rows {
		insert(old, r.id, r.ts)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	open := func() *Traffic {
		t.Helper()
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		return tr
	}
	ordinal := func(tr *Traffic, id string) (v int64) {
		t.Helper()
		if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges WHERE id=? AND typeof(ordinal)='integer'`, id).Scan(&v); err != nil {
			t.Fatal(id, err)
		}
		return v
	}
	tr := open()
	for _, r := range rows {
		ts := int64(0)
		switch v := r.ts.(type) {
		case int:
			ts = int64(v)
		case int64:
			ts = v
		}
		if got, want := ordinal(tr, r.id), legacyOrdinal(r.id, ts, r.position); got != want || !storedOrdinal(got) {
			t.Errorf("%s: ordinal %d, want %d", r.id, got, want)
		}
	}
	for _, pair := range [][2]string{{"har-ff", "har-00"}, {"har-00", "1700000000-0003"}, {"1700000000-0003", "1700000000-0007"}} {
		if ordinal(tr, pair[0]) >= ordinal(tr, pair[1]) {
			t.Errorf("%s must come before %s", pair[0], pair[1])
		}
	}

	insert(tr.DB(), "1700000000-0005", 1700000000) // an older build knows no ordinal
	before := ordinal(tr, "1700000000-0003")
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr = open()
	if got := ordinal(tr, "1700000000-0005"); got != legacyOrdinal("1700000000-0005", 1700000000, 1) {
		t.Errorf("row of an older build: ordinal %d", got)
	}
	if got := ordinal(tr, "1700000000-0003"); got != before {
		t.Errorf("ordinal changed from %d to %d by opening again", before, got)
	}
}

func TestImportArchiveWithoutOrdinals(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := range 4 {
		id := fmt.Sprintf("1700000000-000%d", i)
		host := []string{"a.example", "b.example"}[i%2]
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,ordinal)
VALUES(?,1700000000,?,'GET','/',?,200,'',0,0,'',?)`, id, host, "http://"+host+"/"+id, legacyOrdinal(id, 1700000000, 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES(?,'','')`, id); err != nil {
			t.Fatal(err)
		}
	}
	want := urlsByTime(t, tr, "asc")
	dir := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{"a.example"}, dir); err != nil {
		t.Fatal(err)
	}
	raw, snapshot := readManifest(t, dir)
	if !strings.Contains(raw, `"ordinal"`) {
		t.Fatal("the archive has no ordinals to remove")
	}
	for i := range snapshot.Exchanges {
		snapshot.Exchanges[i].Ordinal = 0
	}
	stripped, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), stripped, 0o600); err != nil {
		t.Fatal(err)
	}
	purgeHost(t, tr, "a.example")
	if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("ImportArchive = %d, %v", n, err)
	}
	checkOrder(t, tr, "restored", want)
}

func readManifest(t *testing.T, dir string) (string, ArchiveSnapshot) {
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

func TestNextOrdinalAlwaysGrows(t *testing.T) {
	var tr Traffic
	first := tr.nextOrdinal(time.Unix(200, 0))
	if back := tr.nextOrdinal(time.Unix(100, 0)); back <= first {
		t.Fatalf("clock set back: %d after %d", back, first)
	}
	var mu sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				v := tr.nextOrdinal(time.Unix(300, 0))
				mu.Lock()
				if seen[v] {
					t.Errorf("ordinal %d given twice", v)
				}
				seen[v] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
}

// The list sorted by time must not read and sort the whole table.
func TestPageByTimeUsesIndex(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, dir := range []string{"ASC", "DESC"} {
		plan := queryPlan(t, tr, `SELECT id,url FROM exchanges ORDER BY ts `+dir+`, ordinal `+dir+`, id `+dir+` LIMIT 100`)
		t.Log(plan)
		if !strings.Contains(plan, "idx_ex_ts_ordinal") {
			t.Errorf("%s: %s", dir, plan)
		}
	}
	var old int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='idx_ex_ts'`).Scan(&old); err != nil || old != 0 {
		t.Errorf("old index still there: %d, %v", old, err)
	}
}

// Every way to record traffic stores an ordinal, in the order of the calls.
func TestEveryRecorderStoresOrdinal(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("a.example", "GET", "/1", nil, nil))
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "http://a.example/2", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://a.example/3", Status: 200}); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("http://a.example/4")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.recordStreamStart(requestView{method: "GET", url: u}, responseView{status: 200}, "sse", nil, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := tr.DB().Query(`SELECT url FROM exchanges WHERE ordinal>0 ORDER BY ordinal`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		got = append(got, u[len(u)-1:])
	}
	if !slices.Equal(got, []string{"1", "2", "3", "4"}) {
		t.Errorf("exchanges with an ordinal, in order: %v, want all four", got)
	}
}

// Rows an older build imported from a HAR file and rows imported again after the
// upgrade share the positions inside each second.
func TestLegacyImportReturnsToItsPlace(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	var want []string
	for i := range 9 {
		u := fmt.Sprintf("https://%s/step%d", []string{"a.example", "b.example"}[i%2], i)
		want = append(want, u)
		doc.Log.Entries = append(doc.Log.Entries, HAREntry{
			StartedDateTime: fmt.Sprintf("2026-01-02T03:04:0%dZ", (i+6)/9), // three entries, then six
			Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
			Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	importHAR(t, tr, doc, 9)
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ordinal=0`); err != nil {
		t.Fatal(err)
	}
	if err := tr.initIndex(); err != nil { // what opening the database does
		t.Fatal(err)
	}
	checkOrder(t, tr, "upgraded", want)
	purgeHost(t, tr, "a.example")
	importHAR(t, tr, doc, 5)
	checkOrder(t, tr, "imported again", want)
}

// Equal ordinals are possible in files. The id still gives one fixed order.
func TestEqualOrdinalsStayStable(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	for _, id := range []string{"c", "a", "b"} {
		doc.Log.Entries = append(doc.Log.Entries, HAREntry{
			StartedDateTime: "2026-01-02T03:04:05Z", ArtexExchangeID: id, ArtexOrdinal: "1767323045000000001",
			Request: HARRequest{Method: "GET", URL: "http://a.example/" + id, HTTPVersion: "HTTP/1.1"}, Response: HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	importHAR(t, tr, doc, 3)
	checkOrder(t, tr, "imported", []string{"http://a.example/a", "http://a.example/b", "http://a.example/c"})
}

// Entries of one second go by their start time first and by their place in the
// file second, however close they are, also at the very end of the second.
func TestForeignHARGoesByStartTimeThenPlace(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	want := make([]string, 9)
	for i, e := range []struct {
		fraction string
		place    int
	}{
		{".000000100", 3}, {".999999999", 6}, {".000000101", 5}, {".000000099", 2}, {".999999999", 7},
		{"", 0}, {".000000001", 1}, {".000000100", 4}, {".999999999", 8},
	} {
		u := fmt.Sprintf("https://%s/entry%d", []string{"a.example", "b.example"}[i%2], i)
		want[e.place] = u
		doc.Log.Entries = append(doc.Log.Entries, HAREntry{
			StartedDateTime: "2026-01-02T03:04:05" + e.fraction + "Z",
			Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
			Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	importHAR(t, tr, doc, 9)
	checkOrder(t, tr, "imported", want)
	purgeHost(t, tr, "a.example")
	importHAR(t, tr, doc, 5)
	checkOrder(t, tr, "imported again", want)
	var outside int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE ordinal/1000000000<>ts`).Scan(&outside); err != nil || outside != 0 {
		t.Errorf("%d ordinals are outside their second, %v", outside, err)
	}
}

// A number that no Go type can hold is as harmless as any other wrong value.
func TestImportIgnoresHugeOrdinalNumber(t *testing.T) {
	tr, _ := openTraffic(t)
	raw := `{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"startedDateTime":"2026-01-02T03:04:05Z","_artexOrdinal":1e309,
"request":{"method":"GET","url":"http://a.example/","httpVersion":"HTTP/1.1"},"response":{"status":200,"httpVersion":"HTTP/1.1"}}]}}`
	if res, err := tr.ImportHAR([]byte(raw), HARImportOptions{}); err != nil || res.Imported != 1 {
		t.Fatalf("ImportHAR = %+v, %v", res, err)
	}
	var got int64
	if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges`).Scan(&got); err != nil || got != 1767323045*ordinalSecond+1 {
		t.Errorf("ordinal = %d, %v", got, err)
	}
}

// An older build that runs after the upgrade stores rows without an ordinal. They
// come after the ones already in that second, also when some of those are gone.
func TestBackfillContinuesAfterStoredRows(t *testing.T) {
	tr, _ := openTraffic(t)
	add := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1700000000,'a.example','GET','/',?,200,'',0,0,'')`, id, id); err != nil {
				t.Fatal(err)
			}
		}
		if err := tr.initIndex(); err != nil { // what opening the database does
			t.Fatal(err)
		}
	}
	check := func(when string, want ...string) {
		t.Helper()
		if got := urlsByTime(t, tr, "asc"); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	add("har-d", "har-c")
	add("har-b")
	check("added later", "har-d", "har-c", "har-b")
	if _, err := tr.DB().Exec(`DELETE FROM exchanges WHERE id='har-d'`); err != nil {
		t.Fatal(err)
	}
	add("har-a", "1700000000-0001")
	check("added after a purge", "har-c", "har-b", "har-a", "1700000000-0001")
}
