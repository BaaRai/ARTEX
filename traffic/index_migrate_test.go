package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A database written before the index held visible text still has markup in
// ex_fts. Opening it must rewrite those rows once, so a search for a visible
// word finds the page and a search for a tag does not.
func TestVisibleTextMigrationRewritesExistingRows(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	page := `<html><body><h1>Panel Jenkins sin autenticacion</h1>
<script>var marcadorDeScriptZzz = "no-debe-buscarse"</script></body></html>`
	recordPage(t, tr, "jenkins.example", "/cli", "text/html", []byte(page))
	tr.ftsq.wait()

	// Simulate a database written by the old code: the indexed text is the raw
	// body, and no marker records the conversion.
	if _, err := tr.db.Exec(`INSERT OR REPLACE INTO ex_fts(rowid,content)
SELECT rowid, ? FROM exchanges`, page); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`DELETE FROM index_meta`); err != nil {
		t.Fatal(err)
	}
	if got := secFTSRowsMatching(t, tr, "marcadorDeScriptZzz"); got != 1 {
		t.Fatalf("fixture is wrong: the raw body should be indexed before the migration, got %d rows", got)
	}
	tr.Close()

	// Reopen the same store: the migration runs on start.
	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })

	if got := secFTSRowsMatching(t, reopened, "Jenkins"); got != 1 {
		t.Errorf("visible text not found after the migration: %d rows", got)
	}
	if got := secFTSRowsMatching(t, reopened, "marcadorDeScriptZzz"); got != 0 {
		t.Errorf("script text still indexed after the migration: %d rows", got)
	}
}

// The marker must make the conversion a one-time cost: a second open does not
// rewrite anything, even if rows were added in between.
func TestVisibleTextMigrationRunsOnce(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	tr.Close()

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	value, err := indexMetaValue(context.Background(), mustConn(t, reopened), indexMetaVisibleText)
	if err != nil {
		t.Fatal(err)
	}
	if value == "" {
		t.Fatal("the conversion marker was not written")
	}

	// A row recorded after the conversion keeps its own text and is not touched.
	recordPage(t, reopened, "later.example", "/x", "text/html",
		[]byte(`<html><body><p>texto-posterior-zzz</p></body></html>`))
	reopened.Close()

	again, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { again.Close() })
	if got := secFTSRowsMatching(t, again, "texto-posterior-zzz"); got != 1 {
		t.Errorf("a row recorded after the conversion was lost: %d rows", got)
	}
}

// A body that is not markup keeps every byte through the conversion.
func TestVisibleTextMigrationKeepsJSON(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	recordPage(t, tr, "api.example", "/login", "application/json",
		[]byte(`{"token":"valor-json-zzz-456"}`))
	tr.ftsq.wait()
	if _, err := tr.db.Exec(`DELETE FROM index_meta`); err != nil {
		t.Fatal(err)
	}
	tr.Close()

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	if got := secFTSRowsMatching(t, reopened, "valor-json-zzz-456"); got != 1 {
		t.Errorf("JSON body lost after the conversion: %d rows", got)
	}
}

// A store that never had traffic must not fail or write a marker it cannot use.
func TestVisibleTextMigrationOnEmptyStore(t *testing.T) {
	tr, dir := openTraffic(t)
	tr.Close()

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening an empty store failed: %v", err)
	}
	defer reopened.Close()
	if n, err := reopened.Count(); err != nil || n != 0 {
		t.Fatalf("count=%d err=%v, want an empty store", n, err)
	}
}

func mustConn(t *testing.T, tr *Traffic) *sql.Conn {
	t.Helper()
	conn, err := tr.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// contentTypeFromHead reads the stored header block the same way the recorder
// wrote it, including the CRLF form.
func TestContentTypeFromHead(t *testing.T) {
	cases := []struct{ head, want string }{
		{"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n", "text/html; charset=utf-8"},
		{"HTTP/1.1 200 OK\nContent-Type: application/json\n\n", "application/json"},
		{"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", ""},
		{"", ""},
		{"Content-Type:text/plain", "text/plain"},
	}
	for _, tc := range cases {
		if got := contentTypeFromHead(tc.head); got != tc.want {
			t.Errorf("contentTypeFromHead(%q) = %q, want %q", tc.head, got, tc.want)
		}
	}
}

// The conversion must not depend on the response being small: a page whose
// visible text sits past the inline threshold is still rewritten from the blob.
func TestVisibleTextMigrationReadsSpilledBodies(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	var b strings.Builder
	b.WriteString("<html><body><script>")
	for b.Len() < maxInlineBody+32*1024 {
		b.WriteString("var rellenoZzz = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n")
	}
	b.WriteString("</script><p>aguja-extraida-zzz</p></body></html>")

	recordPage(t, tr, "spilled.example", "/big", "text/html", []byte(b.String()))
	tr.ftsq.wait()
	if _, err := tr.db.Exec(`DELETE FROM index_meta`); err != nil {
		t.Fatal(err)
	}
	tr.Close()

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	if got := secFTSRowsMatching(t, reopened, "aguja-extraida-zzz"); got != 1 {
		t.Errorf("spilled body was not reindexed: %d rows", got)
	}
}

var _ = http.MethodGet

// A page whose rows are all skipped must still advance the cursor. The skip
// exists for index rows whose bodies are gone; before this, a full page of them
// left lastRowID unchanged and the conversion read the same page forever, which
// hung Open and every start after it.
func TestVisibleTextMigrationAdvancesPastSkippedRows(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	ctx := context.Background()
	conn, err := tr.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// More rows than one page, each with an empty URL and an empty body but an
	// existing index entry: every one of them takes the skip branch.
	const rows = 600
	for i := 0; i < rows; i++ {
		id := fmt.Sprintf("skip-%04d", i)
		if _, err := conn.ExecContext(ctx, `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1700000000,'','GET','','',0,'',0,0,'')`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,'','','','')`, id); err != nil {
			t.Fatal(err)
		}
		var rowid int64
		if err := conn.QueryRowContext(ctx, `SELECT rowid FROM exchanges WHERE id=?`, id).Scan(&rowid); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,'texto-previo-zzz')`, rowid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM index_meta`); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	tr.Close()

	done := make(chan error, 1)
	go func() {
		reopened, err := Open(dir, "127.0.0.1:0")
		if reopened != nil {
			reopened.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("open after a page of skipped rows: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the conversion never finished: a skipped page left the cursor unchanged")
	}
}

// A query error while checking whether a row already has an index entry must
// abort the conversion, not be read as "no entry": the row would then be
// overwritten with empty text and its search would stop working.
func TestRowHasIndexTextReportsErrors(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	ctx := context.Background()
	conn, err := tr.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Rollback() // every later statement on this transaction fails

	indexed, err := rowHasIndexText(ctx, tx, 1)
	if err == nil {
		t.Fatalf("rowHasIndexText returned (%v, nil) on a closed transaction; the error must surface", indexed)
	}
	if indexed {
		t.Error("a failed query reported an existing index entry")
	}
}

// A captured body can be gzip: indexing the compressed bytes would index noise.
// The migration must decode first, as capture does.
func TestVisibleTextMigrationDecodesCompressedBodies(t *testing.T) {
	tr, dir := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	ctx := context.Background()
	conn, err := tr.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(`<html><body><p>aguja-comprimida-zzz</p></body></html>`)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := conn.ExecContext(ctx, `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('gz-1',1700000000,'gz.example','GET','/x','http://gz.example/x',200,'text/html',0,?, '')`, buf.Len()); err != nil {
		t.Fatal(err)
	}
	// The stored head is a real header block: the line separator is a newline,
	// and the encoding lives in it. A fixture that writes the escape sequence
	// literally produces a head no header scan can read.
	respHead := "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: gzip\n"
	if _, err := conn.ExecContext(ctx, `INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES('gz-1','GET /x HTTP/1.1','',?,?)`, respHead, buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM index_meta`); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	tr.Close()

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	if got := secFTSRowsMatching(t, reopened, "aguja-comprimida-zzz"); got != 1 {
		t.Errorf("a gzip body was not decoded before indexing: %d rows", got)
	}
}

// Each side gets its own allowance: a large response must not consume the
// request's share of the index.
func TestReindexBodyTextClipsEachSideIndependently(t *testing.T) {
	big := strings.Repeat("respuesta ", maxIndexBody/9)
	got := reindexBodyText([]byte(big), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
	if len(got) > maxIndexBody {
		t.Errorf("clipped text is %d bytes, the limit is %d", len(got), maxIndexBody)
	}
	if got == "" {
		t.Error("a large text body produced no index text")
	}
}
