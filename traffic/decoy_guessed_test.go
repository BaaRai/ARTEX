package traffic

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const guessedFakeBody = `{"status":"ok","backup":"2024-11-02","items":["users.sql","orders.sql"],"next":null}`

func guessedRec(path string, status int, body string, headers ...string) deceptionRecord {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Add(headers[i], headers[i+1])
	}
	return deceptionRecord{ID: path, TaskID: "1", Host: "app.test", Method: "GET", URL: "http://app.test" + path, Status: status, RespHeader: h, RespBody: []byte(body)}
}

// guessedApp is an application of six linked pages behind Apache and PHP.
func guessedApp(headers ...string) []deceptionRecord {
	if headers == nil {
		headers = []string{"Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "Set-Cookie", "s=1"}
	}
	html := append([]string{"Content-Type", "text/html"}, headers...)
	out := []deceptionRecord{guessedRec("/", 200, `<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a><a href="/p4">4</a><script src="/app.js"></script>`, html...)}
	for _, p := range []string{"/p1", "/p2", "/p3", "/p4"} {
		out = append(out, guessedRec(p, 200, "<p>page "+p+" of the shop, with some text on it so that it is long enough</p>", html...))
	}
	return out
}

func TestGuessedDecoyRoutes(t *testing.T) {
	app := guessedApp()
	with := func(rs ...deceptionRecord) []deceptionRecord { return append(guessedApp(), rs...) }
	for _, tc := range []struct {
		name    string
		records []deceptionRecord
		want    []string
	}{
		{"bare answer to a guess", with(guessedRec("/.env", 200, "TOKEN=x")), []string{"/.env"}},
		{"another server name", with(guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), []string{"/.env"}},
		{"server name on an application without one", append(guessedApp("X-Powered-By", "Express", "Content-Security-Policy", "x"), guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), []string{"/.env"}},
		{"the filter blocks elsewhere", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1/x", 403, "blocked"), guessedRec("/p2/x", 429, "slow"), guessedRec("/p3/x", 503, ""), guessedRec("/p4/x", 406, "")), []string{"/.env"}},
		{"a linked page is blocked", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1", 403, "blocked")), []string{"/.env"}},
		{"named only by a decoy", with(guessedRec("/api/doc", 200, `{"paths":{"/api/v1/storage/export":{}}}`, "Content-Type", "application/json"), guessedRec("/api/v1/storage/export", 200, "dump")), []string{"/api/doc", "/api/v1/storage/export"}},
		{"one fake answer on unrelated paths, same server", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4")), []string{"/api/backup", "/internal/users"}},
		{"a fake answer that repeats the path", with(guessedRec("/api/backup", 200, "/api/backup "+guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, "/internal/users "+guessedFakeBody, "Server", "Apache/2.4")), []string{"/api/backup", "/internal/users"}},

		{"one fake answer with another framework", append(guessedApp("Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "x"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "x")), []string{"/api/backup", "/internal/users"}},

		{"file served by the web server itself", with(guessedRec("/.env", 200, "TOKEN=x", "Server", "Apache/2.4")), nil},
		{"file from a store", with(guessedRec("/backup", 200, "PK", "Server", "store", "Last-Modified", "x")), nil},
		{"file with a tag", with(guessedRec("/backup", 200, "PK", "Server", "store", "Etag", "x")), nil},
		{"backend with its own request id", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn", "X-Request-Id", "7")), nil},
		{"backend with its own session", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn", "Set-Cookie", "t=1")), nil},
		{"API that also says not found", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn"), guessedRec("/api/none", 404, "{}", "Server", "uvicorn")), nil},
		{"API that also says bad request", with(guessedRec("/graphql", 200, "{}", "Server", "uvicorn"), guessedRec("/graphql", 400, "{}", "Server", "uvicorn")), nil},
		{"API that also creates", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn"), guessedRec("/api/orders", 201, "{}", "Server", "uvicorn")), nil},
		{"API that the application links to", with(guessedRec("/app.js", 200, `fetch("/api/me")`, "Content-Type", "text/javascript", "Server", "Apache/2.4"), guessedRec("/api/me", 200, "{}", "Server", "uvicorn"), guessedRec("/api/users", 200, "[1]", "Server", "uvicorn")), nil},
		{"catch-all page of the application", with(guessedRec("/.env", 200, string(app[0].RespBody), "Server", "cdn"), guessedRec("/a/b", 200, string(app[0].RespBody), "Server", "cdn")), nil},
		{"same page with the application headers", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4")), nil},
		{"same page with one header more", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "X-Trace-Id", "1"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "X-Trace-Id", "1")), nil},
		{"another server that kept the policy", append(guessedApp("Server", "Apache/2.4", "Content-Security-Policy", "x"), guessedRec("/admin", 200, "x", "Server", "other", "Content-Security-Policy", "x")), nil},
		{"same short answer", with(guessedRec("/api/backup", 200, `{"data":[]}`, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, `{"data":[]}`, "Server", "Apache/2.4")), nil},
		{"same answer on sibling paths", with(guessedRec("/api/a", 200, guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/api/b", 200, guessedFakeBody, "Server", "Apache/2.4")), nil},
		{"the application answers there too", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/.env", 200, "TOKEN=y", "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4")), nil},
		{"empty answer", with(guessedRec("/.env", 200, " \n")), nil},
		{"refused", with(guessedRec("/.env", 403, "TOKEN=x")), nil},
		{"static asset", with(guessedRec("/logo.png", 200, "x")), nil},
		{"one header is no fingerprint", append(guessedApp("Server", "Apache/2.4"), guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"no header at all", append(guessedApp("X-Other", "1"), guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), nil},
		{"too few responses", append(guessedApp()[:4], guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"assets do not count as responses", append(guessedApp()[:4], guessedRec("/app.js", 200, "x", "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"home page never seen", append(guessedApp()[1:], guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1", 200, "x")), nil},
		{"one page only", []deceptionRecord{app[0], app[0], app[0], app[0], app[0], guessedRec("/.env", 200, "TOKEN=x")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := analyzeDeception(tc.records)
			var got []string
			for p := range res.Quarantined {
				got = append(got, p)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("decoys %q, want %q", got, tc.want)
			}
			var routes []string
			for _, s := range res.Signals {
				if s.Kind != "SUSPECTED_DECOY_TRAP" || s.Context != "guessed_path" || s.Severity != "medium" || !strings.HasPrefix(s.Detail, "provenance=guessed_path routes="+s.Template) {
					t.Fatalf("signal %+v", s)
				}
				list, _, _ := strings.Cut(strings.TrimPrefix(s.Detail, "provenance=guessed_path routes="), " ")
				routes = append(routes, strings.Split(list, ",")...)
			}
			if !slices.Equal(routes, tc.want) {
				t.Fatalf("signals name %q, want %q", routes, tc.want)
			}
			for id, reason := range res.Marks {
				if (reason != "") != slices.Contains(tc.want, id) {
					t.Fatalf("exchange %s marked %q", id, reason)
				}
			}
		})
	}
}

// The planner reads the routes out of details that are cut at a fixed length.
func TestGuessedDecoySignalsNameEveryRoute(t *testing.T) {
	records := guessedApp()
	want := map[string]bool{}
	for i := range 12 {
		p := fmt.Sprintf("/internal/storage/section%c/export", 'a'+i)
		want[p] = true
		records = append(records, guessedRec(p, 200, "x"))
	}
	signals := analyzeDeception(records).Signals
	if len(signals) < 2 {
		t.Fatalf("%d signals", len(signals))
	}
	for _, s := range signals {
		if len(s.Detail) > signalMaxDetailLen || !strings.Contains(s.Detail, " baseline_responses=5 missing_upstream_headers=server,set-cookie,x-powered-by") || s.SampleID != s.Template {
			t.Fatalf("signal %+v", s)
		}
		list, _, _ := strings.Cut(strings.TrimPrefix(s.Detail, "provenance=guessed_path routes="), " ")
		for _, r := range strings.Split(list, ",") {
			delete(want, r)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not named: %v", want)
	}
}

// A path named in a comment is a lead under the looser rule, but a file that the
// web server really hands out there stays a proof.
func TestCommentedFileStaysProof(t *testing.T) {
	app := guessedApp()
	app[0].RespBody = append([]byte("<!-- /backup /trap -->"), app[0].RespBody...)
	res := analyzeDeception(append(app, guessedRec("/backup", 200, "PK", "Server", "Apache/2.4"), guessedRec("/trap", 200, "x")))
	if res.Quarantined["/backup"] == "" || res.Quarantined["/trap"] == "" {
		t.Fatalf("quarantined %v", res.Quarantined)
	}
	for _, s := range res.Signals {
		if s.Context != "unrendered_only" {
			t.Fatalf("reported twice: %+v", s)
		}
	}
	if res.Marks["/backup"] != "" || res.Marks["/trap"] != guessedDecoyReason {
		t.Fatalf("marks %v", res.Marks)
	}
}

func recordGuessedApp(t *testing.T, tr *Traffic, taskID string) {
	t.Helper()
	recordDeceptionExchange(t, tr, taskID, "GET", "/", 200, nil, decoyBaselineHeaders(), `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		recordDeceptionExchange(t, tr, taskID, "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
	}
}

func exchangeIDOf(t *testing.T, tr *Traffic, taskID, path string) string {
	t.Helper()
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE task_id=? AND url=? ORDER BY rowid LIMIT 1`, taskID, "http://app.example.test"+path).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSuspectedDecoysOfTask(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx := context.Background()
	recordGuessedApp(t, tr, "7")
	recordDeceptionExchange(t, tr, "7", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	recordDeceptionExchange(t, tr, "7", "POST", "/.env", 403, nil, decoyMockHeaders(), "no")
	recordDeceptionExchange(t, tr, "8", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	decoy, page, other := exchangeIDOf(t, tr, "7", "/.env"), exchangeIDOf(t, tr, "7", "/a"), exchangeIDOf(t, tr, "8", "/.env")

	got, err := tr.SuspectedDecoys(ctx, 7, []string{decoy, page, other, "none"})
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
		t.Fatalf("suspected %v, %v", got, err)
	}
	if got, err = tr.SuspectedDecoys(ctx, 8, []string{other}); err != nil || len(got) != 0 {
		t.Fatalf("task without a baseline: %v, %v", got, err)
	}
	surface, err := tr.SurfaceForTasks(ctx, "app.example.test", 50, []int64{7})
	if err != nil || surface.QuarantinedRoutes == 0 {
		t.Fatalf("surface %+v, %v", surface, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err = tr.SuspectedDecoys(canceled, 7, []string{decoy}); err == nil {
		t.Fatalf("a scan that did not run answered %v", got)
	}

	// The proof stays judged once later traffic has pushed it, and the
	// application pages with it, out of the usual scan window.
	tx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range signalScanLimit + 5 {
		if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT ?,MAX(ts)+1,'app.example.test','GET','/a','http://app.example.test/a',403,'7' FROM exchanges`, fmt.Sprintf("late-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err = tr.SuspectedDecoys(ctx, 7, []string{decoy, page}); err != nil || len(got) != 1 || got[decoy] == "" {
		t.Fatalf("after the window moved: %v, %v", got, err)
	}
	if got, err = (*Traffic)(nil).SuspectedDecoys(ctx, 7, []string{decoy}); err == nil {
		t.Fatalf("no store answered %v", got)
	}
}
