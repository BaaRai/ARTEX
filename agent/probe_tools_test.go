package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

var probeSleepRe = regexp.MustCompile(`SLEEP\((\d+)\)`)

// probeShop is an application in front of a real SQL engine: the statement and
// its errors are SQLite's, not a simulation of them.
type probeShop struct {
	*matrixRun
	srv  *httptest.Server
	mu   sync.Mutex
	n    int
	last []string // what the parameter held, decoded, one per request
}

func newProbeShop(t *testing.T) *probeShop {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE items(id INTEGER, cat TEXT, name TEXT);
		INSERT INTO items VALUES (1,'Gifts','Blue lamp'),(2,'Gifts','Red vase'),(3,'Books','Go in Depth')`); err != nil {
		t.Fatal(err)
	}
	s := &probeShop{matrixRun: newMatrixRun(t)}
	query := func(q string, args ...any) (string, error) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return "", err
		}
		defer rows.Close()
		out := "<ul>"
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return "", err
			}
			out += "<li>" + name + "</li>"
		}
		return out + "</ul>", rows.Err()
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		v := r.URL.Query().Get("v")
		switch {
		case strings.Contains(r.Header.Get("Content-Type"), "json"):
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			v = fmt.Sprint(in["v"])
		case len(raw) > 0:
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			v = r.PostFormValue("v")
		case strings.HasPrefix(r.URL.Path, "/item/"):
			v = strings.TrimPrefix(r.URL.Path, "/item/")
		}
		s.mu.Lock()
		s.n++
		n := s.n
		s.last = append(s.last, v)
		s.mu.Unlock()
		show := func(page string, err error, status int, message string) {
			if err != nil {
				http.Error(w, message, status)
				return
			}
			fmt.Fprint(w, "<h1>Shop</h1>"+page)
		}
		switch path := r.URL.Path; {
		case path == "/text": // injectable, shows the error
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/quiet": // injectable, hides the error
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			show(page, err, 500, "something went wrong")
		case path == "/silent": // injectable, the error is an empty page
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			if err != nil {
				page = ""
			}
			show(page, nil, 0, "")
		case path == "/number" || strings.HasPrefix(path, "/item/"): // injectable, no quotes around the value
			page, err := query("SELECT name FROM items WHERE id=" + v)
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/quietnumber":
			page, err := query("SELECT name FROM items WHERE id=" + v)
			show(page, err, 500, "something went wrong")
		case path == "/double":
			page, err := query(`SELECT name FROM items WHERE cat="` + v + `"`)
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/safe": // bound parameter, echoes its input
			page, err := query("SELECT name FROM items WHERE cat=?", v)
			show("<p>You searched for "+v+"</p>"+page, err, 500, "x")
		case path == "/waf": // injectable behind a filter
			if strings.ContainsAny(v, `'"`) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			show(query2(query, v))
		case path == "/softwaf":
			if strings.ContainsAny(v, `'"`) {
				fmt.Fprint(w, "Your request was blocked. Incident 42")
				return
			}
			show(query2(query, v))
		case path == "/oddwaf": // refuses only an odd number of quotes
			if strings.Count(v, "'")%2 == 1 || strings.Contains(v, `"`) || strings.HasSuffix(v, "-") {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/strict": // validates
			if strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
				http.Error(w, "bad value", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/manual": // a page about SQL errors
			fmt.Fprint(w, "You have an error in your SQL syntax: what it means")
		case path == "/noisy": // another page every time
			fmt.Fprintf(w, "r%d s%d t%d", rand.Int(), rand.Int(), rand.Int())
		case path == "/flaky": // fails once
			if n == 2 {
				http.Error(w, "SQLITE_ERROR: near \"x\": syntax error", 500)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/broken":
			http.Error(w, "down", 500)
		case path == "/busy":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case path == "/busylater":
			if n > 4 {
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/cut":
			if n > 1 {
				panic(http.ErrAbortHandler)
			}
			fmt.Fprint(w, "welcome")
		case path == "/sleep":
			if m := probeSleepRe.FindStringSubmatch(v); m != nil {
				ms, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(ms) * time.Second)
			}
			fmt.Fprint(w, "done")
		case path == "/template":
			if v == "{{7*7}}" || v == "${7*7}" {
				v = "49"
			}
			fmt.Fprint(w, "<p>Hello "+v+"</p>")
		case path == "/whoami":
			fmt.Fprint(w, "cookie "+r.Header.Get("Cookie"))
		default:
			fmt.Fprint(w, "welcome")
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func query2(query func(string, ...any) (string, error), v string) (string, error, int, string) {
	page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
	return page, err, 500, "x"
}

func (s *probeShop) call(tool actool.CoreTool, ctx context.Context, in map[string]any, out any) string {
	s.t.Helper()
	s.mu.Lock()
	s.n, s.last = 0, nil
	s.mu.Unlock()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		s.t.Fatal(err)
	}
	text := res.Flatten()
	if res.IsError {
		return text
	}
	_, body, framed := strings.Cut(text, "field="+tool.Name()+"]]\n")
	body, _, closed := strings.Cut(body, "\n"+dataClosePrefix)
	if !framed || !closed {
		s.t.Fatalf("the result is not in a data envelope: %s", text)
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		s.t.Fatalf("%v: %s", err, body)
	}
	return text
}

func (s *probeShop) values() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.last)
}

func (s *probeShop) get(path string) map[string]any {
	return map[string]any{"request": map[string]any{"url": s.srv.URL + path}, "param": "v"}
}

func TestVerifySQLi(t *testing.T) {
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").verifySQLiTool()
	post := func(path, contentType, body string) map[string]any {
		return map[string]any{"param": "v", "allow_mutations": true, "request": map[string]any{
			"method": "post", "url": s.srv.URL + path, "body": body, "headers": []wire.Header{{Name: "Content-Type", Value: contentType}}}}
	}
	item := s.get("/item/1")
	item["param"], item["in"] = "1", "path"
	for _, c := range []struct {
		name               string
		in                 map[string]any
		verdict, technique string
		requests           int
	}{
		{"error shown", s.get("/text?v=Gifts"), "confirmed", "error_based", 5},
		{"error hidden behind a 500", s.get("/quiet?v=Gifts"), "likely", "evaluated_expression", 7},
		{"error is an empty page", s.get("/silent?v=Gifts"), "likely", "evaluated_expression", 7},
		{"number", s.get("/number?v=1"), "confirmed", "error_based", 10},
		{"number, error hidden", s.get("/quietnumber?v=1"), "likely", "evaluated_expression", 11},
		{"path segment", item, "confirmed", "error_based", 10},
		{"double quotes", s.get("/double?v=Gifts"), "confirmed", "error_based", 11},
		{"form", post("/text", "application/x-www-form-urlencoded", "v=Gifts"), "confirmed", "error_based", 5},
		{"json", post("/text", "application/json", `{"v":"Gifts"}`), "confirmed", "error_based", 5},
		{"bound parameter with an echo", s.get("/safe?v=Gifts"), "not_detected", "", 0},
		{"filter", s.get("/waf?v=Gifts"), "filtered", "", 0},
		{"filter that answers 200", s.get("/softwaf?v=Gifts"), "filtered", "", 0},
		{"filter on odd quotes", s.get("/oddwaf?v=7"), "filtered", "", 0},
		{"validation", s.get("/strict?v=7"), "not_detected", "", 0},
		{"page about errors", s.get("/manual?v=a"), "inconclusive", "", 1},
		{"page that changes", s.get("/noisy?v=a"), "inconclusive", "", 0},
		{"one failure", s.get("/flaky?v=a"), "inconclusive", "", 0},
		{"target is down", s.get("/broken?v=a"), "inconclusive", "", 1},
		{"rate limit", s.get("/busy?v=a"), "inconclusive", "", 1},
		{"lost answers", s.get("/cut?v=a"), "inconclusive", "", 2},
		{"unused parameter", s.get("/other?v=a"), "not_detected", "", 0},
	} {
		var out probeVerdict
		text := s.call(tool, s.ctx, c.in, &out)
		if out.Verdict != c.verdict || out.Technique != c.technique {
			t.Errorf("%s: %s %s, want %s %s: %s", c.name, out.Verdict, out.Technique, c.verdict, c.technique, text)
		}
		if out.RequestsSent != len(s.values()) || out.RequestsSent != len(out.Steps) || out.RequestsSent > 16 || c.requests > 0 && out.RequestsSent != c.requests {
			t.Errorf("%s: %d requests sent, %d seen, %d shown, want %d", c.name, out.RequestsSent, len(s.values()), len(out.Steps), c.requests)
		}
		for _, step := range out.Steps {
			if step.Error == "" && step.ExchangeID == "" {
				t.Errorf("%s: %s has no exchange", c.name, step.Step)
			}
		}
	}
	for _, e := range s.tr.exchanges {
		if e.TaskID != "7" || e.IntentID != 99 {
			t.Fatalf("recorded for task %s, intent %d", e.TaskID, e.IntentID)
		}
	}
}

// The session of a recorded request is reused and never shown.
func TestProbeReusesTheRecordedSession(t *testing.T) {
	s := newProbeShop(t)
	id := s.record("GET", s.srv.URL+"/whoami?v=1", "", session(aliceSession))
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), s.ctx, map[string]any{"exchange_id": id, "param": "v", "probes": []any{map[string]any{"value": "2"}}}, &out)
	if len(out.Same) != 1 || strings.Contains(text, aliceSession) {
		t.Errorf("%s", text)
	}
	if last := s.tr.exchanges[len(s.tr.exchanges)-1]; !strings.Contains(string(last.RequestHead), aliceSession) || !strings.Contains(last.URL, "v=2") {
		t.Errorf("sent %s", last.RequestHead)
	}
}

func TestProbeToolsRefuseBeforeSending(t *testing.T) {
	s := newProbeShop(t)
	set := NewToolSet(nil, "worker")
	with := func(in map[string]any, k string, v any) map[string]any { in[k] = v; return in }
	request := func(method, url string, headers ...wire.Header) map[string]any {
		return map[string]any{"param": "v", "request": map[string]any{"method": method, "url": url, "headers": headers, "body": "v=1"}}
	}
	one := []any{map[string]any{"value": "x"}}
	for _, c := range []struct {
		tool actool.CoreTool
		in   map[string]any
		want string
	}{
		{set.verifySQLiTool(), map[string]any{"param": "v"}, "either exchange_id or request"},
		{set.verifySQLiTool(), with(s.get("/text?v=1"), "exchange_id", "1"), "either exchange_id or request"},
		{set.verifySQLiTool(), map[string]any{"param": "v", "exchange_id": "nope"}, "complete exchange of this task"},
		{set.verifySQLiTool(), request("GET", "/relative"), "absolute"},
		{set.verifySQLiTool(), request("POST", s.srv.URL+"/text"), "allow_mutations"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/items/7/delete?v=1"), "allow_mutations"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/logout?v=1"), "logout_route"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/text?v=1", wire.Header{Name: "Host", Value: "other.test"}), "other_host_header"},
		{set.verifySQLiTool(), s.get("/text?w=1"), "no parameter"},
		{set.verifySQLiTool(), request("GET", "http://192.0.2.7/text?v=1"), "blocked"},
		{set.verifyTimingTool(), with(s.get("/sleep?v=1"), "payload", "SLEEP(5)"), "{delay}"},
		{set.verifyTimingTool(), with(with(s.get("/sleep?v=1"), "payload", "SLEEP({delay})"), "delay_s", 6), "1 to 5"},
		{set.verifyTimingTool(), with(s.get("/sleep?w=1"), "payload", "SLEEP({delay})"), "no parameter"},
		{set.batchProbeTool(), s.get("/text?v=1"), "1 to 25"},
		{set.batchProbeTool(), with(s.get("/text?v=1"), "probes", slices.Repeat(one, 26)), "1 to 25"},
		{set.batchProbeTool(), with(with(s.get("/text?v=1"), "param", ""), "probes", one), "has no param"},
		{set.batchProbeTool(), with(s.get("/text?v=1"), "probes", append(one, map[string]any{"value": "x", "in": "header", "param": "Host"})), "probe 1"},
	} {
		var out json.RawMessage
		if text := s.call(c.tool, s.ctx, c.in, &out); !strings.Contains(text, c.want) || out != nil || len(s.values()) != 0 {
			t.Errorf("%s: want %q, %d requests: %s", c.tool.Name(), c.want, len(s.values()), text)
		}
	}
	var out json.RawMessage
	if text := s.call(set.verifySQLiTool(), t.Context(), s.get("/text?v=1"), &out); !strings.Contains(text, "traffic recording") {
		t.Error(text)
	}
}

func TestBatchProbe(t *testing.T) {
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").batchProbeTool()
	run := func(path string, probes ...any) (out batchProbeOutput, text string) {
		in := s.get(path)
		list := []any{}
		for _, p := range probes {
			if v, ok := p.(string); ok {
				p = map[string]any{"value": v}
			}
			list = append(list, p)
		}
		in["probes"] = list
		text = s.call(tool, s.ctx, in, &out)
		return out, text
	}
	out, text := run("/template?v=bob", "eve", "{{7*7}}", "<%=7*7%>", "${7*7}", "{{8*8}}", "<b>x</b>")
	if !slices.Equal(out.Same, []int{0, 4}) || len(out.Different) != 2 || out.RequestsSent != 8 {
		t.Fatal(text)
	}
	if d := out.Different[0]; d.Probe != 1 || d.NewText != "49" || !slices.Equal(d.Also, []int{3}) || d.ExchangeID == "" || d.Reflected != "" {
		t.Errorf("template: %+v", d)
	}
	if d := out.Different[1]; d.Probe != 2 || d.Reflected != "raw" || !slices.Equal(d.Also, []int{5}) || d.Value != "<%=7*7%>" {
		t.Errorf("reflection: %+v", d)
	}
	out, text = run("/text?v=Gifts", "Books", "Gifts'", "None", map[string]any{"value": "1", "param": "debug"})
	if !slices.Equal(out.Same, []int{3}) || len(out.Different) != 3 || out.Different[1].SQLError == "" || out.Different[1].Status != 500 || out.Different[0].NewText == "" {
		t.Error(text)
	}
	if v := s.values(); !slices.Equal(v, []string{"Gifts", "Gifts", "Books", "Gifts'", "None", "Gifts"}) {
		t.Error(v)
	}
	if out, text = run("/waf?v=Gifts", "a'"); len(out.Different) != 1 || !out.Different[0].Filtered {
		t.Error(text)
	}
	if out, text = run("/noisy?v=1", "2"); !out.Unstable {
		t.Error(text)
	}
	if out, text = run("/busylater?v=1", "2", "3", "4", "5"); out.Stopped != "rate_limit_or_bot_check" || !slices.Equal(out.Same, []int{0, 1}) || !slices.Equal(out.NotSent, []int{3}) || out.RequestsSent != 5 {
		t.Error(text)
	}
	if out, text = run("/sleep?v=1", "SLEEP(2)"); len(out.Different) != 1 || !out.Different[0].Slow {
		t.Error(text)
	}
	if _, text = run("/broken?v=1", "2"); strings.Contains(text, "no complete answer") {
		t.Error("a failing page can still be compared", text)
	}
	if _, text = run("/busy?v=1", "2"); !strings.Contains(text, "no complete answer") {
		t.Error(text)
	}
}

func TestVerifyTimingEndToEnd(t *testing.T) {
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").verifyTimingTool()
	in := s.get("/sleep?v=1")
	in["payload"], in["delay_s"] = "1 SLEEP({delay})", 1
	var out probeVerdict
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "confirmed" || out.RequestsSent < 12 || out.Steps[2].Value != "1 SLEEP(1)" || out.Steps[2].MS < 1000 {
		t.Error(text)
	}
	in["payload"] = "1 WAIT({delay_ms})"
	out = probeVerdict{}
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "not_delayed" || out.RequestsSent != 5 || s.values()[2] != "1 WAIT(1000)" {
		t.Error(text)
	}
	// A header that the request does not have is added.
	in["param"], in["in"], in["payload"] = "X-Forwarded-For", "header", "{delay}"
	out = probeVerdict{}
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "not_delayed" || !strings.Contains(string(s.tr.exchanges[len(s.tr.exchanges)-1].RequestHead), "X-Forwarded-For: 1") {
		t.Error(text)
	}
}

// The verdict is right on slow, uneven and failing servers.
func TestVerifyTimingOnUnevenServers(t *testing.T) {
	const delay = 2000
	for _, c := range []struct {
		name     string
		answer   func(r *rand.Rand, n int, delayMS int64) int64
		want     string // the usual verdict
		atLeast  int    // how often, of 500
		confirms bool   // whether a confirmed is right
	}{
		{"injectable, quiet", func(r *rand.Rand, _ int, d int64) int64 { return 20 + r.Int63n(30) + d }, "confirmed", 500, true},
		{"injectable, jitter", func(r *rand.Rand, _ int, d int64) int64 { return 100 + r.Int63n(300) + d }, "confirmed", 500, true},
		{"injectable, one spike in ten", func(r *rand.Rand, _ int, d int64) int64 {
			if r.Intn(10) == 0 {
				d += 3000
			}
			return 50 + r.Int63n(50) + d
		}, "confirmed", 485, true},
		{"injectable, runs for three rows", func(r *rand.Rand, _ int, d int64) int64 { return 50 + r.Int63n(50) + 3*d }, "confirmed", 500, true},
		{"fast", func(r *rand.Rand, _ int, d int64) int64 { return 20 + r.Int63n(30) }, "not_delayed", 500, false},
		{"always slow", func(r *rand.Rand, _ int, d int64) int64 { return 5000 + r.Int63n(500) }, "not_delayed", 500, false},
		{"slow half of the time", func(r *rand.Rand, _ int, d int64) int64 { return 50 + 2500*r.Int63n(2) }, "", 0, false},
		{"uneven", func(r *rand.Rand, _ int, d int64) int64 { return r.Int63n(6000) }, "", 0, false},
		{"slower with every request", func(r *rand.Rand, n int, d int64) int64 { return int64(n) * 400 }, "", 0, false},
		{"a filter that holds every delay payload", func(r *rand.Rand, _ int, d int64) int64 {
			if d > 0 {
				return 5000 + r.Int63n(100)
			}
			return 40
		}, "inconclusive", 500, false},
	} {
		got := map[string]int{}
		for seed := range 500 {
			r, n := rand.New(rand.NewSource(int64(seed))), 0
			verdict, reason := verifyTiming(delay, func(_ string, d int64) (int64, string) { n++; return c.answer(r, n, d), "" })
			got[verdict]++
			if n > 18 || reason == "" {
				t.Fatalf("%s: %d requests, reason %q", c.name, n, reason)
			}
		}
		if got[c.want] < c.atLeast || !c.confirms && got["confirmed"] > 2 {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// The time of the requests in order: a warm-up, three times a control and the
	// delay, twice a control and twice the delay, a control.
	for name, c := range map[string]struct {
		extra, twice int64
		want         string
	}{
		"steady":                          {0, 4000, "confirmed"},
		"controls far slower than before": {1500, 4000, "inconclusive"},
		"three times for twice the delay": {0, 6000, "inconclusive"},
	} {
		n := 0
		verdict, reason := verifyTiming(delay, func(_ string, d int64) (int64, string) {
			n++
			switch {
			case n == 1:
				return 100, ""
			case d > delay:
				d = c.twice
			}
			return 100 + c.extra + d, ""
		})
		if verdict != c.want {
			t.Errorf("%s: %s %s", name, verdict, reason)
		}
	}
	for fail := 1; fail <= 12; fail++ {
		n := 0
		if verdict, reason := verifyTiming(delay, func(_ string, d int64) (int64, string) {
			if n++; n == fail {
				return 30_000, "transport_error"
			}
			return 40 + d, ""
		}); verdict != "inconclusive" || !strings.Contains(reason, "transport_error") || n != fail {
			t.Errorf("lost answer %d: %s %s after %d", fail, verdict, reason, n)
		}
	}
}

func TestProbeToolsExistWhileTrafficIsRecorded(t *testing.T) {
	names := func(ctx context.Context) (out []string) {
		for _, c := range withWireTools(ctx, NewToolSet(nil, "worker"), nil) {
			schema, err := json.Marshal(c.InputSchema())
			if err != nil || strings.Contains(string(schema), "null") {
				t.Errorf("%s: %v %s", c.Name(), err, schema)
			}
			out = append(out, c.Name())
		}
		return out
	}
	on := names(WithWireRecorder(t.Context(), &fakeWireRecorder{}))
	for _, tool := range []string{verifySQLiTool, verifyTimingTool, batchProbeTool} {
		if !slices.Contains(on, tool) || !strings.Contains(probeToolsRule, tool) {
			t.Errorf("%s is missing", tool)
		}
	}
	if len(names(t.Context())) != 0 || strings.Count(workerTrafficBlock(true), probeToolsRule) != 1 {
		t.Error("the tools and their rule belong to recorded traffic")
	}
}

var _ accessExchangeReader = (*traffic.Traffic)(nil)

// shrinkingScope is a run whose scope loses the target after three requests.
type shrinkingScope struct {
	context.Context
	after context.Context
	sent  func() []string
}

func (c shrinkingScope) Value(key any) any {
	if len(c.sent()) >= 3 {
		return c.after.Value(key)
	}
	return c.Context.Value(key)
}

func TestProbesAreCheckedOneByOne(t *testing.T) {
	s := newProbeShop(t)
	ctx := shrinkingScope{s.ctx, wireTestContext("7", []string{"192.0.2.0/24"}, s.tr), s.values}
	in := s.get("/text?v=Gifts")
	in["probes"] = []any{map[string]any{"value": "Books"}, map[string]any{"value": "a"}, map[string]any{"value": "b"}}
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), ctx, in, &out)
	if out.RequestsSent != 3 || out.Stopped != "blocked_by_policy" || !slices.Equal(out.NotSent, []int{2}) || len(out.Different) != 2 || out.Different[1].Error != "not_sent" || len(s.values()) != 3 {
		t.Fatal(text)
	}
}
