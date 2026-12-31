package wire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mineRun searches a local target. Every request goes through RawHTTP with its
// dialer and its SendCheck.
type mineRun struct {
	t       *testing.T
	srv     *httptest.Server
	in      string // query, json, form or header
	path    string
	check   func() error
	sent    [][]MineParam
	arrived atomic.Int64
}

func newMineRun(t *testing.T, in string, handler func(w http.ResponseWriter, r *http.Request, get func(name string) string)) *mineRun {
	t.Helper()
	m := &mineRun{t: t, in: in, path: "/"}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.arrived.Add(1)
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		form, _ := url.ParseQuery(string(raw))
		handler(w, r, func(name string) string {
			switch in {
			case "json":
				if v, ok := body[name]; ok {
					return fmt.Sprint(v)
				}
				return ""
			case "form":
				return form.Get(name)
			case "header":
				return r.Header.Get(name)
			}
			return r.URL.Query().Get(name)
		})
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mineRun) request(added []MineParam) RawHTTPRequest {
	req := RawHTTPRequest{Method: "GET", URL: m.srv.URL + m.path, SendCheck: m.check}
	values, fields := url.Values{}, map[string]any{"note": "hello"}
	for _, p := range added {
		values.Set(p.Name, p.Value)
		fields[p.Name] = p.Value
		if json.Valid([]byte(p.Value)) {
			fields[p.Name] = json.RawMessage(p.Value)
		}
		if m.in == "header" {
			req.Headers = append(req.Headers, Header{Name: p.Name, Value: p.Value})
		}
	}
	switch m.in {
	case "query":
		req.URL += "?" + values.Encode()
	case "json":
		req.Method = "POST"
		req.Headers = []Header{{Name: "Content-Type", Value: "application/json"}}
		req.Body, _ = json.Marshal(fields)
	case "form":
		values.Set("note", "hello")
		req.Method = "POST"
		req.Headers = []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		req.Body = []byte(values.Encode())
	}
	if len(req.Body) > 0 {
		req.Headers = append(req.Headers, Header{Name: "Content-Length", Value: fmt.Sprint(len(req.Body))})
	}
	return req
}

func (m *mineRun) mine(names ...string) (MineResult, error) {
	m.t.Helper()
	candidates, err := MineCandidates(names, m.in == "header")
	if err != nil {
		m.t.Fatal(err)
	}
	out, err := MineParams(MineRequest{Candidates: candidates, Send: func(added []MineParam) (MineAnswer, error) {
		m.sent = append(m.sent, added)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res, err := DoRawHTTP(ctx, m.request(added), (&net.Dialer{}).DialContext)
		if err != nil {
			return MineAnswer{}, err
		}
		return MineAnswer{ExchangeID: fmt.Sprintf("x-%d", len(m.sent)), Status: res.StatusCode, Headers: res.Headers, Body: res.ResponseBody}, nil
	}})
	if out.RequestsSent > MineMaxRequests || out.RequestsSent != len(m.sent) {
		m.t.Fatalf("counted %d requests, sent %d, at most %d allowed", out.RequestsSent, len(m.sent), MineMaxRequests)
	}
	return out, err
}

func mineHits(out MineResult) []string {
	names := []string{}
	for _, h := range out.Active {
		names = append(names, h.Param)
	}
	slices.Sort(names)
	return names
}

func (m *mineRun) want(out MineResult, err error, names ...string) {
	m.t.Helper()
	if err != nil {
		m.t.Fatal(err)
	}
	if got := mineHits(out); !slices.Equal(got, names) {
		m.t.Fatalf("active %q, want %q: %+v", got, names, out)
	}
	for _, h := range out.Active {
		if len(h.Changes) == 0 || len(h.ExchangeIDs) < 3 {
			m.t.Fatalf("a hit without its evidence: %+v", h)
		}
		// The confirmation holds the name alone, and the random name was alone too.
		var alone, control int
		fmt.Sscanf(h.ExchangeIDs[1], "x-%d", &alone)
		fmt.Sscanf(h.ExchangeIDs[2], "x-%d", &control)
		if sent := m.sent[alone-1]; len(sent) != 1 || sent[0].Name != h.Param || sent[0].Value != h.Value {
			m.t.Fatalf("%s was confirmed with %+v", h.Param, sent)
		}
		if sent := m.sent[control-1]; len(sent) != 1 || !strings.HasPrefix(sent[0].Name, "zq") {
			m.t.Fatalf("the control of %s is %+v", h.Param, sent)
		}
	}
}

func TestMineFindsAHiddenParameter(t *testing.T) {
	page := func(w http.ResponseWriter, extra string) {
		fmt.Fprintf(w, "<html><body><h1>Shop</h1>%s</body></html>", extra)
	}
	for _, tc := range []struct {
		in, hidden, value, change string
		handler                   func(w http.ResponseWriter, v string)
	}{
		{"query", "debug", "true", "text", func(w http.ResponseWriter, v string) {
			if v == "true" {
				page(w, "<pre>stack: main.go, version 4</pre>")
				return
			}
			page(w, "")
		}},
		{"query", "redirect", "", "status 302 instead of 200", func(w http.ResponseWriter, v string) {
			if strings.HasPrefix(v, "/") {
				w.Header().Set("Location", v)
				w.WriteHeader(302)
				return
			}
			page(w, "")
		}},
		{"query", "callback", "", "the value comes back", func(w http.ResponseWriter, v string) {
			if v != "" {
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprintf(w, "%s({})", v)
				return
			}
			page(w, "")
		}},
		{"json", "admin", "true", "new header x-role", func(w http.ResponseWriter, v string) {
			if v == "true" {
				w.Header().Set("X-Role", "admin")
			}
			page(w, "")
		}},
		{"form", "user_id", "", "status 404 instead of 200", func(w http.ResponseWriter, v string) {
			if v != "" {
				w.WriteHeader(404)
			}
			page(w, "")
		}},
		{"header", "X-Forwarded-For", "127.0.0.1", "text", func(w http.ResponseWriter, v string) {
			if v == "127.0.0.1" {
				page(w, "<a>Internal console</a>")
				return
			}
			page(w, "")
		}},
	} {
		t.Run(tc.in+"/"+tc.hidden, func(t *testing.T) {
			m := newMineRun(t, tc.in, func(w http.ResponseWriter, _ *http.Request, get func(string) string) { tc.handler(w, get(tc.hidden)) })
			out, err := m.mine()
			m.want(out, err, tc.hidden)
			hit := out.Active[0]
			if !slices.Contains(hit.Changes, tc.change) || tc.value != "" && hit.Value != tc.value {
				t.Fatalf("hit %+v", hit)
			}
			if len(out.NotTested)+len(out.Unconfirmed) > 0 || out.Stopped != "" || out.UnknownChanges {
				t.Fatalf("result %+v", out)
			}
		})
	}
}

// Two of 40 names are read. Both are found, each is confirmed alone, and none of
// the other names of their groups is reported.
func TestMineSeparatesTheNamesOfAGroup(t *testing.T) {
	names := make([]string, 40)
	for i := range names {
		names[i] = fmt.Sprintf("name%02d", i)
	}
	m := newMineRun(t, "query", func(w http.ResponseWriter, _ *http.Request, get func(string) string) {
		fmt.Fprint(w, "<p>list</p>")
		if get("name05") != "" {
			fmt.Fprint(w, "<p>archived entries too</p>")
		}
		if v := get("name38"); v != "" {
			fmt.Fprintf(w, "<input value=%q>", v)
		}
	})
	out, err := m.mine(names...)
	m.want(out, err, "name05", "name38")
	if len(out.NotTested)+len(out.Unconfirmed) > 0 || out.RequestsSent > 15 {
		t.Fatalf("result %+v", out)
	}
	if i := slices.IndexFunc(out.Active, func(h MineHit) bool { return h.Param == "name05" }); out.Active[i].NewText != "archived entries too" {
		t.Fatalf("new text %q", out.Active[i].NewText)
	}
}

// A name that breaks the page hides what the others of its group do, so they are
// sent again without it.
func TestMineLooksBehindAnError(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, _ *http.Request, get func(string) string) {
		if get("b") != "" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, "<p>list</p>")
		if get("g") != "" {
			fmt.Fprint(w, "<p>archived</p>")
		}
	})
	out, err := m.mine("a", "b", "c", "d", "e", "f", "g", "h")
	m.want(out, err, "b", "g")
}

// Seven names are read: the requests do not last for all of them, and what was
// not decided is said.
func TestMineSaysWhatDidNotFit(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		for i := range 7 {
			if get(fmt.Sprintf("n%d", i*5)) != "" {
				fmt.Fprintf(w, "<p>part%c</p>", 'a'+i)
			}
		}
		fmt.Fprint(w, "end")
	})
	names := make([]string, 40)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	out, err := m.mine(names...)
	if err != nil {
		t.Fatal(err)
	}
	if out.RequestsSent != MineMaxRequests || len(out.Unconfirmed) == 0 || len(out.NotTested) > 0 {
		t.Fatalf("result %+v", out)
	}
	found := mineHits(out)
	for i := range 7 {
		if name := fmt.Sprintf("n%d", i*5); !slices.Contains(found, name) && !slices.Contains(out.Unconfirmed, name) {
			t.Fatalf("%s is neither found nor listed: %+v", name, out)
		}
	}
	for _, name := range found {
		if slices.Contains(out.Unconfirmed, name) {
			t.Fatalf("%s is in both lists", name)
		}
	}
}

// Nothing is read. Everything that changes here changes by itself or for any name.
func TestMineIgnoresWhatChangesByItself(t *testing.T) {
	start := time.Now()
	for name, handler := range map[string]func(w http.ResponseWriter, r *http.Request, n int64){
		"a clock that moves after the calibration": func(w http.ResponseWriter, r *http.Request, n int64) {
			at := start.Add(time.Duration(max(3, n)) * 61 * time.Second).UTC()
			fmt.Fprintf(w, "<p>%s</p><p>%s</p><p>%d</p>", at.Format("2006-01-02 15:04:05"), at.Format(time.RFC3339), at.UnixMilli())
		},
		"times and nonces": func(w http.ResponseWriter, r *http.Request, n int64) {
			w.Header().Set("Set-Cookie", "csrf="+mineWord())
			w.Header().Set("X-Request-Id", mineWord())
			fmt.Fprintf(w, "<p>%s</p><p>%d</p><input value=%q><script nonce=%q>t=%q</script><p>took 0.%06d s</p>", time.Now().Add(time.Duration(n)*time.Hour).Format(time.RFC1123),
				time.Now().UnixNano(), fmt.Sprintf("%032x", n*7919), "N"+strings.ToUpper(mineWord()), time.Now().Add(time.Duration(n)*time.Second).Format(time.RFC3339Nano), n*7919%1000000)
		},
		"a counter": func(w http.ResponseWriter, r *http.Request, n int64) { fmt.Fprintf(w, "<p>%d visitors</p>", 40+n) },
		"a counter that starts late": func(w http.ResponseWriter, r *http.Request, n int64) {
			fmt.Fprintf(w, "<p>%d visitors</p>", max(5, n))
		},
		"a cookie of another name each time": func(w http.ResponseWriter, r *http.Request, n int64) {
			w.Header().Set("Set-Cookie", mineWord()[2:]+"=1")
			fmt.Fprint(w, "hello")
		},
		"a target that changes on the way": func(w http.ResponseWriter, r *http.Request, n int64) {
			if n > 4 {
				w.Header().Set("Location", "/login")
				w.WriteHeader(302)
				return
			}
			fmt.Fprint(w, "<p>your account</p>")
		},
		"every name comes back": func(w http.ResponseWriter, r *http.Request, n int64) {
			fmt.Fprintf(w, `<link rel="canonical" href="%s"><a href="/login?next=%s">in</a>`, strings.ReplaceAll(r.URL.String(), "&", "&amp;"), url.QueryEscape(r.URL.String()))
			_ = json.NewEncoder(w).Encode(map[string]any{"args": r.URL.Query(), "agent": r.UserAgent()})
		},
		"a link that has the parameter already": func(w http.ResponseWriter, r *http.Request, n int64) {
			fmt.Fprint(w, `<a href="?debug=true&amp;sort=up">true</a>`)
		},
		"a redirect that keeps the query": func(w http.ResponseWriter, r *http.Request, n int64) {
			w.Header().Set("Location", "/login?state="+mineWord()[2:]+"&"+r.URL.RawQuery)
			w.WriteHeader(302)
		},
		"every unknown name is refused": func(w http.ResponseWriter, r *http.Request, n int64) {
			for name := range r.URL.Query() {
				w.WriteHeader(400)
				fmt.Fprintf(w, "unknown parameter %s", name)
				return
			}
			fmt.Fprint(w, "hello")
		},
	} {
		t.Run(name, func(t *testing.T) {
			var m *mineRun
			m = newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, _ func(string) string) { handler(w, r, m.arrived.Load()) })
			for range 5 {
				m.sent = nil
				m.arrived.Store(0)
				out, err := m.mine()
				m.want(out, err)
				// No request is spent on what the page does by itself, unless it
				// starts to only later.
				if len(out.Unconfirmed) > 0 && !strings.Contains(name, "late") && !strings.Contains(name, "on the way") {
					t.Fatalf("undecided: %+v", out)
				}
			}
		})
	}
}

// A page that changes by itself does not hide a parameter.
func TestMineOnAPageThatChanges(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		fmt.Fprintf(w, "<p>%s</p><input value=%q><p>took %d ms</p>", time.Now().Format(time.RFC3339Nano), mineWord()[2:], time.Now().UnixNano()%97)
		if get("verbose") != "" {
			fmt.Fprint(w, "<p>query plan: scan users</p>")
		}
	})
	out, err := m.mine()
	m.want(out, err, "verbose")
}

// Nor does a page that repeats what was sent, even for one word.
func TestMineOnAPageThatRepeatsTheRequest(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		fmt.Fprintf(w, `<a href="/login?next=%s">in</a>`, url.QueryEscape(r.URL.String()))
		_ = json.NewEncoder(w).Encode(map[string]any{"args": r.URL.Query()})
		if get("verbose") == "true" {
			fmt.Fprint(w, "<p>beta</p>")
		}
	})
	out, err := m.mine()
	m.want(out, err, "verbose")
	if hit := out.Active[0]; hit.NewText != "p beta" || !slices.Equal(hit.Changes, []string{"text"}) {
		t.Fatalf("hit %+v", hit)
	}
}

// A target that refuses every unknown name shows the known one by accepting it.
func TestMineReadsTheRedirect(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		w.Header().Set("Location", "/home")
		if get("next") != "" {
			w.Header().Set("Location", "/partner")
		}
		w.WriteHeader(302)
	})
	out, err := m.mine()
	m.want(out, err, "next")
	if hit := out.Active[0]; hit.Location != "/partner" || hit.NewText != "partner" {
		t.Fatalf("hit %+v", hit)
	}
}

func TestMineCutsWhatWasSent(t *testing.T) {
	sent := []MineParam{{Name: "id", Value: "7", kind: "="}, {Name: "user_id", Value: "9", kind: "="}, {Name: "X-Debug", Value: "true", kind: "="}}
	for text, want := range map[string]string{
		"/x?ID=7&a=1":                          "/x? &a=1",
		"/x?user_id=9&id=8":                    "/x? & 8",
		"/in?next=%2Fx%3Fid%3D7%26user_id%3D9": "/in?next=%2Fx  ",
		"no header x-debug: 1, id 7":           "no header  : 1, id 7",
	} {
		if got := mineCutSent(text, sent); got != want {
			t.Errorf("%q became %q, want %q", text, got, want)
		}
	}
}

func TestMineWhenUnknownNamesAreRefused(t *testing.T) {
	m := newMineRun(t, "json", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		for _, name := range []string{"alpha", "beta", "gamma"} {
			if get(name) != "" {
				w.WriteHeader(422)
				fmt.Fprintf(w, `{"error":"unknown field %s"}`, name)
				return
			}
		}
		if get("owner_id") != "" || r.ContentLength == int64(len(`{"note":"hello"}`)) {
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(422)
		fmt.Fprint(w, `{"error":"unknown field"}`)
	})
	out, err := m.mine("alpha", "beta", "owner_id", "gamma")
	m.want(out, err, "owner_id")
	if !out.UnknownChanges || out.Active[0].Status != 200 {
		t.Fatalf("result %+v", out)
	}
}

// A number that changed is a change only when it repeats twice.
func TestMineConfirmsANumberTwice(t *testing.T) {
	m := newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
		total := 40
		if get("price") == "1" {
			total = 3
		}
		fmt.Fprintf(w, `{"total":%d}`, total)
	})
	out, err := m.mine("price=1", "colour")
	m.want(out, err, "price")
	if hit := out.Active[0]; len(hit.ExchangeIDs) != 5 || hit.NewText != "3" {
		t.Fatalf("hit %+v", hit)
	}
}

func TestMineStops(t *testing.T) {
	refused := errors.New("lease lost")
	for _, tc := range []struct {
		name, reason string
		after        int // requests that are answered normally
		answer       func(w http.ResponseWriter)
		check        bool
	}{
		{"rate limit", "rate_limit_or_bot_check", 4, func(w http.ResponseWriter) { w.WriteHeader(429) }, false},
		{"challenge", "bot_checkpoint", 4, func(w http.ResponseWriter) { w.Header().Set("Cf-Mitigated", "challenge"); w.WriteHeader(403) }, false},
		{"challenge with status 202", "bot_checkpoint", 3, func(w http.ResponseWriter) { w.Header().Set("X-Amzn-Waf-Action", "challenge"); w.WriteHeader(202) }, false},
		{"send check", "lease lost", 4, nil, true},
		{"challenge at once", "bot_checkpoint", 0, func(w http.ResponseWriter) { w.Header().Set("Cf-Mitigated", "challenge"); w.WriteHeader(403) }, false},
		{"send check at once", "lease lost", 0, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m *mineRun
			m = newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, get func(string) string) {
				if tc.answer != nil && m.arrived.Load() > int64(tc.after) {
					tc.answer(w)
					return
				}
				if get("debug") != "" { // differs from the first group on
					w.WriteHeader(500)
				}
			})
			if tc.check {
				m.check = func() error {
					if len(m.sent) > tc.after {
						return refused
					}
					return nil
				}
			}
			out, err := m.mine()
			if len(m.sent) != tc.after+1 {
				t.Fatalf("%d requests after the reason to stop: %+v", len(m.sent)-tc.after-1, out)
			}
			if tc.check && m.arrived.Load() != int64(tc.after) {
				t.Fatalf("%d requests reached the target, want %d", m.arrived.Load(), tc.after)
			}
			if !strings.Contains(out.Stopped, tc.reason) || len(out.Active) > 0 {
				t.Fatalf("result %+v", out)
			}
			if tc.after == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("error %v", err)
				}
				return
			}
			if err != nil || !slices.Contains(append(out.Unconfirmed, out.NotTested...), "debug") {
				t.Fatalf("debug is not listed as undecided: %+v, %v", out, err)
			}
		})
	}
}

func TestMineNeedsAStableStatus(t *testing.T) {
	var m *mineRun
	m = newMineRun(t, "query", func(w http.ResponseWriter, r *http.Request, _ func(string) string) {
		if m.arrived.Load()%2 == 0 {
			w.WriteHeader(500)
		}
	})
	if out, err := m.mine(); err == nil || out.RequestsSent != 2 {
		t.Fatalf("%+v, %v", out, err)
	}
}

func TestMineCandidates(t *testing.T) {
	for _, header := range []bool{false, true} {
		list, err := MineCandidates(nil, header)
		if err != nil || len(list) == 0 || len(list) > MineMaxCandidates {
			t.Fatalf("built-in list: %d names, %v", len(list), err)
		}
		seen := map[string]bool{}
		for _, p := range list {
			if p.Value == "" || p.Value == "#" || p.Value == "/" || seen[strings.ToLower(p.Name)] {
				t.Fatalf("candidate %+v", p)
			}
			seen[strings.ToLower(p.Name)] = true
		}
	}
	list, _ := MineCandidates(nil, false)
	for _, name := range strings.Fields("debug admin role id user_id redirect next url callback format fields filter sort include expand verbose test internal") {
		if !slices.ContainsFunc(list, func(p MineParam) bool { return p.Name == name }) {
			t.Fatalf("%s is missing", name)
		}
	}
	got, err := MineCandidates([]string{"role=admin", "empty=", "free", "token==x"}, false)
	if err != nil || got[0].Value != "admin" || got[1].Value != "" || !strings.HasPrefix(got[2].Value, "zq") || got[3].Value != "=x" {
		t.Fatalf("%+v, %v", got, err)
	}
	if again := got[0].fresh(); again.Value != "admin" {
		t.Fatalf("a given value changed: %+v", again)
	}
	if again := got[2].fresh(); again.Value == got[2].Value {
		t.Fatal("a random value was used twice")
	}
	for _, bad := range [][]string{make([]string, MineMaxCandidates+1), {""}, {"=x"}, {"a", "a=1"}, {strings.Repeat("a", 101)}, {"a=" + strings.Repeat("b", 201)}} {
		if _, err := MineCandidates(bad, false); err == nil {
			t.Fatalf("%.40q was accepted", bad)
		}
	}
	if _, err := MineCandidates([]string{"X-Role", "x-role"}, true); err == nil {
		t.Fatal("a header was accepted twice")
	}
}
