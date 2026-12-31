package wire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	aclHomePage  = "<html><body><h1>Shop</h1><p>welcome</p></body></html>"
	aclAdminPage = "<html><body><h1>Users</h1><table><tr><td>alice</td></tr></table></body></html>"
	aclDenied    = "<html><body><h1>Forbidden</h1></body></html>"
)

// aclServer answers / with the home page and refuses /admin, unless serve handles
// the request first.
func aclServer(t *testing.T, serve func(w http.ResponseWriter, r *http.Request) bool) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		switch {
		case serve != nil && serve(w, r):
		case r.RequestURI == "/":
			_, _ = io.WriteString(w, aclHomePage)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, aclDenied)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func runACL(t *testing.T, base, path string, variants ...string) (WAFDifferentialResult, error) {
	t.Helper()
	return WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{Method: "GET", URL: base + "/"},
		BlockedProbe:   RawHTTPRequest{Method: "GET", URL: base + path},
		Variants:       variants,
	}, (&net.Dialer{}).DialContext)
}

func TestCompileACLVariants(t *testing.T) {
	t.Parallel()
	const host = "http://app.example.test"
	compile := func(benign, blocked RawHTTPRequest, names ...string) []string {
		t.Helper()
		compiled, err := CompileWAFDifferential(WAFDifferentialRequest{BenignBaseline: benign, BlockedProbe: blocked, Variants: names})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range compiled {
			line, rest, _ := strings.Cut(string(c.RequestHead), "\r\n")
			for _, h := range strings.Split(rest, "\r\n") {
				if name, _, _ := strings.Cut(h, ":"); strings.HasPrefix(name, "X-") {
					line += " | " + h
				}
			}
			out = append(out, c.Variant+" "+strings.TrimSuffix(line, " HTTP/1.1"))
		}
		return out
	}
	get := func(path string, headers ...Header) RawHTTPRequest {
		return RawHTTPRequest{Method: "GET", URL: host + path, Headers: headers}
	}
	clients := func(line string) []string {
		return []string{
			"acl_x_forwarded_for " + line + " HTTP/1.1 | X-Forwarded-For: 127.0.0.1",
			"acl_x_custom_ip_authorization " + line + " HTTP/1.1 | X-Custom-IP-Authorization: 127.0.0.1",
			"acl_x_real_ip " + line + " HTTP/1.1 | X-Real-IP: 127.0.0.1",
		}
	}
	for _, tc := range []struct {
		name            string
		benign, blocked RawHTTPRequest
		want            []string
	}{
		{"one segment with a query", get("/"), get("/admin?tab=1"), slices.Concat([]string{
			"acl_x_original_url GET / HTTP/1.1 | X-Original-URL: /admin?tab=1",
			"acl_x_rewrite_url GET / HTTP/1.1 | X-Rewrite-URL: /admin?tab=1",
		}, clients("GET /admin?tab=1"), []string{
			"acl_path_dot_segment GET /%2e/admin?tab=1",
			"acl_path_dotdot_parameter GET /..;/admin?tab=1",
			"acl_path_double_slash GET //admin?tab=1",
			"acl_path_trailing_slash GET /admin/?tab=1",
			"acl_path_json_suffix GET /admin.json?tab=1",
		})},
		// ..; leaves v1 and v1 is entered again: the variant names the same user list.
		{"nested path", get("/api/health"), get("/api/v1/users"), slices.Concat([]string{
			"acl_x_original_url GET /api/health HTTP/1.1 | X-Original-URL: /api/v1/users",
			"acl_x_rewrite_url GET /api/health HTTP/1.1 | X-Rewrite-URL: /api/v1/users",
		}, clients("GET /api/v1/users"), []string{
			"acl_path_dot_segment GET /%2e/api/v1/users",
			"acl_path_dotdot_parameter GET /api/v1/..;/v1/users",
			"acl_path_double_slash GET //api/v1/users",
			"acl_path_trailing_slash GET /api/v1/users/",
			"acl_path_json_suffix GET /api/v1/users.json",
		})},
		{"trailing slash and escapes stay", get("/"), get("/a%2Fb/c%20d/"), slices.Concat([]string{
			"acl_x_original_url GET / HTTP/1.1 | X-Original-URL: /a%2Fb/c%20d/",
			"acl_x_rewrite_url GET / HTTP/1.1 | X-Rewrite-URL: /a%2Fb/c%20d/",
		}, clients("GET /a%2Fb/c%20d/"), []string{
			"acl_path_dot_segment GET /%2e/a%2Fb/c%20d/",
			"acl_path_dotdot_parameter GET /a%2Fb/..;/a%2Fb/c%20d/",
			"acl_path_double_slash GET //a%2Fb/c%20d/",
			"acl_path_json_suffix GET /a%2Fb/c%20d.json",
		})},
		{"root path has no path variant", get("/?q=a"), get("/?q=b"), append([]string{
			"hpp_query_benign_first GET /?q=a&q=b", "hpp_query_blocked_first GET /?q=b&q=a",
		}, clients("GET /?q=b")...)},
		// The baseline page is the refused page: no header has to carry the path.
		{"same page, JSON suffix there", get("/list.json"), get("/list.json", Header{Name: "X-Probe", Value: "1"}), []string{
			"acl_x_forwarded_for GET /list.json HTTP/1.1 | X-Probe: 1 | X-Forwarded-For: 127.0.0.1",
			"acl_x_custom_ip_authorization GET /list.json HTTP/1.1 | X-Probe: 1 | X-Custom-IP-Authorization: 127.0.0.1",
			"acl_x_real_ip GET /list.json HTTP/1.1 | X-Probe: 1 | X-Real-IP: 127.0.0.1",
			"acl_path_dot_segment GET /%2e/list.json HTTP/1.1 | X-Probe: 1",
			"acl_path_dotdot_parameter GET /..;/list.json HTTP/1.1 | X-Probe: 1",
			"acl_path_double_slash GET //list.json HTTP/1.1 | X-Probe: 1",
			"acl_path_trailing_slash GET /list.json/ HTTP/1.1 | X-Probe: 1",
		}},
		{"a client header of the probe is replaced or left out", get("/"), get("/", Header{Name: "x-forwarded-for", Value: "203.0.113.9"}, Header{Name: "X-Real-IP", Value: "127.0.0.1"}), []string{
			"acl_x_forwarded_for GET / HTTP/1.1 | X-Forwarded-For: 127.0.0.1 | X-Real-IP: 127.0.0.1",
			"acl_x_custom_ip_authorization GET / HTTP/1.1 | X-Real-IP: 127.0.0.1 | X-Custom-IP-Authorization: 127.0.0.1",
		}},
	} {
		if got := compile(tc.benign, tc.blocked); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, strings.Join(got, "\n     "), strings.Join(tc.want, "\n     "))
		}
	}

	if got := compile(get("/"), get("/admin"), ACLRealIP, ACLPathDoubleSlash); len(got) != 2 || !strings.HasPrefix(got[1], ACLPathDoubleSlash+" ") {
		t.Errorf("chosen by name: %v", got)
	}
}

// The largest set, a form with a query that is refused, stays within the bound.
func TestACLVariantsStayWithinTheBound(t *testing.T) {
	t.Parallel()
	form := []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	req := WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{Method: "POST", URL: "http://app.example.test/?q=a", Headers: form, Body: []byte("x=a")},
		BlockedProbe:   RawHTTPRequest{Method: "POST", URL: "http://app.example.test/api/admin?q=b", Headers: form, Body: []byte("x=b")},
	}
	compiled, err := CompileWAFDifferential(req)
	if err != nil {
		t.Fatal(err)
	}
	wires := map[string]bool{}
	for _, c := range compiled {
		if wires[string(c.Wire)] {
			t.Errorf("%s repeats another variant", c.Variant)
		}
		wires[string(c.Wire)] = true
		if slices.Contains(ACLVariants, c.Variant) && (string(c.RequestBody) != "x=b" || c.Request.Method != "POST" ||
			!strings.Contains(string(c.RequestHead), "\r\nContent-Length: 3\r\n")) {
			t.Errorf("%s changed the request: %q", c.Variant, c.Wire)
		}
	}
	if want := 12 + len(ACLVariants); len(compiled) != want || want > MaxWAFVariants {
		t.Errorf("%d variants, want %d and at most %d", len(compiled), want, MaxWAFVariants)
	}
	req.Variants = slices.Repeat([]string{ACLRealIP}, MaxWAFVariants+1)
	if _, err := CompileWAFDifferential(req); err == nil || !strings.Contains(err.Error(), "exceeds maximum 24") {
		t.Errorf("%d names: %v", len(req.Variants), err)
	}
}

// Each server lets exactly one form through, and only that one is reported.
func TestACLVariantsReachARefusedPath(t *testing.T) {
	t.Parallel()
	header := func(name, value string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.Header.Get(name) == value }
	}
	uri := func(want string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.RequestURI == want }
	}
	for name, open := range map[string]func(*http.Request) bool{
		ACLOriginalURL:       header("X-Original-URL", "/admin"),
		ACLRewriteURL:        header("X-Rewrite-URL", "/admin"),
		ACLForwardedFor:      header("X-Forwarded-For", "127.0.0.1"),
		ACLCustomIPAuth:      header("X-Custom-IP-Authorization", "127.0.0.1"),
		ACLRealIP:            header("X-Real-IP", "127.0.0.1"),
		ACLPathDotSegment:    uri("/%2e/admin"),
		ACLPathParameter:     uri("/..;/admin"),
		ACLPathDoubleSlash:   uri("//admin"),
		ACLPathTrailingSlash: uri("/admin/"),
		ACLPathJSONSuffix:    uri("/admin.json"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base, hits := aclServer(t, func(w http.ResponseWriter, r *http.Request) bool {
				if open(r) {
					_, _ = io.WriteString(w, aclAdminPage)
					return true
				}
				return false
			})
			res, err := runACL(t, base, "/admin")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(res.BypassCandidates, []string{name}) || len(res.Variants) != len(ACLVariants) || int(hits.Load()) != 2+len(ACLVariants) {
				t.Errorf("candidates %v of %d variants, %d requests", res.BypassCandidates, len(res.Variants), hits.Load())
			}
		})
	}
}

// What answers a variant, other than the application, is no bypass.
func TestBypassCandidateNeedsAnAnswerOfTheApplication(t *testing.T) {
	t.Parallel()
	type answer struct {
		status int
		header [2]string
		body   string
	}
	for _, tc := range []struct {
		name   string
		answer answer
		want   bool
		stops  bool
	}{
		{"the page", answer{200, [2]string{}, aclAdminPage}, true, false},
		{"no content", answer{204, [2]string{}, ""}, true, false},
		{"redirect to a login", answer{302, [2]string{"Location", "/login?next=/admin"}, ""}, true, false},
		{"bad request", answer{400, [2]string{}, aclAdminPage}, false, false},
		{"unauthorized", answer{401, [2]string{}, aclAdminPage}, false, false},
		{"not found", answer{404, [2]string{}, aclAdminPage}, false, false},
		{"unsupported media type", answer{415, [2]string{}, aclAdminPage}, false, false},
		{"rate limit", answer{429, [2]string{}, aclAdminPage}, false, false},
		{"server error", answer{500, [2]string{}, aclAdminPage}, false, false},
		{"bad gateway", answer{502, [2]string{}, aclAdminPage}, false, false},
		{"unavailable", answer{503, [2]string{}, aclAdminPage}, false, false},
		{"another refusal", answer{403, [2]string{}, aclAdminPage}, false, false},
		{"block page with 200", answer{200, [2]string{}, aclDenied}, false, false},
		{"baseline page", answer{200, [2]string{"X-Cache", "HIT"}, aclHomePage}, false, false},
		{"redirect to the refused path", answer{301, [2]string{"Location", "/admin"}, ""}, false, false},
		{"redirect to its slash form", answer{308, [2]string{"Location", "/admin/?x=1"}, ""}, false, false},
		{"Turnstile page", answer{200, [2]string{}, `<html><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></html>`}, false, false},
		{"Cloudflare challenge", answer{403, [2]string{"Cf-Mitigated", "challenge"}, aclAdminPage}, false, true},
		{"Cloudflare challenge with 200", answer{200, [2]string{"Cf-Mitigated", "challenge"}, aclAdminPage}, false, true},
		{"Vercel checkpoint", answer{200, [2]string{"X-Vercel-Mitigated", "challenge"}, aclAdminPage}, false, true},
		{"AWS WAF challenge", answer{202, [2]string{"X-Amzn-Waf-Action", "challenge"}, ""}, false, true},
		{"AWS WAF CAPTCHA", answer{405, [2]string{"X-Amzn-Waf-Action", "captcha"}, aclAdminPage}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, hits := aclServer(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.RequestURI != "//admin" {
					return false
				}
				if tc.answer.header[0] != "" {
					w.Header().Set(tc.answer.header[0], tc.answer.header[1])
				}
				w.WriteHeader(tc.answer.status)
				_, _ = io.WriteString(w, tc.answer.body)
				return true
			})
			// A trailing slash comes after, to see whether the run goes on.
			res, err := runACL(t, base, "/admin", ACLPathDoubleSlash, ACLPathTrailingSlash)
			if len(res.Variants) == 0 || res.Variants[0].StatusCode != tc.answer.status {
				t.Fatalf("variants %+v, %v", res.Variants, err)
			}
			if got := res.Variants[0].BypassCandidate; got != tc.want || slices.Contains(res.BypassCandidates, ACLPathDoubleSlash) != tc.want {
				t.Errorf("bypass_candidate = %v, candidates %v, want %v", got, res.BypassCandidates, tc.want)
			}
			wantHits, aborted := int32(4), ""
			if tc.stops {
				wantHits, aborted = 3, "bot_checkpoint"
			}
			if hits.Load() != wantHits || res.Aborted != aborted || (err != nil) != tc.stops {
				t.Errorf("%d requests, aborted %q, %v; want %d and %q", hits.Load(), res.Aborted, err, wantHits, aborted)
			}
			if tc.stops && !strings.Contains(err.Error(), "browser") {
				t.Errorf("the error does not point to a browser: %v", err)
			}
		})
	}
}

// A variant on the page of the baseline has to answer like the baseline, and a
// Turnstile widget that the normal page holds as well says nothing.
func TestBypassCandidateOnTheBaselinePage(t *testing.T) {
	t.Parallel()
	const page = `<html><div class="cf-turnstile"></div><p>results</p></html>`
	base, _ := aclServer(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.RequestURI == "/search?q=%3Cb%3E" {
			return false
		}
		_, _ = io.WriteString(w, page)
		return true
	})
	res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{URL: base + "/search?q=a"},
		BlockedProbe:   RawHTTPRequest{URL: base + "/search?q=%3Cb%3E"},
		Variants:       []string{ACLForwardedFor, ACLPathTrailingSlash},
	}, (&net.Dialer{}).DialContext)
	if err != nil || !slices.Equal(res.BypassCandidates, []string{ACLPathTrailingSlash}) || !res.Variants[1].MatchesBenign {
		t.Errorf("candidates %v, %v", res.BypassCandidates, err)
	}
}

func TestWAFDifferentialStopsAtABotCheckpoint(t *testing.T) {
	t.Parallel()
	for i, uri := range []string{"/", "/admin"} {
		base, hits := aclServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.RequestURI != uri {
				return false
			}
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			return true
		})
		res, err := runACL(t, base, "/admin")
		if err == nil || res.Aborted != "bot_checkpoint" || len(res.Variants) != 0 || int(hits.Load()) != i+1 {
			t.Errorf("checkpoint on %s: %d requests, aborted %q, %v", uri, hits.Load(), res.Aborted, err)
		}
	}
}

// Every request of a run goes to the one address, after its own check.
func TestACLVariantsKeepTheAddressAndTheSendCheck(t *testing.T) {
	t.Parallel()
	base, hits := aclServer(t, nil)
	run := func(failAt int) (WAFDifferentialResult, int, error) {
		var mu sync.Mutex
		var dialed []string
		checks := 0
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		hits.Store(0)
		res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
			BenignBaseline: RawHTTPRequest{URL: base + "/"},
			BlockedProbe:   RawHTTPRequest{URL: base + "/admin"},
			SendCheck: func() error {
				if checks++; checks == failAt {
					return errors.New("lease lost")
				}
				return nil
			},
		}, dial)
		for _, addr := range dialed {
			if "http://"+addr != base {
				t.Errorf("dialed %s", addr)
			}
		}
		if checks != len(dialed) {
			t.Errorf("%d checks for %d connections", checks, len(dialed))
		}
		return res, checks, err
	}
	if res, checks, err := run(0); err != nil || checks != 2+len(ACLVariants) || int(hits.Load()) != checks || len(res.BypassCandidates) != 0 {
		t.Errorf("full run: %d checks, %d requests, candidates %v, %v", checks, hits.Load(), res.BypassCandidates, err)
	}
	res, checks, err := run(5)
	if err == nil || res.Aborted != "send_check" || checks != 5 || hits.Load() != 4 || len(res.Variants) != 3 {
		t.Errorf("lost lease: %s", fmt.Sprint(checks, hits.Load(), res.Aborted, len(res.Variants), err))
	}
}
