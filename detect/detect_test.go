package detect

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// testFrame is a small frame of the tests' own (the package does not import agent). It neutralises the stem the
// way the real one does, which makes such text longer.
type testFrame struct{}

const testStem = "ARTEX_DATA"

func (testFrame) Intro() string { return "[frame nonce=N0NCE]" }
func (testFrame) Wrap(field, content string) string {
	return "[[" + testStem + " nonce=N0NCE field=" + field + "]]\n" + strings.ReplaceAll(content, testStem, "artex-data-marker-removed") + "\n[[END_" + testStem + " nonce=N0NCE]]"
}

func TestRouting(t *testing.T) {
	cases := []struct {
		name  string
		asset Asset
		want  []string // technology/data_source
	}{
		{"imperva", Asset{Technologies: []string{"Imperva SecureSphere"}}, []string{"imperva/waf"}},
		{"f5", Asset{ServiceName: "BIG-IP"}, []string{"f5/waf"}},
		{"afd", Asset{Extra: "behind Azure Front Door"}, []string{"azure front door/waf"}},
		{"nginx", Asset{Technologies: []string{"NGINX 1.2"}}, []string{"nginx/http_access"}},
		{"tomcat", Asset{Technologies: []string{"Apache Tomcat"}}, []string{"tomcat/http_access"}},
		{"ssh", Asset{ServiceName: "OpenSSH"}, []string{"ssh/auth", "ssh/network"}},
		{"pg", Asset{ServiceName: "PostgreSQL"}, []string{"postgresql/network", "postgresql/db_audit"}},
		{"ad", Asset{Technologies: []string{"Active Directory"}}, []string{"windows/windows_security"}},
		{"linux", Asset{Extra: "Linux host"}, []string{"linux/linux_audit"}},
		{"fallback http", Asset{ServiceName: "Weirdo", ServiceType: "http"}, []string{"weirdo/http_access"}},
		{"fallback other", Asset{ServiceName: "Thing", ServiceType: "tcp"}, []string{"thing/network"}},
		{"word boundary", Asset{Technologies: []string{"plasma display"}, ServiceType: "tcp"}, []string{"/network"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, r := range RouteAssets([]Asset{c.asset}).Routes {
				got = append(got, r.Technology+"/"+r.DataSource)
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
	waf := RouteAssets([]Asset{{Technologies: []string{"Imperva", "nginx"}}})
	if !waf.Offered("imperva", "waf") || !waf.Offered("nginx", "http_access") {
		t.Fatalf("a web asset behind a WAF gets both routes: %+v", waf)
	}
	dup := RouteAssets([]Asset{{Technologies: []string{"nginx"}}, {Technologies: []string{"NGINX"}}})
	if len(dup.Routes) != 1 {
		t.Fatalf("duplicates remain: %+v", dup)
	}
	many := make([]Asset, 12)
	if r := RouteAssets(many); len(r.Notes) != 1 {
		t.Fatalf("more than 10 assets must be cut with a note: %+v", r.Notes)
	}
	if got := RouteAssets(nil).Routes; len(got) != 1 || got[0].DataSource != "network" {
		t.Fatalf("no asset: %+v", got)
	}
}

func TestWindow(t *testing.T) {
	if _, ok := Window(nil); ok {
		t.Fatal("no traffic must give no window")
	}
	if _, ok := Window([]TrafficRef{{Role: "baseline", CapturedAt: 100}}); ok {
		t.Fatal("baseline bindings must not give a window")
	}
	w, ok := Window([]TrafficRef{{Role: "proof", CapturedAt: 1700000000}})
	if !ok || !w.Start.Equal(w.End) {
		t.Fatalf("one binding gives a zero-length window: %+v", w)
	}
	w, _ = Window([]TrafficRef{{Role: "proof", CapturedAt: 1700000100}, {Role: "baseline", CapturedAt: 5}, {Role: "supporting", CapturedAt: 1700000000}})
	s, e := w.RFC3339()
	if s != time.Unix(1700000000, 0).UTC().Format(time.RFC3339) || e != time.Unix(1700000100, 0).UTC().Format(time.RFC3339) || !strings.HasSuffix(s, "Z") {
		t.Fatalf("window %s %s: baseline must not move it", s, e)
	}
}

const goodSigma = "title: t\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs_uri_query|contains: 'x'\n  condition: selection\n"

func TestCheckSigma(t *testing.T) {
	want := LogSource("http_access")
	if err := CheckSigma(goodSigma, want); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"contains", "startswith", "endswith", "all", "re", "cidr", "gt", "gte", "lt", "lte", "exists", "windash", "base64", "base64offset"} {
		y := "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f|" + m + ": ['a', 2, true]\n  condition: s\n"
		if err := CheckSigma(y, want); err != nil {
			t.Errorf("modifier %s rejected: %v", m, err)
		}
	}
	bad := map[string]string{
		"invalid yaml":     "title: [",
		"two documents":    goodSigma + "---\n" + goodSigma,
		"anchor":           "title: &a t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: a\n  condition: s\n",
		"alias":            "x: &a q\ntitle: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: *a\n  condition: s\n",
		"custom tag":       "title: !foo t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: a\n  condition: s\n",
		"merge key":        "base: &b\n  f: a\ntitle: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    <<: *b\n  condition: s\n",
		"dup top":          "title: a\ntitle: b\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: a\n  condition: s\n",
		"dup detection":    "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: a\n  s:\n    f: b\n  condition: s\n",
		"nine levels":      "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f:\n      - - - - - [a]\n  condition: s\n",
		"no detection":     "title: t\nlogsource:\n  category: webserver\n",
		"no condition":     "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f: a\n",
		"other logsource":  "title: t\nlogsource:\n  category: firewall\ndetection:\n  s:\n    f: a\n  condition: s\n",
		"field with space": "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    'a b': a\n  condition: s\n",
		"field with pipe":  "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    'a|b|c': a\n  condition: s\n",
		"bad modifier":     "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f|evil: a\n  condition: s\n",
		"mapping value":    "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    f:\n      k: v\n  condition: s\n",
		"too big":          goodSigma + strings.Repeat("# c\n", 2000),
	}
	for name, y := range bad {
		if err := CheckSigma(y, want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func rJSON(mod func(string) string) string {
	base := `{"v":1,"attack_summary":"s","steps":[{"n":1,"binding":"b1","method":"GET","path":"/","parameter":"id","technique":"x","observed_effect":"y"}],` +
		`"indicators":[{"kind":"path","value":"/a","where":"request","binding":"b1"}],` +
		`"stages":{"attempt":{"supported":true,"reason":""},"success":{"supported":true,"reason":""},"post_exploitation":{"supported":false,"reason":"none seen"},"agent_behavior":{"supported":false,"reason":"n/a"}},` +
		`"attack_techniques":["T1190"]}`
	if mod != nil {
		return mod(base)
	}
	return base
}

func code(err error) string {
	if pe, ok := err.(*ParseError); ok {
		return pe.Code
	}
	if err == nil {
		return ""
	}
	return "other:" + err.Error()
}

func TestParseREnvelope(t *testing.T) {
	if _, err := ParseR(rJSON(nil), []string{"b1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseR("```json\n"+rJSON(nil)+"\n```", []string{"b1"}); err != nil {
		t.Fatalf("a fenced object must be accepted: %v", err)
	}
	cases := map[string]string{
		"empty":         "  ",
		"not_json":      "Sure! Here is the answer: " + rJSON(nil),
		"trailing_data": rJSON(nil) + " and more",
		"unknown_field": rJSON(func(s string) string { return strings.Replace(s, `"v":1,`, `"v":1,"finding_id":7,`, 1) }),
		"duplicate_key": rJSON(func(s string) string { return strings.Replace(s, `"v":1,`, `"v":1,"v":1,`, 1) }),
		"stage_missing": rJSON(func(s string) string {
			return strings.Replace(s, `,"agent_behavior":{"supported":false,"reason":"n/a"}`, ``, 1)
		}),
		"unknown_binding": rJSON(func(s string) string {
			return strings.Replace(s, `"binding":"b1","method"`, `"binding":"b9","method"`, 1)
		}),
		"bad_technique": rJSON(func(s string) string { return strings.Replace(s, `T1190`, `X1`, 1) }),
	}
	for want, in := range cases {
		if _, err := ParseR(in, []string{"b1"}); code(err) != want {
			t.Errorf("%s: got %q", want, code(err))
		}
	}
}

func sJSON(rules ...string) string {
	return `{"v":1,"rules":[` + strings.Join(rules, ",") + `],"skipped":[%SK%]}`
}

func sRule(stage, ds, tech, sigma string) string {
	b, _ := jsonMarshal(map[string]any{"stage": stage, "data_source": ds, "technology": tech, "title": "t", "sigma": sigma, "covers": "c", "does_not_cover": "d", "attack_techniques": []string{"T1190"}})
	return string(b)
}

func skipJSON(stages ...string) string {
	var out []string
	for _, s := range stages {
		out = append(out, `{"stage":"`+s+`","reason":"r"}`)
	}
	return strings.Join(out, ",")
}

func sctx() SContext {
	return SContext{Routing: RouteAssets([]Asset{{Technologies: []string{"nginx"}}}),
		Supported: map[string]bool{"attempt": true, "success": true}}
}

func TestParseSEnvelope(t *testing.T) {
	ok := strings.Replace(sJSON(sRule("attempt", "http_access", "nginx", goodSigma), sRule("success", "http_access", "nginx", goodSigma)), "%SK%", skipJSON("post_exploitation", "agent_behavior"), 1)
	if res, err := ParseS(ok, sctx()); err != nil || len(res.Rules) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
	mk := func(rules []string, skipped ...string) string {
		return strings.Replace(sJSON(rules...), "%SK%", skipJSON(skipped...), 1)
	}
	r := sRule("attempt", "http_access", "nginx", goodSigma)
	rs := sRule("success", "http_access", "nginx", goodSigma)
	rp := sRule("post_exploitation", "http_access", "nginx", goodSigma)
	cases := map[string]string{
		"too_many_rules":      mk([]string{r, r, rs, rs, r, r, rs}, "post_exploitation", "agent_behavior"),
		"stage_missing":       mk([]string{r, rs}, "post_exploitation"),
		"stage_twice":         mk([]string{r, rs}, "attempt", "post_exploitation", "agent_behavior"),
		"too_many_for_stage":  mk([]string{r, r, r, rs}, "post_exploitation", "agent_behavior"),
		"stage_not_supported": mk([]string{r, rs, rp}, "agent_behavior"),
		"not_json":            "here are the rules",
		"empty":               "",
	}
	for want, in := range cases {
		if _, err := ParseS(in, sctx()); code(err) != want {
			t.Errorf("%s: got %q", want, code(err))
		}
	}
}

func TestParseSRuleLevelSalvage(t *testing.T) {
	good := sRule("attempt", "http_access", "nginx", goodSigma)
	wrongRoute := sRule("success", "windows_security", "windows", goodSigma)
	badSigma := sRule("attempt", "http_access", "nginx", "title: t\nlogsource:\n  category: webserver\n")
	in := strings.Replace(sJSON(good, wrongRoute, badSigma), "%SK%", skipJSON("post_exploitation", "agent_behavior"), 1)
	res, err := ParseS(in, sctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 1 || len(res.Dropped) != 2 {
		t.Fatalf("salvage: %+v", res)
	}
	if res.Dropped[0].Code != "route_not_offered" || !strings.HasPrefix(res.Dropped[1].Code, "sigma_") {
		t.Fatalf("codes: %+v", res.Dropped)
	}
}

func TestSelectBudgetAndOrder(t *testing.T) {
	big := strings.Repeat("A", 256<<10)
	stems := strings.Repeat(testStem, 20000)
	mkInput := func(body string) Input {
		in := Input{Finding: FindingText{Name: "n", VulnClass: "SQLI", Severity: "high", Status: "open", Summary: big, Evidence: big, Report: big},
			Routing: RouteAssets([]Asset{{Technologies: []string{"nginx"}}})}
		roles := []string{"proof", "verification", "supporting", "baseline"}
		for i := 0; i < 50; i++ {
			in.Bindings = append(in.Bindings, Binding{Ref: TrafficRef{BindingID: int64(i + 1), Role: roles[i%4], URL: "http://host.local/path", Method: "GET", Status: 200},
				ReqHead: "GET /p HTTP/1.1", ReqBody: body, RespHead: "HTTP/1.1 200", RespBody: body})
		}
		for i := 0; i < 200; i++ {
			in.Trace = append(in.Trace, TraceStep{ID: int64(i + 1), Summary: strings.Repeat("s", 300), Detail: strings.Repeat("d", 30000) + " host.local/path"})
		}
		return in
	}
	for _, window := range []int{32 << 10, 200 << 10, 1000 << 10} {
		for _, body := range []string{big, stems} {
			budget := Budget(window)
			sel, man, err := Select(mkInput(body), budget, window, testFrame{})
			if err != nil {
				t.Fatalf("window %d: %v", window, err)
			}
			framed := ReconstructUser(sel, mkInput(body).Routing, testFrame{})
			if n := len(sel.Render(testFrame{})); n > budget {
				t.Fatalf("window %d: rendered %d > budget %d", window, n, budget)
			}
			if len(framed) > budget+8<<10 {
				t.Fatalf("window %d: prompt %d exceeds budget %d plus 8 KiB", window, len(framed), budget)
			}
			if man.BindingsAll != 50 || man.BindingsIn != len(sel.Labels()) || man.StepsAll != 200 {
				t.Fatalf("manifest totals: %+v", man)
			}
			if man.RenderedBytes != len(sel.Render(testFrame{})) {
				t.Fatal("manifest bytes differ from the rendering")
			}
			again, _, _ := Select(mkInput(body), budget, window, testFrame{})
			if again.Render(testFrame{}) != sel.Render(testFrame{}) {
				t.Fatal("the same input must give a byte-identical rendering")
			}
		}
	}
	if Budget(32<<10) != 48<<10 || Budget(0) != MaxBudgetBytes {
		t.Fatalf("budget: %d %d", Budget(32<<10), Budget(0))
	}
}

func TestSelectRemovalOrder(t *testing.T) {
	// One binding per role plus a trace whose detail names the proof binding. The replay below removes items in the
	// documented order one at a time and records the rendered size after each removal; selecting with exactly that
	// size must stop at exactly that point, so the order of the real loop is the documented one.
	mk := func() Input {
		in := Input{Finding: FindingText{Name: "n"}}
		for i, role := range []string{"proof", "verification", "supporting", "baseline"} {
			in.Bindings = append(in.Bindings, Binding{Ref: TrafficRef{BindingID: int64(i + 1), Role: role, URL: "http://host.local/p" + role},
				ReqHead: "head", ReqBody: strings.Repeat("q", 300+i), RespHead: "head", RespBody: strings.Repeat("r", 300+i)})
		}
		in.Trace = []TraceStep{{ID: 1, Summary: "step one", Detail: strings.Repeat("d", 900) + " host.local/pproof"}, {ID: 2, Summary: "step two"}}
		return in
	}
	byRole := func(s *Selected, role string) *selBinding {
		for _, b := range s.binds {
			if b.b.Ref.Role == role {
				return b
			}
		}
		return nil
	}
	var order []func(*Selected)
	order = append(order,
		func(s *Selected) { s.trace[0].hasDet = false },
		func(s *Selected) { s.trace[1].hasSum = false },
		func(s *Selected) { s.trace[0].hasSum = false })
	for _, r := range []string{"baseline", "supporting", "verification", "proof"} {
		r := r
		order = append(order, func(s *Selected) { byRole(s, r).dropped[pRespBody] = true })
	}
	order = append(order,
		func(s *Selected) { byRole(s, "baseline").omitted = "budget" },
		func(s *Selected) { byRole(s, "supporting").omitted = "budget" })
	for _, r := range []string{"verification", "proof"} {
		r := r
		order = append(order, func(s *Selected) { byRole(s, r).dropped[pReqBody] = true })
	}
	order = append(order, func(s *Selected) { byRole(s, "verification").omitted = "budget" })
	replay := build(mk(), 0, 1<<20, 0)
	if !replay.trace[0].hasDet {
		t.Fatal("the fixture's trace detail must be selected")
	}
	for k, step := range order {
		step(replay)
		size := len(replay.Render(testFrame{}))
		sel := mustSel(t, mk(), size)
		if sel.Render(testFrame{}) != replay.Render(testFrame{}) {
			t.Fatalf("after %d removals (budget %d) the selection differs from the documented order", k+1, size)
		}
	}
}

func mustSel(t *testing.T, in Input, budget int) *Selected {
	t.Helper()
	sel, _, err := Select(in, budget, 0, testFrame{})
	if err != nil {
		t.Fatal(err)
	}
	return sel
}

func TestSelectHalvingAndInputError(t *testing.T) {
	in := Input{Finding: FindingText{Name: "n", Summary: strings.Repeat("x", 2000), Evidence: strings.Repeat("e", 8000), Report: strings.Repeat("r", 8000)}}
	sel, man, err := Select(in, 5000, 0, testFrame{})
	if err != nil || man.Halvings == 0 || len(sel.Render(testFrame{})) > 5000 {
		t.Fatalf("halving: %v %+v", err, man.Halvings)
	}
	if _, man, err = Select(in, 200, 0, testFrame{}); err == nil || man.Halvings != 6 {
		t.Fatalf("a case that cannot fit must fail after six halvings: %v %d", err, man.Halvings)
	}
}

func TestOutcomeAndReport(t *testing.T) {
	r := &ShapeR{Stages: map[string]StageSupport{"attempt": {Supported: true}, "success": {Supported: false, Reason: "no"}, "post_exploitation": {}, "agent_behavior": {}}}
	rules := []FinalRule{{Rule: SRule{Stage: "attempt"}, Validation: "unvalidated"}, {Rule: SRule{Stage: "attempt"}, DropCode: "sigma_x", Validation: "syntax_error"}}
	rep := BuildReport(r, rules, nil)
	if rep["attempt"].Status != "rule" || rep["attempt"].Count != 1 || rep["attempt"].Dropped != 1 || rep["success"].Status != "unsupported" {
		t.Fatalf("%+v", rep)
	}
	if o := Outcome(rules); o != "unvalidated" {
		t.Fatal(o)
	}
	if Outcome(nil) != "no_rules" || Outcome(rules[1:]) != "no_rules" {
		t.Fatal("no valid rule is no_rules")
	}
	if Outcome([]FinalRule{{Validation: "validated"}, {Validation: "no_hit"}}) != "partial" || Outcome([]FinalRule{{Validation: "telemetry_gap"}}) != "telemetry_gap" {
		t.Fatal("validated outcomes")
	}
	if s := Summary("unvalidated", rep, rules); !strings.Contains(s, "1 Sigma rule(s)") || !strings.Contains(s, "1 rejected") {
		t.Fatal(s)
	}
}

// The detect package can reach neither the network, a process nor any other package of this module.
func TestImportsStayPure(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".").Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	for _, p := range strings.Fields(string(out)) {
		switch {
		case strings.HasPrefix(p, "github.com/mkilijanek/artex"):
			if p != "github.com/mkilijanek/artex/detect" {
				t.Errorf("detect depends on %s", p)
			}
		case p == "net" || p == "net/http" || p == "os/exec" || p == "plugin" || p == "syscall" && false:
			t.Errorf("detect depends on %s", p)
		}
	}
	src, err := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(src)) {
		switch p {
		case "net", "net/http", "os", "os/exec", "syscall", "plugin":
			t.Errorf("detect imports %s directly", p)
		}
	}
}

// The whole reconstruction message, not just the data, stays within the budget: the notes, the routing line and the
// frame's introduction are taken off the selection budget first.
func TestReconstructMessageWithinBudgetWorstCase(t *testing.T) {
	var assets []Asset
	for i := 0; i < 10; i++ {
		assets = append(assets, Asset{Technologies: []string{"nginx", "tomcat", "php", "imperva", "f5", "ssh", "redis", "linux", "windows"}, ServiceName: "svc"})
	}
	routing := RouteAssets(assets)
	notes := strings.Repeat("n", 4000)
	in := Input{Finding: FindingText{Name: "n", Summary: strings.Repeat("s", 9000), Evidence: strings.Repeat("e", 9000), Report: strings.Repeat("r", 9000)}, Routing: routing, Assets: assets, Notes: notes}
	for i := 0; i < 12; i++ {
		in.Bindings = append(in.Bindings, Binding{Ref: TrafficRef{BindingID: int64(i + 1), Role: "proof", URL: "http://h.example/p"}, ReqHead: strings.Repeat("a", 5000), RespHead: strings.Repeat("b", 3000)})
	}
	for _, window := range []int{32 << 10, 200 << 10} {
		budget := Budget(window)
		sel, _, err := Select(in, budget-PromptOverhead(routing, notes, testFrame{}), window, testFrame{})
		if err != nil {
			t.Fatalf("window %d: %v", window, err)
		}
		user := ReconstructUser(sel, routing, testFrame{})
		if len(user) > budget {
			t.Errorf("window %d: the user message is %d bytes, over the budget %d", window, len(user), budget)
		}
		if len(user)+len(SystemReconstruct) > budget+8<<10 {
			t.Errorf("window %d: request %d over budget plus 8 KiB", window, len(user)+len(SystemReconstruct))
		}
	}
}
