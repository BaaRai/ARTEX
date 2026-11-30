package report

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// canary holds the characters that every escaping mode treats differently.
const canary = `pA"ss\w<or&d-é界-Ω1`

const (
	canaryJSONHTML   = `pA\"ss\\w<or&d-é界-Ω1`
	canaryJSONPlain  = `pA\"ss\\w<or&d-é界-Ω1`
	canaryQuery      = `pA%22ss%5Cw%3Cor%26d-%C3%A9%E7%95%8C-%CE%A91`
	canaryPath       = `pA%22ss%5Cw%3Cor&d-%C3%A9%E7%95%8C-%CE%A91`
	markerCred7      = "[REDACTED:task_credential#7]"
	markerCredOld    = "[REDACTED:task_credential#old]"
	saveCredTool     = "save_task_credential"
	overviewTool     = "graph_overview"
	listCredTool     = "list_task_credentials"
	retestContextTol = "get_finding_retest_context"
)

func mustBuild(t *testing.T, src SecretSources, rows ...ActivityRow) *Scrubber {
	t.Helper()
	b := NewScrubberBuilder(src)
	for _, r := range rows {
		b.Harvest(r)
	}
	s, err := b.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return s
}

func mustScrub(t *testing.T, s *Scrubber, text string) string {
	t.Helper()
	out, err := s.Scrub(text)
	if err != nil {
		t.Fatalf("Scrub: %v", err)
	}
	return out
}

func credSrc() SecretSources {
	return SecretSources{Credentials: []CredentialSecret{{ID: 7, Domain: "app.example.com", Username: "alice@example.com", Password: canary}}}
}

func TestScrubFiveForms(t *testing.T) {
	s := mustBuild(t, credSrc())
	forms := map[string]string{
		"raw":       canary,
		"json-html": canaryJSONHTML,
		"json-4":    canaryJSONPlain,
		"query":     canaryQuery,
		"path":      canaryPath,
	}
	for name, form := range forms {
		got := mustScrub(t, s, "before "+form+" after")
		if got != "before "+markerCred7+" after" {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// All five in one text, each occurrence replaced.
	all := strings.Join([]string{canary, canaryJSONHTML, canaryJSONPlain, canaryQuery, canaryPath}, " | ")
	got := mustScrub(t, s, all)
	if strings.Count(got, markerCred7) != 5 || strings.ContainsAny(got, "é界Ω") {
		t.Errorf("five forms: got %q", got)
	}
}

func TestScrubBasicAuthBase64(t *testing.T) {
	src := SecretSources{Credentials: []CredentialSecret{{ID: 7, Domain: "d", Username: "svc", Password: "Passw0rd-1234"}}}
	s := mustBuild(t, src)
	raw := "svc:Passw0rd-1234"
	padded := base64.StdEncoding.EncodeToString([]byte(raw))
	unpadded := base64.RawStdEncoding.EncodeToString([]byte(raw))
	if padded == unpadded {
		t.Fatalf("fixture needs padding: %q", padded)
	}
	got := mustScrub(t, s, "Authorization: Basic "+padded+"\nAuthorization: Basic "+unpadded+"\n")
	want := "Authorization: Basic " + markerCred7 + "\nAuthorization: Basic " + markerCred7 + "\n"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestScrubBasicAuthBase64CanaryAndHistorical(t *testing.T) {
	// A harvested credential with a known username also gets the base64 forms.
	row := ActivityRow{Kind: "tool_use", Tool: saveCredTool, Detail: `{"domain":"gone.example.com","username":"bob","password":"Hist0ric-Pass!"}`}
	s := mustBuild(t, credSrc(), row)
	for _, raw := range []string{"alice@example.com:" + canary, "bob:Hist0ric-Pass!"} {
		for _, enc := range []string{base64.StdEncoding.EncodeToString([]byte(raw)), base64.RawStdEncoding.EncodeToString([]byte(raw))} {
			got := mustScrub(t, s, "x"+enc+"y")
			if strings.Contains(got, enc) || !strings.Contains(got, "[REDACTED:task_credential#") {
				t.Errorf("%q not scrubbed: %q", raw, got)
			}
		}
	}
}

func TestScrubMarkersPerClass(t *testing.T) {
	src := SecretSources{
		LLMAPIKeys: []string{"sk-live-aaaaaaaa1", "", "sk-live-bbbbbbbb2"},
		EnvAPIKey:  "sk-env-cccccccc3",
		EnvProxy:   "http://proxyuser:Pr0xy-Secret-9@proxy.example.com:3128",
	}
	s := mustBuild(t, src)
	got := mustScrub(t, s, "a sk-live-aaaaaaaa1 b sk-live-bbbbbbbb2 c sk-env-cccccccc3 d Pr0xy-Secret-9 e")
	want := "a [REDACTED:llm_api_key] b [REDACTED:llm_api_key] c [REDACTED:llm_api_key] d [REDACTED:llm_proxy_credential] e"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := mustScrub(t, s, "proxyuser proxy.example.com"); got != "proxyuser proxy.example.com" {
		t.Errorf("user name or host must not be scrubbed: %q", got)
	}
}

func TestScrubProxyWithoutUserinfoOrPassword(t *testing.T) {
	for _, p := range []string{"", "http://proxy.example.com:3128", "http://onlyuser@proxy.example.com:3128"} {
		if _, err := NewScrubberBuilder(SecretSources{EnvProxy: p}).Build(); err != nil {
			t.Errorf("proxy %q: %v", p, err)
		}
	}
}

func TestScrubProxyUnparseableFailsClosed(t *testing.T) {
	_, err := NewScrubberBuilder(SecretSources{EnvProxy: "http://a b:pw@host/%zz"}).Build()
	if err == nil {
		t.Fatal("unparseable proxy URL must fail the build")
	}
}

func TestScrubNilScrubberFailsClosed(t *testing.T) {
	var s *Scrubber
	if out, err := s.Scrub("anything"); err == nil || out != "" {
		t.Errorf("nil scrubber: out=%q err=%v", out, err)
	}
	if _, err := s.Row(ActivityRow{Detail: "x"}); err == nil {
		t.Error("nil scrubber Row must error")
	}
}

func TestScrubLongestFirstAndOverlap(t *testing.T) {
	src := SecretSources{Credentials: []CredentialSecret{
		{ID: 1, Domain: "d", Username: "u1", Password: "password123"},
		{ID: 2, Domain: "d", Username: "u2", Password: "password12345678"},
	}}
	s := mustBuild(t, src)
	// The longer secret contains the shorter one: the whole of it is replaced.
	got := mustScrub(t, s, "x password12345678 y")
	if got != "x [REDACTED:task_credential#2] y" {
		t.Errorf("longest first: got %q", got)
	}
	// Two secrets overlapping inside the text: no byte of either survives.
	src2 := SecretSources{Credentials: []CredentialSecret{
		{ID: 1, Domain: "d", Username: "u1", Password: "abcdefgh"},
		{ID: 2, Domain: "d", Username: "u2", Password: "efghijkl"},
	}}
	s2 := mustBuild(t, src2)
	got = mustScrub(t, s2, "[abcdefghijkl]")
	if strings.Contains(got, "abcd") || strings.Contains(got, "efgh") || strings.Contains(got, "ijkl") || !strings.Contains(got, "#1") || !strings.Contains(got, "#2") || !strings.HasPrefix(got, "[") || !strings.HasSuffix(got, "]") {
		t.Errorf("overlap: got %q", got)
	}
	// A secret repeated back to back.
	if got := mustScrub(t, s2, "abcdefghabcdefgh"); strings.Contains(got, "abcd") {
		t.Errorf("repeat: got %q", got)
	}
}

func TestScrubShortSecretSkippedAndCounted(t *testing.T) {
	src := SecretSources{
		LLMAPIKeys: []string{"short"},
		Credentials: []CredentialSecret{
			{ID: 3, Domain: "d", Username: "u", Password: "short"},    // same value again: counted once
			{ID: 4, Domain: "d", Username: "v", Password: "7chars7"},  // 7 characters
			{ID: 5, Domain: "d", Username: "w", Password: "八个字符八个字符"}, // 8 characters, 24 bytes: scrubbed
			{ID: 6, Domain: "d", Username: "x", Password: ""},         // empty: ignored, not counted
		},
	}
	s := mustBuild(t, src)
	got := mustScrub(t, s, "short 7chars7 八个字符八个字符")
	if got != "short 7chars7 [REDACTED:task_credential#5]" {
		t.Errorf("got %q", got)
	}
	if n := s.Stats().ShortSecretsNotScrubbed; n != 2 {
		t.Errorf("ShortSecretsNotScrubbed=%d want 2", n)
	}
	// Exactly 8 characters is scrubbed.
	s8 := mustBuild(t, SecretSources{LLMAPIKeys: []string{"12345678"}})
	if got := mustScrub(t, s8, "k=12345678"); got != "k=[REDACTED:llm_api_key]" {
		t.Errorf("8 chars: %q", got)
	}
}

func TestScrubShortHarvestedAndShortCredentialBase64(t *testing.T) {
	row := ActivityRow{Kind: "tool_use", Tool: saveCredTool, Detail: `{"domain":"d","username":"u","password":"tiny"}`}
	s := mustBuild(t, SecretSources{}, row)
	b64 := base64.StdEncoding.EncodeToString([]byte("u:tiny"))
	if got := mustScrub(t, s, "tiny "+b64); got != "tiny "+b64 {
		t.Errorf("short harvested password must not be scrubbed: %q", got)
	}
	if n := s.Stats().ShortSecretsNotScrubbed; n != 1 {
		t.Errorf("count=%d want 1", n)
	}
}

func TestHarvestSaveTaskCredentialRotatedAndUnknown(t *testing.T) {
	rotatedOld := "0ldPassw0rd-\"<&é"
	rows := []ActivityRow{
		// Same domain and username as the current row, older password: rotated.
		{Kind: "tool_use", Tool: saveCredTool, Detail: `{"domain":"app.example.com","username":"alice@example.com","password":"0ldPassw0rd-\"<&é","note":"n"}`},
		// Identity unknown to the current rows.
		{Kind: "tool_use", Tool: saveCredTool, Detail: `{"domain":"other.example.org","username":"carol","password":"Unknown-Pass-55"}`},
		// Wrong tool or kind: not a harvest source.
		{Kind: "tool_use", Tool: "other_tool", Detail: `{"domain":"d","username":"u","password":"NotHarvested-1"}`},
		{Kind: "tool_result", Tool: saveCredTool, Detail: `{"password":"NotHarvested-2"}`},
	}
	s := mustBuild(t, credSrc(), rows...)
	if got := mustScrub(t, s, "p="+rotatedOld); got != "p="+markerCred7 {
		t.Errorf("rotated: %q", got)
	}
	if got := mustScrub(t, s, "p=Unknown-Pass-55"); got != "p="+markerCredOld {
		t.Errorf("unknown identity: %q", got)
	}
	if got := mustScrub(t, s, "NotHarvested-1 NotHarvested-2"); got != "NotHarvested-1 NotHarvested-2" {
		t.Errorf("non-sources must not be harvested: %q", got)
	}
}

func TestHarvestGraphOverviewAndListCredentials(t *testing.T) {
	overview := `{"goals":[],"task_credentials":[` +
		`{"domain":"app.example.com","username":"alice@example.com","source":"agent","password":"Deleted-Later-1"},` +
		`{"domain":"x.example.com","username":"nopw","source":"user","instruction":"no password yet"},` +
		`{"domain":"y.example.com","username":"dave","source":"user","password":"Dave-Secret-77"}],"task_credentials_note":"n"}`
	list := `{"credentials":[{"id":9,"task_id":1,"domain":"z.example.com","username":"erin","password":"Erin-Secret-88","source":"agent"}]}`
	s := mustBuild(t, credSrc(),
		ActivityRow{Kind: "tool_result", Tool: overviewTool, Detail: overview},
		ActivityRow{Kind: "tool_result", Tool: listCredTool, Detail: list},
		ActivityRow{Kind: "tool_use", Tool: overviewTool, Detail: `{"task_credentials":[{"password":"Wrong-Kind-99"}]}`},
	)
	cases := map[string]string{
		"Deleted-Later-1": markerCred7, // matches a current row by domain and username
		"Dave-Secret-77":  markerCredOld,
		"Erin-Secret-88":  markerCredOld,
		"Wrong-Kind-99":   "Wrong-Kind-99",
	}
	for in, want := range cases {
		if got := mustScrub(t, s, in); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("dave:Dave-Secret-77"))
	if got := mustScrub(t, s, b64); got != markerCredOld {
		t.Errorf("historical basic auth: %q", got)
	}
}

func TestHarvestUnparseableDoesNotPanicOrHarvest(t *testing.T) {
	rows := []ActivityRow{
		{Kind: "tool_use", Tool: saveCredTool, Detail: `{"password": 12`},
		{Kind: "tool_use", Tool: saveCredTool, Detail: `{"password": 12}`},
		{Kind: "tool_result", Tool: overviewTool, Detail: `not json Secret-In-Text-1`},
		{Kind: "tool_result", Tool: listCredTool, Detail: `{"credentials":"x"}`},
	}
	s := mustBuild(t, SecretSources{}, rows...)
	if got := mustScrub(t, s, "Secret-In-Text-1"); got != "Secret-In-Text-1" {
		t.Errorf("got %q", got)
	}
}

func TestRowUnparseableSaveCredentialInputIsOmittedAndCounted(t *testing.T) {
	s := mustBuild(t, credSrc())
	bad := []string{`not json`, `{"password": 12}`, `["a"]`, `null`, `{"password":"truncated`}
	for _, d := range bad {
		row, err := s.Row(ActivityRow{Kind: "tool_use", Tool: saveCredTool, Summary: "save_task_credential " + d, Detail: d})
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		if row.Detail != "[OMITTED:credential_input]" || row.Summary != "save_task_credential [OMITTED:credential_input]" {
			t.Errorf("%q: got %+v", d, row)
		}
	}
	if n := s.Stats().OmittedPayloads["[OMITTED:credential_input]"]; n != len(bad) {
		t.Errorf("omitted count=%d want %d", n, len(bad))
	}
}

func TestRowParseableSaveCredentialInputIsScrubbedNotOmitted(t *testing.T) {
	s := mustBuild(t, credSrc())
	in := `{"domain":"app.example.com","username":"alice@example.com","password":"` + canaryJSONPlain + `"}`
	row, err := s.Row(ActivityRow{Kind: "tool_use", Tool: saveCredTool, Detail: in})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"domain":"app.example.com","username":"alice@example.com","password":"` + markerCred7 + `"}`
	if row.Detail != want {
		t.Errorf("got %q", row.Detail)
	}
	if len(s.Stats().OmittedPayloads) != 0 {
		t.Errorf("unexpected omitted: %v", s.Stats().OmittedPayloads)
	}
}

func TestRowFixedMarkerPayloads(t *testing.T) {
	s := mustBuild(t, credSrc())
	cases := []struct {
		row  ActivityRow
		want string
	}{
		{ActivityRow{Kind: "tool_result", Tool: retestContextTol, Detail: `{"snapshot":"anything"}`}, "[OMITTED:retest_context]"},
		{ActivityRow{Kind: "tool_result", Tool: listCredTool, Detail: `{"credentials":[]}`}, "[OMITTED:credential_list]"},
		{ActivityRow{Kind: "tool_result", Tool: listCredTool, Detail: `garbage`}, "[OMITTED:credential_list]"},
		{ActivityRow{Kind: "tool_result", Tool: overviewTool, Detail: `garbage`}, "[OMITTED:credential_list]"},
	}
	for _, c := range cases {
		got, err := s.Row(c.row)
		if err != nil {
			t.Fatal(err)
		}
		if got.Detail != c.want {
			t.Errorf("%s: got %q want %q", c.row.Tool, got.Detail, c.want)
		}
	}
	st := s.Stats().OmittedPayloads
	if st["[OMITTED:retest_context]"] != 1 || st["[OMITTED:credential_list]"] != 3 {
		t.Errorf("stats: %v", st)
	}
	// The marker applies to results only; a tool_use of the same tool is not replaced.
	got, err := s.Row(ActivityRow{Kind: "tool_use", Tool: retestContextTol, Detail: `{"finding_id":5}`})
	if err != nil || got.Detail != `{"finding_id":5}` {
		t.Errorf("tool_use: %+v %v", got, err)
	}
	// A well-formed overview result is kept, with secrets scrubbed.
	ov := `{"task_credentials":[{"domain":"app.example.com","username":"alice@example.com","password":"` + canaryJSONPlain + `"}]}`
	got, err = s.Row(ActivityRow{Kind: "tool_result", Tool: overviewTool, Detail: ov})
	if err != nil || strings.Contains(got.Detail, "OMITTED") || strings.Contains(got.Detail, "界") || !strings.Contains(got.Detail, markerCred7) {
		t.Errorf("overview: %+v %v", got, err)
	}
}

func TestRowEmptyDetailKeepsScrubbedStoredSummary(t *testing.T) {
	s := mustBuild(t, credSrc())
	row, err := s.Row(ActivityRow{Kind: "text", Detail: "", Summary: "stored " + canary})
	if err != nil {
		t.Fatal(err)
	}
	if row.Detail != "" || row.Summary != "stored "+markerCred7 {
		t.Errorf("got %+v", row)
	}
}

func TestSummaryRebuiltFromScrubbedDetail(t *testing.T) {
	pw := "Cut0ff-Secret-Pw-ABCDEFG"
	s := mustBuild(t, SecretSources{Credentials: []CredentialSecret{{ID: 7, Domain: "d", Username: "u", Password: pw}}})
	// The password starts 6 characters before the 200-character cut-off, so the
	// stored summary holds only its first 6 characters (too short to match).
	detail := strings.Repeat("a", 194) + pw + " tail"
	stored := string([]rune(detail)[:200]) + "…"
	if !strings.HasSuffix(stored, pw[:6]+"…") {
		t.Fatalf("fixture: %q", stored[len(stored)-12:])
	}
	row, err := s.Row(ActivityRow{Kind: "text", Detail: detail, Summary: stored})
	if err != nil {
		t.Fatal(err)
	}
	// The rule applies to the scrubbed text, so the cut may fall inside the marker.
	want := string([]rune(strings.Repeat("a", 194) + markerCred7 + " tail")[:200]) + "…"
	if row.Summary != want {
		t.Errorf("summary=%q want %q", row.Summary, want)
	}
	if strings.Contains(row.Summary, pw[:6]) || strings.Contains(row.Detail, pw) {
		t.Errorf("leak: %+v", row)
	}
}

func TestSummaryRuleBoundaries(t *testing.T) {
	s := mustBuild(t, SecretSources{})
	for _, c := range []struct {
		name, kind, tool, detail, want string
	}{
		{"exactly 200", "text", "", strings.Repeat("x", 200), strings.Repeat("x", 200)},
		{"201 cut", "text", "", strings.Repeat("x", 201), strings.Repeat("x", 200) + "…"},
		{"runes not bytes", "text", "", strings.Repeat("界", 201), strings.Repeat("界", 200) + "…"},
		{"first line only", "tool_result", "t", "  first\nsecond", "first"},
		{"tool use prefix", "tool_use", "run_shell", "{\"cmd\":\"id\"}\nmore", "run_shell {\"cmd\":\"id\"}"},
		{"tool use cut", "tool_use", "run_shell", strings.Repeat("y", 250), "run_shell " + strings.Repeat("y", 200) + "…"},
	} {
		row, err := s.Row(ActivityRow{Kind: c.kind, Tool: c.tool, Detail: c.detail, Summary: "stored"})
		if err != nil {
			t.Fatal(err)
		}
		if row.Summary != c.want {
			t.Errorf("%s: got %q want %q", c.name, row.Summary, c.want)
		}
		if !utf8.ValidString(row.Summary) {
			t.Errorf("%s: invalid UTF-8", c.name)
		}
	}
}

func TestScrubEmptyAndNoSecrets(t *testing.T) {
	s := mustBuild(t, SecretSources{})
	for _, in := range []string{"", "plain text", "\xff\xfe invalid utf8"} {
		if got := mustScrub(t, s, in); got != in {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestScrubManyOccurrencesIsLinearEnough(t *testing.T) {
	s := mustBuild(t, credSrc())
	text := strings.Repeat("x "+canary+" ", 20000)
	got := mustScrub(t, s, text)
	if strings.Count(got, markerCred7) != 20000 {
		t.Errorf("count=%d", strings.Count(got, markerCred7))
	}
}

func ExampleScrubber_Scrub() {
	b := NewScrubberBuilder(SecretSources{LLMAPIKeys: []string{"sk-example-12345"}})
	s, _ := b.Build()
	out, _ := s.Scrub("key=sk-example-12345")
	fmt.Println(out)
	// Output: key=[REDACTED:llm_api_key]
}

func TestScrubUserinfoFormOfSecret(t *testing.T) {
	const secret = "S3cret+key@2024!"
	userinfo := strings.TrimPrefix(url.UserPassword("x", secret).String(), "x:")
	if userinfo != "S3cret+key%402024%21" {
		t.Fatalf("fixture: userinfo form is %q", userinfo)
	}
	s := mustBuild(t, SecretSources{LLMAPIKeys: []string{secret}})
	got := mustScrub(t, s, "GET http://u:"+userinfo+"@192.0.2.10/ and "+secret)
	want := "GET http://u:[REDACTED:llm_api_key]@192.0.2.10/ and [REDACTED:llm_api_key]"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestScrubPercentEscapesAnyCase(t *testing.T) {
	const secret = "S3cret+key@2024!/x?y:z"
	s := mustBuild(t, SecretSources{LLMAPIKeys: []string{secret}})
	forms := []string{
		url.QueryEscape(secret), url.PathEscape(secret),
		strings.TrimPrefix(url.UserPassword("x", secret).String(), "x:"),
	}
	for _, f := range forms {
		for _, variant := range []string{f, lowerPercent(f)} {
			if got := mustScrub(t, s, "a "+variant+" b"); got != "a [REDACTED:llm_api_key] b" {
				t.Errorf("form %q: got %q", variant, got)
			}
		}
	}
	// the lowercase variants really differ from the escaped forms (precondition)
	if lowerPercent(url.QueryEscape(secret)) == url.QueryEscape(secret) {
		t.Fatal("fixture has no uppercase percent escape")
	}
	// plain "%2b" typed by hand
	if got := mustScrub(t, s, "S3cret%2bkey%402024%21%2fx%3fy%3az"); got != "[REDACTED:llm_api_key]" {
		t.Errorf("lowercase escapes: got %q", got)
	}
}

func TestScrubRawFormStaysCaseSensitive(t *testing.T) {
	s := mustBuild(t, SecretSources{LLMAPIKeys: []string{"SecretKEYvalue1"}})
	if got := mustScrub(t, s, "secretkeyvalue1"); got != "secretkeyvalue1" {
		t.Errorf("raw form matched case-insensitively: %q", got)
	}
}

// lowerPercent lowercases the hex digits of every %XX escape in s.
func lowerPercent(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = byte(strings.ToLower(string(b[i+1]))[0]), byte(strings.ToLower(string(b[i+2]))[0])
		}
	}
	return string(b)
}

func TestScrubEnvProxyBasicAuthBase64(t *testing.T) {
	const user, pw = "proxyuser", "Pr0xy-Secret-9"
	s := mustBuild(t, SecretSources{EnvProxy: "http://" + user + ":" + pw + "@proxy.example.com:3128"})
	raw := []byte(user + ":" + pw)
	for _, enc := range []string{base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw)} {
		got := mustScrub(t, s, "Proxy-Authorization: Basic "+enc+"\r\n")
		if got != "Proxy-Authorization: Basic [REDACTED:llm_proxy_credential]\r\n" {
			t.Errorf("got %q", got)
		}
	}
}

func TestScrubProfileProxies(t *testing.T) {
	const user, pw = "profuser", "Pr0file-Proxy-7"
	src := SecretSources{LLMProxies: []string{
		"http://" + user + ":" + pw + "@proxy.example.com:8080",
		"http://noauth.example.com:8080",
		"http://a b:pw@host/%zz", // unparseable: skipped and counted
		"http://onlyuser@proxy.example.com:8080",
	}}
	s, err := NewScrubberBuilder(src).Build()
	if err != nil {
		t.Fatalf("an unparseable profile proxy must not fail the build: %v", err)
	}
	raw := []byte(user + ":" + pw)
	text := "pw " + pw + " basic " + base64.StdEncoding.EncodeToString(raw) + " raw " + base64.RawStdEncoding.EncodeToString(raw)
	got := mustScrub(t, s, text)
	want := "pw [REDACTED:llm_proxy_credential] basic [REDACTED:llm_proxy_credential] raw [REDACTED:llm_proxy_credential]"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if n := s.Stats().UnparseableProxyURLs; n != 1 {
		t.Errorf("UnparseableProxyURLs=%d want 1", n)
	}
}
