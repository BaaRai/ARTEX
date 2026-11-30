package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"bytes"
	"log"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report"
)

const canaryProfileProxyPw = `Prof"ile\proxy+pw<&é12@`

func lowerPercentHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = byte(strings.ToLower(string(b[i+1]))[0]), byte(strings.ToLower(string(b[i+2]))[0])
		}
	}
	return string(b)
}

func TestReportExportScrubsProfileProxyPassword(t *testing.T) {
	e := newExportEnv(t, "rx_pproxy")
	x := e.buildSecretFixture()
	const user = "profuser"
	proxy := (&url.URL{Scheme: "http", User: url.UserPassword(user, canaryProfileProxyPw), Host: "proxy.example.com:3128"}).String()
	e.exec(`UPDATE llm_profiles SET proxy=$1 WHERE name='synthetic'`, proxy)
	e.exec(`INSERT INTO llm_profiles(name,format,model,proxy) VALUES ('broken','openai','m','http://a b:pw@host/%zz')`)

	userinfo := strings.TrimPrefix(url.UserPassword("x", canaryProfileProxyPw).String(), "x:")
	basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + canaryProfileProxyPw))
	e.act(x.task, x.intent, "work#1", "tool_use", "Bash", "pp1", mustJSONObject(map[string]string{"command": "curl -x " + proxy + " https://example.com/ ; echo " + canaryProfileProxyPw +
		" ; echo Proxy-Authorization: Basic " + basic + " ; echo " + lowerPercentHex(url.QueryEscape(canaryProfileProxyPw)) + " ; echo " + lowerPercentHex(userinfo)}), false)

	forms := append(canaryForms(canaryProfileProxyPw, user), userinfo, lowerPercentHex(userinfo), lowerPercentHex(url.QueryEscape(canaryProfileProxyPw)))
	for _, query := range []string{"activity=linked", "activity=full", "activity=none"} {
		b := e.mustExport(x.taskID, query)
		assertAbsent(t, b, "profile proxy password "+query, forms)
		if m := b.manifest(t); m.UnparseableProxyURLs != 1 {
			t.Errorf("%s: unparseable_proxy_urls = %d, want 1", query, m.UnparseableProxyURLs)
		}
	}
	b := e.mustExport(x.taskID, "activity=linked")
	if !strings.Contains(string(b.files["activity.csv"]), "[REDACTED:llm_proxy_credential]") {
		t.Error("no llm_proxy_credential marker in activity.csv")
	}
}

func TestReportErrorReasonCodes(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("lineage: x edge from node 4711: %w", report.ErrEdgeOutsideExploration), "lineage_edge_outside_exploration"},
		{fmt.Errorf("%w: 3 of 4", errStepCountMismatch), "step_count_mismatch"},
		{fmt.Errorf("%w: %q", errUnexpectedStepKind, "secret-kind"), "unexpected_step_kind"},
		{fmt.Errorf("%w: finding 1", errOrphanToolResult), "orphan_tool_result"},
		{fmt.Errorf("%w: %v", errScrubFailed, "secret-detail"), "scrub_failed"},
		{fmt.Errorf("read edges: %w", db.ErrReportEdgeOutsideExploration), "edge_outside_exploration"},
		{errors.New("some secret-text"), "unknown"},
		{&fs.PathError{Op: "open", Path: "/secret/path", Err: errors.New("x")}, "unknown"},
	}
	for _, c := range cases {
		for _, err := range []error{c.err, step("lineage", c.err)} {
			got := reportErrorClass(err)
			if !strings.HasSuffix(got, " reason="+c.want) {
				t.Errorf("%v: %q does not end in reason=%s", err, got, c.want)
			}
			if strings.Contains(got, "secret") {
				t.Errorf("%q carries error text", got)
			}
		}
	}
}

func TestReportExportLogsCleanupFailure(t *testing.T) {
	e := newExportEnv(t, "rx_cleanup")
	x := e.buildExportFixture()
	var seen string
	old := reportRemoveAll
	reportRemoveAll = func(dir string) error {
		seen = dir
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		return errors.New("boom secret-text")
	}
	var buf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { reportRemoveAll = old; log.SetOutput(oldOut) })

	e.mustExport(x.task, "activity=linked")
	reportRemoveAll = old
	log.SetOutput(oldOut)

	want := fmt.Sprintf("[report-export-error] task=%d cleanup failed class=internal", x.task)
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("no %q in the log:\n%s", want, buf.String())
	}
	if strings.Contains(buf.String(), "secret-text") || (seen != "" && strings.Contains(buf.String(), seen)) {
		t.Errorf("the cleanup line carries error text or the path:\n%s", buf.String())
	}
}

func TestReportManifestNotesDescribeLimits(t *testing.T) {
	notes := strings.Join(reportNotes, "\n")
	for _, want := range []string{
		"reproduction.csv lists one row per tool_use",
		"repeated results of the same call",
		"result_excerpt is cut at 2,000 characters without a truncation flag",
		"activity=none",
		"step_count, finding_anchor_activity_id and anchor_method",
		"URL userinfo",
		"lowercase",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("the manifest notes do not say %q", want)
		}
	}
}
