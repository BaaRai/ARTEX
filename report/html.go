// Findings HTML export (onda 5 T3): one self-contained, zero-JS page per
// export batch. Everything dynamic goes through html/template {{.}} escaping;
// the only markup literals are the static doctype/head/<style> below.
package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var htmlFindingsTmpl = template.Must(template.New("artex-findings").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ARTEx findings</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a2e; background: #fafafa; }
header h1 { font-size: 1.3rem; margin: 0 0 .25rem; }
header p.gen { color: #555; margin: 0 0 1.5rem; }
article.card { background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
article.card h2 { font-size: 1.05rem; margin: .4rem 0 .5rem; }
.sev { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: .75rem; font-weight: 600; text-transform: uppercase; }
.sev-critical { background: #7f1d1d; color: #fff; }
.sev-high { background: #b45309; color: #fff; }
.sev-medium { background: #a16207; color: #fff; }
.sev-low { background: #166534; color: #fff; }
.sev-other { background: #374151; color: #fff; }
p.meta { color: #444; font-size: .85rem; margin: .2rem 0; }
pre.evidence { background: #0f172a; color: #e2e8f0; padding: .75rem; border-radius: 6px; white-space: pre-wrap; font-size: .8rem; }
ul.urls { margin: .2rem 0; padding-left: 1.2rem; font-size: .85rem; }
p.empty { color: #666; font-style: italic; }
</style>
</head>
<body>
<header>
<h1>{{.HeaderTitle}}</h1>
<p class="gen">generated {{.Generated}}</p>
</header>
<main>
{{range .Cards}}
<article class="card">
<span class="sev {{.SevClass}}">{{.Severity}}</span>
<h2>{{.Title}}</h2>
{{if .CVSSLine}}<p class="meta"><b>CVSS:</b> {{.CVSSLine}}</p>
{{end}}<p class="meta"><b>Class:</b> {{.VulnClass}}{{if .Task}} &middot; <b>Task:</b> {{.Task}}{{end}}</p>
{{if .URLs}}<ul class="urls">{{range .URLs}}<li><code>{{.}}</code></li>
{{end}}</ul>
{{end}}{{if .Summary}}<p>{{.Summary}}</p>
{{end}}{{if .Evidence}}<pre class="evidence">{{.Evidence}}</pre>
{{end}}<p class="meta">{{if .Status}}<b>Status:</b> {{.Status}}{{end}}{{if .ReportState}} &middot; <b>Report:</b> {{.ReportState}}{{end}}{{if .Verification}} &middot; <b>Verify:</b> {{.Verification}}{{end}}{{if .PoE}} &middot; <b>PoE:</b> L{{.PoE}}{{end}}{{if .Canary}} &middot; <b>Canary:</b> {{.Canary}}{{end}}{{if .Worker}} &middot; <b>Worker:</b> {{.Worker}}{{end}}</p>
</article>
{{else}}
<p class="empty">No findings.</p>
{{end}}
</main>
</body>
</html>
`))

type htmlFindingCard struct {
	SevClass     string
	Severity     string
	Title        string
	CVSSLine     string
	VulnClass    string
	Task         string
	URLs         []string
	Summary      string
	Evidence     string
	Status       string
	ReportState  string
	Verification string
	PoE          int
	Canary       string
	Worker       string
}

func sevChipClass(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "sev-critical"
	case "high":
		return "sev-high"
	case "medium":
		return "sev-medium"
	case "low":
		return "sev-low"
	default:
		return "sev-other"
	}
}

func sevChipLabel(severity string) string {
	s := strings.ToLower(strings.TrimSpace(severity))
	if s == "" {
		return "unspecified"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// cvssExportLabel renders the optional CVSS export line as plain text
// ("VECTOR (SCORE[, confirmed])") shared by the HTML and PDF renderers;
// empty when the finding has no scored vector.
func cvssExportLabel(f *db.DBFinding) string {
	if f.CvssVector == "" || f.CvssScore == nil {
		return ""
	}
	line := fmt.Sprintf("%s (%s", f.CvssVector, strconv.FormatFloat(*f.CvssScore, 'f', 1, 64))
	if f.CvssConfirmed {
		line += ", confirmed"
	}
	return line + ")"
}

func bindingURLs(bindings []db.FindingTrafficBinding) []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range bindings {
		u := b.Snapshot.URL
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// FindingsHTML renders the batch as a single self-contained page: header with
// item count + generation timestamp, then one card per finding in export order
// (same sortFindingsForExport ordering the Markdown/CSV exports use). Zero JS,
// one inline <style>; two calls with identical input produce identical output.
func FindingsHTML(fs []*db.DBFinding, generatedAt time.Time) string {
	ordered := make([]*db.DBFinding, len(fs))
	copy(ordered, fs)
	sortFindingsForExport(ordered)

	cards := make([]htmlFindingCard, 0, len(ordered))
	for _, f := range ordered {
		card := htmlFindingCard{
			SevClass:     sevChipClass(f.Severity),
			Severity:     sevChipLabel(f.Severity),
			Title:        findingTitle(f),
			CVSSLine:     cvssExportLabel(f),
			VulnClass:    nz(f.VulnClass, "-"),
			URLs:         bindingURLs(f.TrafficBindings),
			Summary:      strings.TrimSpace(f.Summary),
			Evidence:     strings.TrimSpace(f.Evidence),
			Status:       f.Status,
			ReportState:  f.ReportState,
			Verification: f.VerificationStatus,
			PoE:          f.PoELevel,
			Worker:       f.Worker,
		}
		if f.TaskID != nil && *f.TaskID > 0 {
			card.Task = fmt.Sprintf("#%d", *f.TaskID)
		}
		if f.CanaryMatched {
			card.Canary = canaryVerdict(true)
		}
		cards = append(cards, card)
	}

	var buf bytes.Buffer
	err := htmlFindingsTmpl.Execute(&buf, struct {
		HeaderTitle string
		Generated   string
		Cards       []htmlFindingCard
	}{
		HeaderTitle: fmt.Sprintf("ARTEx findings — %d items", len(cards)),
		Generated:   generatedAt.Format(time.RFC3339),
		Cards:       cards,
	})
	if err != nil {
		// Typed view structs cannot fail mid-render in practice; degrade to
		// whatever was written instead of panicking inside an HTTP handler.
		return buf.String()
	}
	return buf.String()
}
