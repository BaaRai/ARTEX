// Findings PDF export (onda 5 T3): A4 portrait, core-14 Helvetica only.
// Deterministic by construction: generatedAt pins CreationDate/
// ModificationDate, layout floats are gofpdf %.2f, and core fonts embed no
// stream randomness — two calls with identical input produce identical bytes.
// Finding text is translated from UTF-8 to cp1252 (the core-font encoding)
// before layout, so accents and dashes render instead of turning into mojibake.
package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jung-kurt/gofpdf"

	"github.com/Autumn-27/artex/db"
)

const (
	pdfMarginMM    = 15.0
	pdfBodySize    = 9.0
	pdfTitleSize   = 12.0
	pdfCoverSize   = 20.0
	pdfEvidenceCap = 2000 // bytes, same budget as SARIF message.text
	pdfMinGapMM    = 30.0 // a section header never starts with less room below
	a4WidthMM      = 210.0
	a4HeightMM     = 297.0
)

var pdfSevRGB = map[string][3]int{
	"critical": {127, 29, 29},
	"high":     {180, 83, 9},
	"medium":   {161, 98, 7},
	"low":      {22, 101, 52},
}

func sevRGB(severity string) [3]int {
	if c, ok := pdfSevRGB[strings.ToLower(strings.TrimSpace(severity))]; ok {
		return c
	}
	return [3]int{55, 65, 81} // sev-other gray
}

// FindingsPDF renders the batch as an A4 portrait PDF: cover page with
// per-severity counts, then one section per finding in export order (same
// sortFindingsForExport ordering the Markdown/CSV exports use). Each section
// gets a colored severity bar, a wrapped bold title (SplitLines breaks long
// tokens mid-word so nothing overflows) and the same metadata lines the HTML
// card shows. Errors come only from gofpdf's Output.
func FindingsPDF(w io.Writer, fs []*db.DBFinding, generatedAt time.Time) error {
	ordered := make([]*db.DBFinding, len(fs))
	copy(ordered, fs)
	sortFindingsForExport(ordered)

	pdf := gofpdf.New("P", "mm", "A4", "")
	// Resource-catalog ordering: without this flag gofpdf emits the /Font
	// dictionary keys in Go map iteration order (random per run), which breaks
	// the byte-stability contract of the export. SetCatalogSort is the
	// library's own determinism switch ("used to facilitate PDF comparison").
	pdf.SetCatalogSort(true)
	pdf.SetMargins(pdfMarginMM, pdfMarginMM, pdfMarginMM)
	pdf.SetAutoPageBreak(true, pdfMarginMM)
	pdf.SetTitle(fmt.Sprintf("ARTEx findings - %d items", len(ordered)), true)
	pdf.SetCreator("ARTEx", true)
	pdf.SetCreationDate(generatedAt)
	pdf.SetModificationDate(generatedAt)

	contentW := a4WidthMM - 2*pdfMarginMM // usable width with 15mm margins
	// Core fonts are cp1252: finding text is UTF-8, so translate it before
	// measuring and drawing (untranslatable runes print as '.').
	tr := pdf.UnicodeTranslatorFromDescriptor("")

	// renderText lays `text` out from x=indent, wrapping at content width minus
	// the indent (long tokens break mid-word; short ones stay whole).
	renderText := func(indent float64, text string) {
		w := contentW - indent
		pdf.SetX(pdfMarginMM + indent)
		for _, l := range pdf.SplitLines([]byte(tr(text)), w) {
			pdf.CellFormat(w, 5, string(l), "", 1, "L", false, 0, "")
		}
	}
	metaLine := func(indent float64, label, value string) {
		renderText(indent, label+": "+value)
	}

	// ---- cover page ----
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", pdfCoverSize)
	pdf.CellFormat(contentW, 12, "ARTEx findings", "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", pdfBodySize+1)
	pdf.CellFormat(contentW, 6, fmt.Sprintf("%d items - generated %s", len(ordered), generatedAt.Format(time.RFC3339)), "", 1, "L", false, 0, "")
	pdf.Ln(6)

	counts := map[string]int{}
	for _, f := range ordered {
		counts[strings.ToLower(strings.TrimSpace(f.Severity))]++
	}
	barLine := func(rgb [3]int, label string) {
		y := pdf.GetY()
		pdf.SetFillColor(rgb[0], rgb[1], rgb[2])
		pdf.SetDrawColor(rgb[0], rgb[1], rgb[2])
		pdf.Rect(pdfMarginMM, y, 6, 4, "F")
		pdf.SetX(pdfMarginMM + 10)
		pdf.CellFormat(contentW-10, 4, label, "", 1, "L", false, 0, "")
	}
	pdf.SetFont("Helvetica", "B", pdfBodySize)
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			barLine(sevRGB(sev), fmt.Sprintf("%d %s", n, sevChipLabel(sev)))
		}
	}
	if n := counts[""]; n > 0 {
		barLine(sevRGB(""), fmt.Sprintf("%d Unspecified", n))
	}
	pdf.Ln(4)
	if len(ordered) > 0 {
		pdf.AddPage() // findings sections start on their own page
	}

	// ---- one section per finding ----
	for _, f := range ordered {
		if pdf.GetY() > a4HeightMM-pdfMarginMM-pdfMinGapMM {
			pdf.AddPage()
		}
		y0 := pdf.GetY()
		c := sevRGB(f.Severity)
		pdf.SetFillColor(c[0], c[1], c[2])
		pdf.SetDrawColor(c[0], c[1], c[2])
		pdf.Rect(pdfMarginMM, y0, 3, 10, "F")

		pdf.SetX(pdfMarginMM + 7)
		pdf.SetFont("Helvetica", "B", pdfTitleSize)
		for _, l := range pdf.SplitLines([]byte(tr(findingTitle(f))), contentW-7) {
			pdf.CellFormat(contentW-7, 6, string(l), "", 1, "L", false, 0, "")
		}
		pdf.Ln(2)
		pdf.SetFont("Helvetica", "", pdfBodySize)

		class := nz(f.VulnClass, "-")
		if f.TaskID != nil && *f.TaskID > 0 {
			class += fmt.Sprintf(" - task #%d", *f.TaskID)
		}
		metaLine(7, "Class", class)
		if line := cvssExportLabel(f); line != "" {
			metaLine(7, "CVSS", line)
		}
		for _, u := range bindingURLs(f.TrafficBindings) {
			metaLine(7, "URL", u)
		}
		if summary := strings.TrimSpace(f.Summary); summary != "" {
			renderText(7, summary)
		}
		if evidence := truncateUTF8Bytes(strings.TrimSpace(f.Evidence), pdfEvidenceCap); evidence != "" {
			renderText(7, evidence)
		}
		var statuses []string
		if f.Status != "" {
			statuses = append(statuses, f.Status)
		}
		if f.ReportState != "" {
			statuses = append(statuses, "report:"+f.ReportState)
		}
		if f.VerificationStatus != "" {
			statuses = append(statuses, "verify:"+f.VerificationStatus)
		}
		if f.PoELevel > 0 {
			statuses = append(statuses, fmt.Sprintf("PoE L%d", f.PoELevel))
		}
		if f.CanaryMatched {
			statuses = append(statuses, "canary:"+canaryVerdict(true))
		}
		if f.Worker != "" {
			statuses = append(statuses, "worker:"+f.Worker)
		}
		if len(statuses) > 0 {
			metaLine(7, "Status", strings.Join(statuses, " | "))
		}
		pdf.Ln(4)
	}

	return pdf.Output(w)
}
