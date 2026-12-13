package server

import (
	"database/sql"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// GET /api/tasks/{id}/package — o "pacote do cliente" numa chamada só (onda 14,
// item #10 do backlog declarado: "entregável assimétrico"). Antes eram seis rotas
// para juntar à mão; aqui o manifesto diz o que a task tem e aponta as rotas que
// já geram cada artefato.
//
// Nada aqui re-implementa export: o manifesto descreve superfície existente, então
// um formato novo entra no pacote quando alguém registrar a rota dele (e o teste
// abaixo falha se um artefato sumir). O resumo é medido da mesma consulta que o
// export usa, para o número do pacote e o conteúdo do arquivo não poderem divergir.
type packageArtifact struct {
	Kind        string `json:"kind"`
	ContentType string `json:"content_type"`
	URL         string `json:"url"`
}

type taskPackage struct {
	Task struct {
		ID          int64  `json:"id"`
		Description string `json:"description"`
		Goal        string `json:"goal"`
		Status      string `json:"status"`
		Paused      bool   `json:"paused"`
	} `json:"task"`
	Summary struct {
		FindingsTotal int            `json:"findings_total"`
		BySeverity    map[string]int `json:"by_severity"`
		Cvss          struct {
			Scored   int     `json:"scored"`
			Unscored int     `json:"unscored"`
			Max      float64 `json:"max"`
		} `json:"cvss"`
		AssetsByType map[string]int `json:"assets_by_type"`
	} `json:"summary"`
	Artifacts   []packageArtifact `json:"artifacts"`
	GeneratedAt time.Time         `json:"generated_at"`
}

func (s *Server) taskPackage(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}

	var pkg taskPackage
	err = s.m.pg.QueryRowContext(r.Context(),
		`SELECT coalesce(description,''), coalesce(goal,''), coalesce(status,''), coalesce(paused,false) FROM tasks WHERE id=$1`,
		id).Scan(&pkg.Task.Description, &pkg.Task.Goal, &pkg.Task.Status, &pkg.Task.Paused)
	if err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, 404, "task not found")
			return
		}
		slog.Error("[package] task lookup failed", "task_id", id, "err", err)
		writeErr(w, 500, "package unavailable: could not read the task, retry")
		return
	}
	pkg.Task.ID = id

	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(id, 10)}, nil)
	if err != nil {
		slog.Error("[package] findings query failed", "task_id", id, "err", err)
		writeErr(w, 500, "package unavailable: could not load findings, retry")
		return
	}
	pkg.Summary.FindingsTotal = len(findings)
	pkg.Summary.BySeverity = map[string]int{}
	for _, f := range findings {
		sev := f.Severity
		if sev == "" {
			sev = "unset"
		}
		pkg.Summary.BySeverity[sev]++
		if f.CvssScore != nil {
			pkg.Summary.Cvss.Scored++
			if *f.CvssScore > pkg.Summary.Cvss.Max {
				pkg.Summary.Cvss.Max = *f.CvssScore
			}
		} else {
			pkg.Summary.Cvss.Unscored++
		}
	}

	// Counts come from the asset store the report already uses; a failure here is
	// not fatal to the package (the deliverable is the findings + artifacts), so it
	// degrades to an empty map with the reason in the log.
	if counts, cerr := s.m.Assets().CountsByTypeForTask(id); cerr == nil {
		pkg.Summary.AssetsByType = counts
	} else {
		slog.Warn("[package] asset counts failed", "task_id", id, "err", cerr)
		pkg.Summary.AssetsByType = map[string]int{}
	}
	pkg.Summary.BySeverity = nonNil(pkg.Summary.BySeverity)

	tid := strconv.FormatInt(id, 10)
	exp := func(format string) string {
		return "/api/exploration/findings/export?scope=filtered&task_id=" + tid + "&format=" + format
	}
	pkg.Artifacts = []packageArtifact{
		{Kind: "markdown_report", ContentType: "text/markdown", URL: "/api/report?task=" + tid},
		{Kind: "findings_markdown", ContentType: "text/markdown", URL: exp("md-single")},
		{Kind: "findings_evidence_zip", ContentType: "application/zip", URL: exp("md-zip")},
		{Kind: "findings_csv", ContentType: "text/csv", URL: exp("csv")},
		{Kind: "findings_json", ContentType: "application/json", URL: exp("json")},
		{Kind: "findings_sarif", ContentType: "application/sarif+json", URL: exp("sarif")},
		{Kind: "findings_html", ContentType: "text/html", URL: exp("html")},
		{Kind: "findings_pdf", ContentType: "application/pdf", URL: exp("pdf")},
		{Kind: "assessment", ContentType: "application/json", URL: "/api/tasks/" + tid + "/assessment"},
		{Kind: "cost_ledger", ContentType: "application/json", URL: "/api/tasks/" + tid + "/cost-ledger"},
		{Kind: "coverage", ContentType: "application/json", URL: "/api/tasks/" + tid + "/coverage"},
	}
	pkg.GeneratedAt = time.Now()

	writeJSON(w, 200, pkg)
}

func nonNil(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	return m
}
