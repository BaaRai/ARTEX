package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Onda 14, item #10 do backlog declarado ("entregável assimétrico"): o cliente
// pedia UM endpoint com o pacote, e até aqui eram seis rotas distintas para
// juntar à mão. O manifesto não re-implementa export nenhum — ele descreve o
// que existe e aponta as rotas que geram cada artefato, então um formato novo
// aparece no pacote quando alguém registra a rota dele.

func TestTaskPackageManifest(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("pacote do cliente", "entregar o relatório ao cliente", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	scoredID, err := m.pg.AddFinding(taskID, 0, "sqli", "SQLi no login", "high", "o campo username é injetável", "POST /login user=admin'-- SECRET", "w1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(taskID, 0, "info-leak", "banner exposto", "low", "versão do servidor no header", "Server: nginx/1.24", "w1", nil); err != nil {
		t.Fatal(err)
	}
	ctxScore, cancelScore := context.WithCancel(context.Background())
	defer cancelScore()
	if _, err := m.pg.SetFindingCVSS(ctxScore, scoredID, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", true); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := get("/api/tasks/" + task.ID + "/package")
	if rec.Code != http.StatusOK {
		t.Fatalf("package status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pkg struct {
		Task struct {
			ID          json.Number `json:"id"`
			Description string      `json:"description"`
		} `json:"task"`
		Summary struct {
			FindingsTotal int            `json:"findings_total"`
			BySeverity    map[string]int `json:"by_severity"`
			Cvss          struct {
				Scored   int     `json:"scored"`
				Unscored int     `json:"unscored"`
				Max      float64 `json:"max"`
			} `json:"cvss"`
		} `json:"summary"`
		Artifacts []struct {
			Kind        string `json:"kind"`
			ContentType string `json:"content_type"`
			URL         string `json:"url"`
		} `json:"artifacts"`
		GeneratedAt string `json:"generated_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pkg); err != nil {
		t.Fatalf("decode package: %v\n%s", err, rec.Body.String())
	}

	if pkg.Task.ID.String() != task.ID || pkg.Task.Description != "pacote do cliente" {
		t.Errorf("task block = %+v, want id=%s description intact", pkg.Task, task.ID)
	}
	if pkg.Summary.FindingsTotal != 2 {
		t.Errorf("findings_total = %d, want 2 (a task tem exatamente dois findings)", pkg.Summary.FindingsTotal)
	}
	if pkg.Summary.BySeverity["high"] != 1 || pkg.Summary.BySeverity["low"] != 1 {
		t.Errorf("by_severity = %v, want high=1 low=1", pkg.Summary.BySeverity)
	}
	if pkg.Summary.Cvss.Scored != 1 || pkg.Summary.Cvss.Unscored != 1 {
		t.Errorf("cvss scored/unscored = %d/%d, want 1/1", pkg.Summary.Cvss.Scored, pkg.Summary.Cvss.Unscored)
	}
	if pkg.Summary.Cvss.Max < 7.4 || pkg.Summary.Cvss.Max > 7.6 {
		t.Errorf("cvss.max = %v, want 7.5", pkg.Summary.Cvss.Max)
	}

	kinds := map[string]string{}
	for _, a := range pkg.Artifacts {
		if a.URL == "" || a.Kind == "" {
			t.Errorf("artifact sem kind/url: %+v", a)
			continue
		}
		kinds[a.Kind] = a.URL
	}
	for _, want := range []string{"markdown_report", "findings_csv", "findings_sarif", "findings_html", "findings_pdf"} {
		url, ok := kinds[want]
		if !ok {
			t.Errorf("artefato %q ausente do manifesto: %v", want, kinds)
			continue
		}
		if len(url) < 8 || url[0] != '/' {
			t.Errorf("artefato %q com url relativa malformada: %q", want, url)
		}
	}
	// Every artifact URL must be scoped to THIS task — a client that clicks all
	// of them has to land on the same deliverable, not on the global page.
	if u := kinds["markdown_report"]; u != "/api/report?task="+task.ID {
		t.Errorf("markdown_report url = %q, want /api/report?task=%s", u, task.ID)
	}
	if u := kinds["findings_csv"]; !strings.Contains(u, "task_id="+task.ID) {
		t.Errorf("findings_csv url não filtra pela task: %q", u)
	}
	if pkg.GeneratedAt == "" {
		t.Error("generated_at vazio")
	}

	if rec := get("/api/tasks/999999/package"); rec.Code != http.StatusNotFound {
		t.Errorf("task inexistente: status=%d, want 404", rec.Code)
	}
	if rec := get("/api/tasks/abc/package"); rec.Code != http.StatusBadRequest {
		t.Errorf("id inválido: status=%d, want 400", rec.Code)
	}
}
