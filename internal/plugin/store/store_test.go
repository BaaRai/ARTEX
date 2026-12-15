package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "plugin.sqlite"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestProjectLifecycle(t *testing.T) {
	s := open(t)
	if _, err := s.ActiveProject(); !errors.Is(err, ErrNoProject) {
		t.Fatalf("want ErrNoProject, got %v", err)
	}
	p, err := s.CreateProject("Acme SRC", "public_src", "note")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetActiveProject(p.ID); err != nil {
		t.Fatal(err)
	}
	ap, err := s.ActiveProject()
	if err != nil || ap.ID != p.ID || ap.Name != "Acme SRC" {
		t.Fatalf("ActiveProject = %+v, %v", ap, err)
	}
	projects, err := s.ListProjects()
	if err != nil || len(projects) != 1 {
		t.Fatalf("ListProjects = %v, %v", projects, err)
	}
	if err := s.UpdateProject(p.ID, "exclusive_src", "changed"); err != nil {
		t.Fatal(err)
	}
	np, _ := s.GetProject(p.ID)
	if np.ProgramType != "exclusive_src" || np.Notes != "changed" {
		t.Fatalf("update lost: %+v", np)
	}
}

func TestScopeRulesAndAssets(t *testing.T) {
	s := open(t)
	p, err := s.CreateProject("P", "", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.AddScopeRule(p.ID, "allow_domain", "example.com", "program")
	if err != nil {
		t.Fatal(err)
	}
	// idempotent on type+pattern
	if _, err := s.AddScopeRule(p.ID, "allow_domain", "example.com", "program v2"); err != nil {
		t.Fatal(err)
	}
	rules, err := s.ListScopeRules(p.ID)
	if err != nil || len(rules) != 1 || rules[0].Reason != "program v2" {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
	if n, err := s.RemoveScopeRule(p.ID, r.ID, "", ""); err != nil || n != 1 {
		t.Fatalf("remove = %d, %v", n, err)
	}

	if _, err := s.UpsertAsset(p.ID, "domain", "api.example.com", "traffic", "[]"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertAsset(p.ID, "domain", "api.example.com", "traffic", "[]"); err != nil {
		t.Fatal(err)
	}
	assets, err := s.ListAssets(p.ID, "")
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v, %v", assets, err)
	}
	if err := s.SetAssetStatus(assets[0].ID, "tested"); err != nil {
		t.Fatal(err)
	}
	filtered, _ := s.ListAssets(p.ID, "tested")
	if len(filtered) != 1 {
		t.Fatalf("status filter failed: %+v", filtered)
	}
}

func TestFindingAndBindings(t *testing.T) {
	s := open(t)
	p, err := s.CreateProject("P", "", "")
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.CreateFinding(Finding{ProjectID: p.ID, Title: "IDOR", TargetURL: "https://x.test/api"})
	if err != nil {
		t.Fatal(err)
	}
	f.Title = "IDOR v2"
	f.VerifiedByHuman = true
	if err := s.UpdateFinding(f); err != nil {
		t.Fatal(err)
	}
	nf, err := s.GetFinding(f.ID)
	if err != nil || nf.Title != "IDOR v2" || !nf.VerifiedByHuman {
		t.Fatalf("GetFinding = %+v, %v", nf, err)
	}
	if _, err := s.BindTraffic(f.ID, "ex1", "proof", "quote"); err != nil {
		t.Fatal(err)
	}
	// same binding updates instead of duplicating
	if _, err := s.BindTraffic(f.ID, "ex1", "proof", "quote v2"); err != nil {
		t.Fatal(err)
	}
	binds, err := s.ListBindings(f.ID)
	if err != nil || len(binds) != 1 || binds[0].VerbatimQuote != "quote v2" {
		t.Fatalf("bindings = %+v, %v", binds, err)
	}
}
