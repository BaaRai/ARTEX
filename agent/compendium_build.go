package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/compendium"
	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxBuildPages     = 500
	maxBuildPageBytes = 512 << 10 // 512 KB per page body
	maxBuildTotal     = 24 << 20  // 24 MB total
	buildIDMaxLen     = 64
)

var (
	buildSlugRe  = regexp.MustCompile(`[^a-z0-9]+`)
	buildValIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	buildRelOKRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*\.md$`)
)

// compendiumBuild lets a worker turn material it has gathered into a Compendium
// corpus the agent can later search (docs_query/docs_read). The corpus is ALWAYS
// scoped to the current task's customer: it is customer-tier, owned by that
// company, auto-assigned to it, and cannot be made available to other customers.
func (t *ToolSet) compendiumBuild() actool.CoreTool {
	return writeTool("compendium_build",
		"Build (or replace) a Compendium corpus from material you have gathered, so you and later tasks can search it with docs_query/docs_read. It is ALWAYS scoped to the current customer: customer-tier, owned by this task's company, visible only to that company's tasks, and never available to others. Write titled pages — each page's title becomes the searchable heading; add synonyms (short forms/acronyms you would actually type) mapped to page paths, and link related pages with relative markdown links. Keep pages small and specific. Params: label (corpus name), blurb (what it covers, concrete — the model reads it to decide whether to search), optional tag, pages[{path like \"recon/sqli.md\", title, body (markdown)}], optional synonyms {alias: page-path}. Returns the corpus id and page count.",
		obj(map[string]any{
			"label": str("human name for the corpus, e.g. \"Acme recon notes\""),
			"blurb": str("concrete description of what the corpus covers; the model reads it to decide whether to search this source"),
			"tag":   str("optional short badge, e.g. RECON"),
			"id":    str("optional corpus id; one is derived from the label if omitted (it is always namespaced to the customer)"),
			"pages": map[string]any{
				"type":        "array",
				"description": "the corpus pages; at least one",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":  str("page path relative to the corpus root, ending in .md, e.g. \"access-control/idor.md\""),
						"title": str("the page's H1 title — the words you would search for"),
						"body":  str("the page body in markdown (do not repeat the H1; it is added from title)"),
					},
					"required": []string{"path", "title", "body"},
				},
			},
			"synonyms": map[string]any{
				"type":                 "object",
				"description":          "optional map of alias (acronym/short form) to a page path, e.g. {\"idor\":\"access-control/idor.md\"}",
				"additionalProperties": map[string]any{"type": "string"},
			},
		}, "label", "blurb", "pages"),
		t.compendiumBuildRun)
}

func (t *ToolSet) compendiumBuildRun(_ context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Blurb string `json:"blurb"`
		Tag   string `json:"tag"`
		Pages []struct {
			Path  string `json:"path"`
			Title string `json:"title"`
			Body  string `json:"body"`
		} `json:"pages"`
		Synonyms map[string]string `json:"synonyms"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	a.Label = strings.TrimSpace(a.Label)
	a.Blurb = strings.TrimSpace(a.Blurb)
	if a.Label == "" || a.Blurb == "" {
		return actool.Errorf("label and blurb are required"), nil
	}
	if len(a.Pages) == 0 {
		return actool.Errorf("at least one page is required"), nil
	}
	if len(a.Pages) > maxBuildPages {
		return actool.Errorf(fmt.Sprintf("too many pages (max %d)", maxBuildPages)), nil
	}

	// Resolve the current customer. The corpus is locked to exactly one company.
	if t.cs == nil {
		return actool.Errorf("compendium_build needs a task context with a customer; this agent is not running inside a company-scoped task"), nil
	}
	companies, err := t.cs.TaskCompanies(t.taskID)
	if err != nil {
		return actool.Errorf("could not resolve the task's customer: " + err.Error()), nil
	}
	if len(companies) == 0 {
		return actool.Errorf("this task is not scoped to a customer (no company in task scope); a Compendium an agent builds must belong to one customer"), nil
	}
	if len(companies) > 1 {
		return actool.Errorf("this task spans multiple customers; an agent-built Compendium must belong to exactly one"), nil
	}
	companyID := companies[0]

	// Namespace the id to the customer so it cannot collide with or overwrite
	// another customer's or a base corpus.
	slug := buildSlug(a.ID)
	if slug == "" {
		slug = buildSlug(a.Label)
	}
	if slug == "" {
		slug = "notes"
	}
	id := fmt.Sprintf("cust%d-%s", companyID, slug)
	if len(id) > buildIDMaxLen {
		id = id[:buildIDMaxLen]
	}
	if !buildValIDRe.MatchString(id) {
		return actool.Errorf("could not derive a valid corpus id from the label"), nil
	}

	// Validate pages.
	seen := map[string]bool{}
	var total int64
	for i := range a.Pages {
		p := &a.Pages[i]
		p.Path = strings.ToLower(strings.TrimSpace(p.Path))
		p.Title = strings.TrimSpace(p.Title)
		if p.Path == "" || p.Title == "" {
			return actool.Errorf("every page needs a path and a title"), nil
		}
		if !buildRelOKRe.MatchString(p.Path) || strings.Contains(p.Path, "..") {
			return actool.Errorf("illegal page path (use a relative path ending in .md, e.g. access-control/idor.md): " + p.Path), nil
		}
		if seen[p.Path] {
			return actool.Errorf("duplicate page path: " + p.Path), nil
		}
		seen[p.Path] = true
		if len(p.Body) > maxBuildPageBytes {
			return actool.Errorf("page too large: " + p.Path), nil
		}
		total += int64(len(p.Body))
		if total > maxBuildTotal {
			return actool.Errorf("corpus too large in total"), nil
		}
	}

	// Validated synonyms: keep only aliases pointing at a real page path.
	syn := map[string]string{}
	for alias, target := range a.Synonyms {
		al := strings.ToLower(strings.TrimSpace(alias))
		tg := strings.ToLower(strings.TrimSpace(target))
		if al != "" && seen[tg] {
			syn[al] = tg
		}
	}

	dir, err := config.CompendiumDir()
	if err != nil {
		return actool.Errorf("compendium dir: " + err.Error()), nil
	}
	target := filepath.Join(dir, id)

	// If a corpus with this id already exists, only its owning company may replace
	// it. (Namespacing by company id makes a cross-owner collision unlikely, but
	// enforce it anyway.)
	if owners, err := t.cs.CompendiumOwners(); err == nil {
		if owner, ok := owners[id]; ok && owner != companyID {
			return actool.Errorf("a corpus with this id already belongs to another customer"), nil
		}
	}

	// Write to a temp dir, then swap in.
	_ = os.MkdirAll(dir, 0o755)
	tmp, err := os.MkdirTemp(dir, ".build-*")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer os.RemoveAll(tmp)

	manifest := compendium.Manifest{
		ID:       id,
		Label:    a.Label,
		Tag:      strings.TrimSpace(a.Tag),
		Scope:    compendium.ScopeCustomer,
		Blurb:    a.Blurb,
		Synonyms: syn,
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(tmp, "corpus.json"), mb, 0o644); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for i := range a.Pages {
		p := &a.Pages[i]
		dst := filepath.Join(tmp, filepath.FromSlash(p.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		body := p.Body
		// Guarantee a single H1 from the title (the searchable heading).
		if !strings.HasPrefix(strings.TrimSpace(body), "# ") {
			body = "# " + p.Title + "\n\n" + body
		}
		if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}

	if err := os.RemoveAll(target); err != nil {
		return actool.Errorf("replace failed: " + err.Error()), nil
	}
	if err := os.Rename(tmp, target); err != nil {
		return actool.Errorf("install failed: " + err.Error()), nil
	}

	// Record ownership and assign it to this customer. Clearing any stale global
	// flag keeps an owned corpus from leaking to other customers.
	_ = t.cs.SetCompendiumGlobal(id, false)
	if err := t.cs.SetCompendiumOwner(id, companyID); err != nil {
		return actool.Errorf("saved files but failed to record ownership: " + err.Error()), nil
	}
	if err := t.cs.AssignCompendiumToCompany(companyID, id); err != nil {
		return actool.Errorf("saved files but failed to assign to the customer: " + err.Error()), nil
	}

	// Reload the shared corpus so docs_query sees it immediately, and report stats.
	pageCount := len(a.Pages)
	if c, err := compendium.Shared(dir); err == nil {
		if hdrs, ok := c.PageHeaders(id); ok {
			pageCount = len(hdrs)
		}
	}
	return jsonResult(map[string]any{
		"id":         id,
		"company_id": companyID,
		"pages":      pageCount,
		"scope":      "customer (locked to this customer)",
		"next":       "search it with docs_query; it is available only to this customer's tasks",
	})
}

func buildSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = buildSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	return s
}
