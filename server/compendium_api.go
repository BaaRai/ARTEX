package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/compendium"
	"github.com/Autumn-27/artex/config"
)

// sourceView is a Compendium source as the UI shows it: its manifest plus the
// post-import stats, and (on a company endpoint) whether it is enabled.
type sourceView struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Tag            string `json:"tag"`
	Blurb          string `json:"blurb"`
	Scope          string `json:"scope"`
	Enabled        bool   `json:"enabled"`
	AvailableToAll bool   `json:"available_to_all"`
	// OwnerCompanyID is non-zero for an agent-built corpus: the customer it is
	// locked to. Such a corpus cannot be made global or assigned elsewhere.
	OwnerCompanyID int64             `json:"owner_company_id,omitempty"`
	Stats          *compendium.Stats `json:"stats,omitempty"`
}

// loadCompendiumWithStats loads the corpus and a stats-by-source index.
func loadCompendiumWithStats() (*compendium.Corpus, map[string]compendium.Stats, error) {
	dir, err := config.CompendiumDir()
	if err != nil {
		dir = ""
	}
	c, stats, err := compendium.LoadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]compendium.Stats, len(stats))
	for _, st := range stats {
		byID[st.Source] = st
	}
	return c, byID, nil
}

func sourceViews(c *compendium.Corpus, stats map[string]compendium.Stats, enabled, global map[string]bool, owners map[string]int64) []sourceView {
	out := []sourceView{}
	for _, m := range c.SourceList() {
		v := sourceView{ID: m.ID, Label: m.Label, Tag: m.Tag, Blurb: m.Blurb, Scope: m.Scope}
		v.AvailableToAll = global[m.ID]
		v.OwnerCompanyID = owners[m.ID]
		// Base-tier sources are always available; a customer-tier one is enabled for
		// a company when assigned, or whenever it is marked available to all. On the
		// global listing (enabled is nil) only the available-to-all flag applies.
		switch {
		case m.Scope == compendium.ScopeBase:
			v.Enabled = true
		case global[m.ID]:
			v.Enabled = true
		case enabled != nil:
			v.Enabled = enabled[m.ID]
		}
		if st, ok := stats[m.ID]; ok {
			s := st
			v.Stats = &s
		}
		out = append(out, v)
	}
	return out
}

// fsCompendiumSources lists every loaded corpus with its stats (global view).
// GET /api/compendium/sources
func (s *Server) fsCompendiumSources(w http.ResponseWriter, _ *http.Request) {
	c, stats, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	global, err := s.companyStore().CompendiumGlobal()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	owners, err := s.companyStore().CompendiumOwners()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sources": sourceViews(c, stats, nil, global, owners)})
}

// setCompendiumGlobal marks a customer-tier corpus available to every customer,
// or clears that. PUT /api/compendium/sources/{id}/global   body: {"enabled":bool}
func (s *Server) setCompendiumGlobal(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	c, _, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !c.CustomerSourceIDs()[id] {
		writeErr(w, 400, "not a customer-tier compendium source (base corpora are already available to all): "+id)
		return
	}
	// An agent-built corpus is locked to its customer and cannot be widened.
	if owners, err := s.companyStore().CompendiumOwners(); err == nil {
		if _, owned := owners[id]; owned {
			writeErr(w, 400, "this corpus was built by an agent and is locked to one customer; it cannot be made available to all")
			return
		}
	}
	if err := s.companyStore().SetCompendiumGlobal(id, body.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "available_to_all": body.Enabled})
}

// fsCompendiumPages lists one source's page headers (no bodies).
// GET /api/compendium/sources/{id}/pages
func (s *Server) fsCompendiumPages(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	c, _, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pages, ok := c.PageHeaders(id)
	if !ok {
		writeErr(w, 404, "unknown compendium source "+id)
		return
	}
	writeJSON(w, 200, map[string]any{"source": id, "pages": pages})
}

// fsCompendiumPage returns one page body (for preview in the UI).
// GET /api/compendium/page?id=<page id>
func (s *Server) fsCompendiumPage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, 400, "id is required")
		return
	}
	c, _, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	view, ok := c.Read(id)
	if !ok {
		writeErr(w, 404, "no compendium page with id or alias "+id)
		return
	}
	writeJSON(w, 200, view)
}

// getCompanyCompendium returns the sources visible to a company: all base-tier
// corpora plus each customer-tier corpus with its enabled flag for this company.
// GET /api/companies/{id}/compendium
func (s *Server) getCompanyCompendium(w http.ResponseWriter, r *http.Request) {
	companyID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	c, stats, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	enabled, err := s.companyStore().CompendiumEnabled(companyID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	global, err := s.companyStore().CompendiumGlobal()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	owners, err := s.companyStore().CompendiumOwners()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	views := sourceViews(c, stats, enabled, global, owners)
	base := []sourceView{}
	customer := []sourceView{}
	for _, v := range views {
		if v.Scope == compendium.ScopeBase {
			base = append(base, v)
			continue
		}
		// An agent-built corpus is only ever offered to the customer it belongs to.
		if owner := owners[v.ID]; owner != 0 && owner != companyID {
			continue
		}
		customer = append(customer, v)
	}
	writeJSON(w, 200, map[string]any{"company_id": companyID, "base": base, "customer": customer})
}

// setCompanyCompendium replaces a company's enabled customer-tier sources.
// PUT /api/companies/{id}/compendium   body: {"enabled": ["source-id", ...]}
func (s *Server) setCompanyCompendium(w http.ResponseWriter, r *http.Request) {
	companyID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	var body struct {
		Enabled []string `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	c, _, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	customer := c.CustomerSourceIDs()
	owners, err := s.companyStore().CompendiumOwners()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Only customer-tier ids can be assigned; reject an unknown/base id so a typo
	// surfaces instead of silently doing nothing.
	valid := make([]string, 0, len(body.Enabled))
	for _, raw := range body.Enabled {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if !customer[id] {
			writeErr(w, 400, "not a customer-tier compendium source: "+id)
			return
		}
		// An agent-built corpus is locked to its owning customer.
		if owner := owners[id]; owner != 0 && owner != companyID {
			writeErr(w, 400, "corpus "+id+" is locked to another customer and cannot be assigned here")
			return
		}
		valid = append(valid, id)
	}
	if err := s.companyStore().SetCompendium(companyID, valid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "company_id": companyID, "enabled": valid})
}

// fsCompendiumImport installs a customer-tier corpus from an uploaded .zip. The
// archive must contain a corpus.json (its "id" names the corpus); every file
// under that corpus.json's directory is extracted into <CompendiumDir>/<id>/.
// POST /api/compendium/import   (multipart: file=<zip>, optional ?overwrite=true)
func (s *Server) fsCompendiumImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSkillZipBytes)
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing upload file (form field file) or size limit exceeded")
		return
	}
	defer file.Close()
	buf, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	zr, err := newSkillZipReader(buf)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	entriesAll := skillZipEntries(zr)
	if err := checkSkillZipMethods(entriesAll); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// Shallowest corpus.json is the corpus root inside the zip.
	var manifest *skillZipEntry
	for i := range entriesAll {
		e := &entriesAll[i]
		if path.Base(e.name) != "corpus.json" {
			continue
		}
		if manifest == nil || strings.Count(e.name, "/") < strings.Count(manifest.name, "/") {
			manifest = e
		}
	}
	if manifest == nil {
		writeErr(w, 400, "corpus.json not found in the archive")
		return
	}
	root := path.Dir(manifest.name)
	prefix := ""
	if root != "." {
		prefix = root + "/"
	}

	mb, err := readZipEntry(manifest.f)
	if err != nil {
		writeErr(w, 400, "failed to read corpus.json: "+err.Error())
		return
	}
	var man struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(mb, &man); err != nil {
		writeErr(w, 400, "corpus.json is not valid JSON: "+err.Error())
		return
	}
	id := strings.ToLower(strings.TrimSpace(man.ID))
	if id == "" && prefix != "" {
		id = strings.ToLower(path.Base(strings.TrimSuffix(prefix, "/")))
	}
	if !validSkillName(id) {
		writeErr(w, 400, "invalid corpus id (the id field of corpus.json): "+id+
			" (max 64 chars, starts with a letter, only lowercase letters/digits/hyphens, no spaces, dots or path separators)")
		return
	}

	dir, err := config.CompendiumDir()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	target := filepath.Join(dir, id)
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if _, statErr := os.Stat(target); statErr == nil && !overwrite {
		writeErr(w, 409, "corpus already exists: "+id+" (retry with overwrite to replace it)")
		return
	}

	_ = os.MkdirAll(dir, 0o755)
	tmp, err := os.MkdirTemp(dir, ".import-*")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(tmp)

	var total int64
	count := 0
	for _, e := range entriesAll {
		if prefix != "" && !strings.HasPrefix(e.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(e.name, prefix)
		if rel == "" {
			continue
		}
		clean, msg := skillRelPath(rel)
		if msg != "" {
			writeErr(w, 400, "archive contains an illegal path "+e.name+": "+msg)
			return
		}
		if count++; count > maxSkillEntries {
			writeErr(w, 400, "too many files in the archive")
			return
		}
		if e.f.UncompressedSize64 > maxSkillFileBytes {
			writeErr(w, 400, "file too large: "+rel)
			return
		}
		dst := filepath.Join(tmp, clean)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		rc, err := e.f.Open()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			writeErr(w, 500, err.Error())
			return
		}
		n, err := io.Copy(out, io.LimitReader(rc, maxSkillFileBytes+1))
		out.Close()
		rc.Close()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		total += n
		if total > maxSkillTotalBytes {
			writeErr(w, 400, "archive too large after extraction")
			return
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "corpus.json")); err != nil {
		writeErr(w, 400, "corpus.json missing after extraction")
		return
	}

	if overwrite {
		_ = os.RemoveAll(target)
	}
	if err := os.Rename(tmp, target); err != nil {
		writeErr(w, 500, "install failed: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "files": count})
}

// fsCompendiumDelete removes an imported (customer-tier) corpus from disk and
// drops any per-company assignments of it. Base-tier corpora are embedded and
// cannot be deleted.
// DELETE /api/compendium/sources/{id}
func (s *Server) fsCompendiumDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !validSkillName(id) {
		writeErr(w, 400, "invalid corpus id")
		return
	}
	c, _, err := loadCompendiumWithStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !c.CustomerSourceIDs()[id] {
		writeErr(w, 400, "not an imported customer corpus (base corpora are built in and cannot be deleted): "+id)
		return
	}
	dir, err := config.CompendiumDir()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	target := filepath.Join(dir, id)
	// Confinement: target must sit directly under the compendium dir.
	if filepath.Dir(target) != filepath.Clean(dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := os.RemoveAll(target); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.companyStore().DeleteCompendiumSource(id); err != nil {
		// The folder is gone; a stale assignment row is harmless but note it.
		writeJSON(w, 200, map[string]any{"deleted": id, "assignments_cleared": false})
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id, "assignments_cleared": true})
}
