package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Program scope import (#519): the operator pastes a bug bounty program's scope
// page on the task form, sees what every line becomes, and the task is created
// from it. The parsing lives in db/program_scope.go; this file exposes it and
// applies the result to a task.
//
// The two halves land in different places because they are enforced
// differently. Out-of-scope lines become task block rules and are handed to the
// same path as rules typed by hand, so they exist before the first worker
// starts. In-scope lines become operator-approved task scope rows after the
// task row exists, before the task is launched, so the first intent already
// sees the program's boundary.

// programScopeRequest is the body of the preview, create and update calls. A
// caller sends either one box that carries its own headings (text) or the two
// boxes (in_scope, out_scope).
type programScopeRequest struct {
	CompanyID int64  `json:"company_id"`
	Name      string `json:"name"`
	SourceURL string `json:"source_url"`
	InScope   string `json:"in_scope"`
	OutScope  string `json:"out_scope"`
	Text      string `json:"text"`
}

func (r programScopeRequest) parse() (db.ParsedProgramScope, error) {
	oneBox := strings.TrimSpace(r.Text)
	if oneBox != "" && strings.TrimSpace(r.InScope) == "" && strings.TrimSpace(r.OutScope) == "" {
		return db.ParseProgramScopeText(oneBox)
	}
	return db.ParseProgramScope(r.InScope, r.OutScope), nil
}

// textHalves returns the two lists to store with a saved program. A one-box
// request carries its lines in text, so storing the two request fields would
// save empty lists and lose the pasted text; the split keeps every line as
// typed, minus the headings.
func (r programScopeRequest) textHalves() (inText, outText string) {
	oneBox := strings.TrimSpace(r.Text)
	if oneBox != "" && strings.TrimSpace(r.InScope) == "" && strings.TrimSpace(r.OutScope) == "" {
		if in, out, found := db.SplitProgramScopeText(oneBox); found {
			return in, out
		}
	}
	return r.InScope, r.OutScope
}

// taskProgramScopeReq is the program scope of a task being created. Either a
// saved program (program_id) or the pasted text, optionally kept for next time.
type taskProgramScopeReq struct {
	ProgramID int64  `json:"program_id,omitempty"`
	Name      string `json:"name,omitempty"`
	SourceURL string `json:"source_url,omitempty"`
	InScope   string `json:"in_scope,omitempty"`
	OutScope  string `json:"out_scope,omitempty"`
	Text      string `json:"text,omitempty"`
	Save      bool   `json:"save,omitempty"`
	CompanyID int64  `json:"company_id,omitempty"`
}

// appliedProgramScope is a program scope resolved for one task: the name it is
// recorded under and the entries that become scope rows and block rules.
type appliedProgramScope struct {
	ProgramID int64
	Name      string
	Parsed    db.ParsedProgramScope
	// A program the operator asked to keep for next time. It is written only
	// after the task exists, so a task that is refused leaves no saved program
	// behind and a retry of the same request does not collide with its name.
	Save      bool
	SourceURL string
	CompanyID int64
	InText    string
	OutText   string
}

// blockRules converts the out-of-scope entries to task block rules. They join
// the rules entered by hand in one list, so a duplicate of a typed rule is
// stored once by the task's own insert path.
func (a appliedProgramScope) blockRules() []taskInterceptRuleReq {
	entries := a.Parsed.OutOfScope()
	out := make([]taskInterceptRuleReq, 0, len(entries))
	for _, e := range entries {
		note := fmt.Sprintf("program scope: %s", a.Name)
		if e.Raw != "" && e.Raw != e.Value {
			note = fmt.Sprintf("%s (%s)", note, e.Raw)
		}
		out = append(out, taskInterceptRuleReq{
			Enabled: true,
			Action:  "block",
			Kind:    e.Kind,
			Pattern: e.Value,
			Note:    note,
		})
	}
	return out
}

// resolveTaskProgramScope turns the request into a parsed program scope, or
// refuses the task. A line that cannot be read stops creation here rather than
// silently leaving the task narrower or wider than the program allows.
func (s *Server) resolveTaskProgramScope(req *taskProgramScopeReq, companyIDs []int64) (*appliedProgramScope, error) {
	if req == nil {
		return nil, nil
	}
	as := s.m.Assets()
	if as == nil {
		return nil, fmt.Errorf("asset store not enabled")
	}
	if req.ProgramID > 0 {
		ps, err := as.GetProgramScope(req.ProgramID)
		if err != nil {
			return nil, err
		}
		if ps == nil {
			return nil, fmt.Errorf("program scope #%d not found", req.ProgramID)
		}
		return &appliedProgramScope{ProgramID: ps.ID, Name: ps.Name, Parsed: db.ParsedProgramScope{Entries: ps.Entries}}, nil
	}
	parsed, err := programScopeRequest{InScope: req.InScope, OutScope: req.OutScope, Text: req.Text}.parse()
	if err != nil {
		return nil, err
	}
	if len(parsed.Issues) > 0 {
		return nil, programScopeIssueError(parsed.Issues)
	}
	if parsed.Empty() {
		return nil, nil
	}
	applied := &appliedProgramScope{Name: strings.TrimSpace(req.Name), Parsed: parsed}
	if applied.Name == "" {
		applied.Name = "Pasted program scope"
	}
	if req.Save {
		companyID := req.CompanyID
		if companyID == 0 && len(companyIDs) > 0 {
			companyID = companyIDs[0]
		}
		inText, outText := programScopeRequest{InScope: req.InScope, OutScope: req.OutScope, Text: req.Text}.textHalves()
		applied.Save = true
		applied.SourceURL = req.SourceURL
		applied.CompanyID = companyID
		applied.InText = inText
		applied.OutText = outText
	}
	return applied, nil
}

// persistTaskProgramScope writes the program the operator asked to keep. It runs
// after the task row exists: a task refused for a later reason leaves no saved
// program whose name a retry would collide with.
func (s *Server) persistTaskProgramScope(applied *appliedProgramScope) error {
	if applied == nil || !applied.Save || applied.ProgramID > 0 {
		return nil
	}
	as := s.m.Assets()
	if as == nil {
		return fmt.Errorf("asset store not enabled")
	}
	saved, err := as.CreateProgramScope(db.ProgramScopeInput{
		CompanyID:    applied.CompanyID,
		Name:         applied.Name,
		SourceURL:    applied.SourceURL,
		InScopeText:  applied.InText,
		OutScopeText: applied.OutText,
		Parsed:       applied.Parsed,
	})
	if err != nil {
		return err
	}
	applied.ProgramID = saved.ID
	applied.Save = false
	return nil
}

// programScopeIssueError names the lines that could not be read, so the form can
// show them instead of a generic refusal.
func programScopeIssueError(issues []db.ProgramScopeIssue) error {
	parts := make([]string, 0, len(issues))
	for i, issue := range issues {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(issues)-5))
			break
		}
		// The sentence comes from the issue itself, so the refusal reads exactly
		// like the line the preview shows.
		parts = append(parts, issue.Text())
	}
	return fmt.Errorf("the program scope has %d line(s) that cannot be read: %s", len(issues), strings.Join(parts, "; "))
}

// applyTaskProgramScope writes the in-scope rows as operator-approved task
// scope and records which program the task came from. It runs before the task
// is launched: a worker that starts first would otherwise test inside the
// program's excluded hosts.
func (s *Server) applyTaskProgramScope(taskID int64, applied *appliedProgramScope) error {
	as := s.m.Assets()
	if as == nil || applied == nil || taskID <= 0 {
		return nil
	}
	reason := fmt.Sprintf("program scope: %s", applied.Name)
	for _, entry := range applied.Parsed.InScope() {
		if _, err := as.AddOperatorScope(taskID, entry.Kind, entry.Value, reason); err != nil {
			return fmt.Errorf("program scope line %d (%s %s) not applied: %w", entry.Line, entry.Kind, entry.Value, err)
		}
	}
	if err := as.RecordTaskProgramScope(taskID, applied.ProgramID, applied.Name,
		len(applied.Parsed.InScope()), len(applied.Parsed.OutOfScope())); err != nil {
		return fmt.Errorf("record program scope %q: %w", applied.Name, err)
	}
	return nil
}

// abortTaskAfterProgramScope removes a task whose program scope could not be
// applied. It is not launched, so nothing has run: deleting it is what keeps a
// half-scoped task out of the operator's list.
func (s *Server) abortTaskAfterProgramScope(taskID string, cause error) {
	log.Printf("[task] #%s removed: program scope failed: %v", taskID, cause)
	if _, err := s.m.DeleteTask(taskID, DeleteTaskOptions{}); err != nil {
		log.Printf("[task] #%s could not be removed after a failed program scope: %v", taskID, err)
	}
}

// programScopePreview parses pasted text without writing anything. The form
// calls it while the operator types, so the preview and the task that is
// finally created are read by the same parser.
func (s *Server) programScopePreview(w http.ResponseWriter, r *http.Request) {
	var req programScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	parsed, err := req.parse()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"entries":         parsed.Entries,
		"issues":          parsed.Issues,
		"warnings":        parsed.Warnings,
		"in_scope_count":  len(parsed.InScope()),
		"out_scope_count": len(parsed.OutOfScope()),
	})
}

func (s *Server) programScopeList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	companyID, _ := strconv.ParseInt(r.URL.Query().Get("company"), 10, 64)
	programs, err := pg.Assets().ListProgramScopes(companyID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"programs": programs})
}

func (s *Server) programScopeCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req programScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	parsed, err := req.parse()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	inText, outText := req.textHalves()
	saved, err := pg.Assets().CreateProgramScope(db.ProgramScopeInput{
		CompanyID:    req.CompanyID,
		Name:         req.Name,
		SourceURL:    req.SourceURL,
		InScopeText:  inText,
		OutScopeText: outText,
		Parsed:       parsed,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, saved)
}

func (s *Server) programScopeGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad program id")
		return
	}
	ps, err := pg.Assets().GetProgramScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ps == nil {
		writeErr(w, 404, "program scope not found")
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) programScopeUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad program id")
		return
	}
	var req programScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	parsed, err := req.parse()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	inText, outText := req.textHalves()
	saved, err := pg.Assets().UpdateProgramScope(id, db.ProgramScopeInput{
		CompanyID:    req.CompanyID,
		Name:         req.Name,
		SourceURL:    req.SourceURL,
		InScopeText:  inText,
		OutScopeText: outText,
		Parsed:       parsed,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, saved)
}

func (s *Server) programScopeDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad program id")
		return
	}
	deleted, err := pg.Assets().DeleteProgramScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}
