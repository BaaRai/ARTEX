package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/qai"
)

// QUARTEX HTTP API. These handlers are deliberately thin: all vendor logic
// lives in qai/, all persistence in db/quartex.go. Authentication, CORS and
// request-size limits are applied by the common /api middleware in Handler().

func (s *Server) initQAI() {
	s.qai = qai.NewEngine(s.m.pg)
	if err := s.qai.Reload(context.Background()); err != nil {
		log.Printf("[qai] startup config: %v", err)
	}
}

func (s *Server) reloadQAI() {
	if s.qai == nil {
		return
	}
	if err := s.qai.Reload(context.Background()); err != nil {
		log.Printf("[qai] reload config: %v", err)
	}
}

func (s *Server) qaiEngine(w http.ResponseWriter) *qai.Engine {
	if s.qai == nil {
		writeErr(w, 503, "QUARTEX Quantum AI engine is not available")
		return nil
	}
	return s.qai
}

func (s *Server) pgQAIListVendors(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"vendors": qai.Vendors(), "tools": qai.ToolMetas()})
}

func (s *Server) pgQAIListProviders(w http.ResponseWriter, _ *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"providers": e.Providers()})
}

func (s *Server) pgQAISaveProvider(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		qai.ProviderConfig
		APIKey       string `json:"api_key"`
		ClearAPIKey  bool   `json:"clear_api_key"`
		TimeoutValue int    `json:"timeout_seconds"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := body.ProviderConfig
	id, err := qai.ValidateVendorID(string(p.Vendor))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p.Vendor = id
	p.APIKey = strings.TrimSpace(body.APIKey)
	p.ClearAPIKey = body.ClearAPIKey
	if body.ClearAPIKey {
		p.APIKey = ""
	}
	p.Name = strings.TrimSpace(p.Name)
	p.BaseURL = strings.TrimSpace(p.BaseURL)
	if p.BaseURL == "" {
		if v, ok := qai.VendorByID(id); ok {
			p.BaseURL = v.BaseURL
		}
	}
	if p.Options == nil {
		p.Options = map[string]string{}
	}
	if body.TimeoutValue > 0 {
		p.Timeout = time.Duration(body.TimeoutValue) * time.Second
	}
	if err := p.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	savedID, err := pg.SaveQAIProvider(&p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.reloadQAI()
	writeJSON(w, 200, map[string]any{"id": savedID})
}

func (s *Server) pgQAIDeleteProvider(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid provider id")
		return
	}
	if err := pg.DeleteQAIProvider(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.reloadQAI()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgQAIActivateProvider(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.SetActiveQAIProvider(body.ID); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	s.reloadQAI()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgQAITestProvider(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid provider id")
		return
	}
	p, err := pg.GetQAIProvider(id)
	if err != nil || p == nil {
		writeErr(w, 404, "QAI provider not found")
		return
	}
	client, err := qai.NewClient(*p)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := client.Probe(ctx); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "vendor": string(p.Vendor), "base_url": p.BaseURL})
}

func (s *Server) pgQAIStatus(w http.ResponseWriter, _ *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	providers := e.Providers()
	active, hasActive := e.Active()
	writeJSON(w, 200, map[string]any{
		"enabled":       len(providers) > 0,
		"providers":     len(providers),
		"active":        hasActive,
		"active_name":   active.Name,
		"active_vendor": string(active.Vendor),
		"jobs":          len(e.ListJobs(500)),
		"format":        string(qai.FormatQuantum),
	})
}

func (s *Server) pgQAIListJobs(w http.ResponseWriter, r *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"jobs": e.ListJobs(limit)})
}

func (s *Server) pgQAIGetJob(w http.ResponseWriter, r *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid job id")
		return
	}
	job, err := e.GetJob(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, job)
}

func (s *Server) pgQAICancelJob(w http.ResponseWriter, r *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid job id")
		return
	}
	if err := e.CancelJob(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgQAIRun(w http.ResponseWriter, r *http.Request) {
	e := s.qaiEngine(w)
	if e == nil {
		return
	}
	var body struct {
		Kind    string         `json:"kind"`
		Vendor  string         `json:"vendor"`
		Program string         `json:"program"`
		Prompt  string         `json:"prompt"`
		System  string         `json:"system"`
		Backend string         `json:"backend"`
		Shots   int            `json:"shots"`
		Params  map[string]any `json:"params"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	kind, err := qai.ParseJobKind(body.Kind)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req := qai.Request{
		Kind: kind, Program: body.Program, Prompt: body.Prompt,
		System: body.System, Backend: body.Backend, Shots: body.Shots, Params: body.Params,
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	if kind == qai.JobQRNG {
		b, err := e.Random(r.Context(), body.Vendor, 32)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"hex": fmt.Sprintf("%x", b), "bytes": len(b)})
		return
	}
	job, err := e.Submit(r.Context(), body.Vendor, req)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"job": job, "result": qai.UnmarshalResult(job.Result)})
}

func (s *Server) pgQAIPQC(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text      string `json:"text"`
		Checklist bool   `json:"checklist"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out := map[string]any{"pqc": qai.SummarizePQC(body.Text)}
	if body.Checklist {
		out["checklist"] = qai.PQCChecklist()
	}
	writeJSON(w, 200, out)
}

func (s *Server) pgQAIPQCRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"checklist": qai.PQCChecklist()})
}

func (s *Server) pgQAIListSDKs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"sdks": qai.DetectSDKStatus(r.Context())})
}

func (s *Server) pgQAIAutoConfigureLocal(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := s.ensureLocalQAIProvider("QUARTEX Local Simulator", "qiskit-aer", "local://in-process")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "provider_id": id, "vendor": "qiskit-aer", "base_url": "local://in-process"})
}

func (s *Server) pgQAIInstallSDK(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID            string `json:"id"`
		AutoConfigure bool   `json:"auto_configure"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := qai.InstallSDK(r.Context(), body.ID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if res.OK && body.AutoConfigure {
		for _, sdk := range qai.SDKCatalog() {
			if sdk.ID == res.ID && sdk.AutoConfigVendor != "" {
				v, ok := qai.VendorByID(sdk.AutoConfigVendor)
				if ok && v.Auth == qai.AuthNone && sdk.AutoConfigURL != "" && s.m.pg != nil {
					if pid, perr := s.ensureLocalQAIProvider(sdk.Name, sdk.AutoConfigVendor, sdk.AutoConfigURL); perr == nil {
						res.ProviderConfigured = true
						res.ProviderID = pid
					}
				} else if ok && v.Auth != qai.AuthNone {
					res.RequiresCredential = true
				}
				break
			}
		}
	}
	writeJSON(w, 200, res)
}

func (s *Server) ensureLocalQAIProvider(name string, vendor qai.VendorID, baseURL string) (int64, error) {
	pg := s.m.pg
	if pg == nil {
		return 0, fmt.Errorf("database is not available")
	}
	existing, err := pg.ListQAIProviders()
	if err != nil {
		return 0, err
	}
	var p qai.ProviderConfig
	for _, row := range existing {
		if row.Vendor == vendor && (row.BaseURL == baseURL || row.Name == name) {
			p = row
			break
		}
	}
	if p.ID == 0 {
		p = qai.ProviderConfig{
			Name:     name,
			Vendor:   vendor,
			BaseURL:  baseURL,
			Backend:  "aer_simulator",
			Model:    "local-statevector",
			Options:  map[string]string{},
			Enabled:  true,
			Priority: 100,
			Active:   true,
		}
	} else {
		p.BaseURL = baseURL
		p.Enabled = true
		p.Active = true
	}
	id, err := pg.SaveQAIProvider(&p)
	if err != nil {
		return 0, err
	}
	if err := pg.SetActiveQAIProvider(id); err != nil {
		return id, err
	}
	s.reloadQAI()
	return id, nil
}

func (s *Server) pgQAIListPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"presets": qai.TestPresets()})
}

func (s *Server) pgQAIRunPreset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := qai.RunTestPreset(r.Context(), body.ID, s.qai)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) pgQAITLSProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target             string `json:"target"`
		InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, 200, qai.ProbeTLSPQC(ctx, body.Target, body.InsecureSkipVerify))
}

// seedQAITools registers the QUARTEX tools in the editable tools catalog with
// default bindings. The first-insert-only semantics of SeedTool preserve any
// operator edits across upgrades; RefreshToolDefaults handles explicit resets.
func (s *Server) seedQAITools() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range qai.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[qai] seed tool %s: %v", meta.Name, err)
		}
	}
}
