package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"golang.org/x/net/http/httpguts"
)

type findingExportConfig struct {
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	Headers      map[string]string `json:"headers"`
	BodyTemplate string            `json:"body_template"`
}

func validateFindingExportConfigKeys(cfg map[string]any) error {
	for key := range cfg {
		switch key {
		case "url", "method", "headers", "body_template":
		default:
			return errors.New("export service configuration only accepts url, method, headers and body_template")
		}
	}
	return nil
}

func parseFindingExportTemplate(raw string) (*template.Template, error) {
	if strings.TrimSpace(raw) == "" {
		raw = `{"source":"artex","count":{{.Count}},{{if eq .GroupBy "asset"}}"groups":{{json .Groups}}{{else}}"findings":{{json .Findings}}{{end}}}`
	}
	return template.New("export").Option("missingkey=error").Funcs(template.FuncMap{
		"json": func(v any) (string, error) {
			raw, err := json.Marshal(v)
			return string(raw), err
		},
	}).Parse(raw)
}

func decodeFindingExportConfig(raw json.RawMessage) (findingExportConfig, error) {
	var cfg findingExportConfig
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return cfg, errors.New("invalid export service configuration")
	}
	if err := validateFindingExportConfigKeys(fields); err != nil {
		return cfg, err
	}
	if err := notify.RejectMaskedInContainers(fields, []string{"url", "headers"}); err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, errors.New("invalid export service configuration")
	}
	if err := notify.ValidateEndpointURL(cfg.URL); err != nil {
		return cfg, err
	}
	if cfg.Method == "" {
		cfg.Method = http.MethodPost
	}
	if cfg.Method != http.MethodPost && cfg.Method != http.MethodPut && cfg.Method != http.MethodPatch {
		return cfg, errors.New("export method must be POST, PUT or PATCH")
	}
	for key, value := range cfg.Headers {
		if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
			return cfg, errors.New("invalid export request header")
		}
		switch strings.ToLower(key) {
		case "host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "trailer", "upgrade":
			return cfg, errors.New("export headers cannot override HTTP transport headers")
		}
	}
	if _, err := parseFindingExportTemplate(cfg.BodyTemplate); err != nil {
		return cfg, errors.New("invalid export body template")
	}
	return cfg, nil
}

func canonicalStoredFindingExportConfig(raw json.RawMessage) (json.RawMessage, error) {
	// Older saves accepted case-insensitive keys; normalize before masking or merging.
	var cfg findingExportConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, errors.New("invalid stored export service")
	}
	if cfg.Method == "" {
		cfg.Method = http.MethodPost
	}
	return json.Marshal(cfg)
}

func maskedFindingExportService(service *db.FindingExportService) (*db.FindingExportService, error) {
	canonical, err := canonicalStoredFindingExportConfig(service.Config)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(canonical, &cfg); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(notify.MaskConfig(notify.KindWebhook, cfg))
	return &db.FindingExportService{ID: service.ID, Name: service.Name, Config: raw}, err
}

func (s *Server) listFindingExportServices(w http.ResponseWriter, r *http.Request) {
	services, err := s.m.pg.ListFindingExportServices(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i, service := range services {
		services[i], err = maskedFindingExportService(service)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, services)
}

func (s *Server) saveFindingExportService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string         `json:"name"`
		Config map[string]any `json:"config"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid export service request")
		return
	}
	if err := validateFindingExportConfigKeys(req.Config); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 200 {
		writeErr(w, 400, "export service name is required and must be at most 200 bytes")
		return
	}
	var id int64
	if raw := r.PathValue("id"); raw != "" {
		var err error
		id, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, 400, "bad export service id")
			return
		}
		stored, err := s.m.pg.FindingExportServiceByID(r.Context(), id)
		if err != nil {
			findingExportServiceError(w, err)
			return
		}
		canonical, err := canonicalStoredFindingExportConfig(stored.Config)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var config map[string]any
		if err := json.Unmarshal(canonical, &config); err != nil {
			writeErr(w, 500, "invalid stored export service")
			return
		}
		req.Config, err = notify.PrepareConfigUpdate(notify.KindWebhook, config, req.Config)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	raw, err := json.Marshal(req.Config)
	var cfg findingExportConfig
	if err == nil {
		cfg, err = decodeFindingExportConfig(raw)
	}
	if err == nil {
		raw, err = json.Marshal(cfg)
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	service := &db.FindingExportService{ID: id, Name: name, Config: raw}
	service.ID, err = s.m.pg.SaveFindingExportService(r.Context(), service)
	if err != nil {
		findingExportServiceError(w, err)
		return
	}
	masked, err := maskedFindingExportService(service)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, masked)
}

func (s *Server) deleteFindingExportService(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad export service id")
		return
	}
	if err := s.m.pg.DeleteFindingExportService(r.Context(), id); err != nil {
		findingExportServiceError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func findingExportServiceError(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "export service not found")
		return
	}
	writeErr(w, 500, err.Error())
}

func findingExportSelection(q url.Values) (db.FindingFilter, []int64, error) {
	var filter db.FindingFilter
	var ids []int64
	switch q.Get("scope") {
	case "selected":
		seen := map[int64]bool{}
		for part := range strings.SplitSeq(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				return filter, nil, errors.New("bad finding id")
			}
			if !seen[id] {
				ids = append(ids, id)
				seen[id] = true
			}
		}
		if len(ids) == 0 {
			return filter, nil, errors.New("no findings selected")
		}
	case "all":
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		return filter, nil, errors.New("bad export scope")
	}
	return filter, ids, nil
}

func (s *Server) findingExportDTOs(findings []*db.DBFinding) []FindingDTO {
	assets := s.resolveFindingAssets(findings)
	out := make([]FindingDTO, 0, len(findings))
	for _, f := range findings {
		dto := findingFromDB(f, assets)
		// JSON omits captured headers; ZIP still needs the original head blocks.
		dto.TrafficBindings = slices.Clone(f.TrafficBindings)
		for i := range dto.TrafficBindings {
			dto.TrafficBindings[i].Snapshot.ReqHead = ""
			dto.TrafficBindings[i].Snapshot.RespHead = ""
		}
		out = append(out, dto)
	}
	return out
}

const maxFindingExportBodyBytes = 16 << 20

var errFindingExportTooLarge = errors.New("export body exceeds 16 MiB; export fewer findings or simplify the template")

type findingExportBuffer struct {
	buffer bytes.Buffer
}

func (b *findingExportBuffer) Write(p []byte) (int, error) {
	if len(p) > maxFindingExportBodyBytes-b.buffer.Len() {
		return 0, errFindingExportTooLarge
	}
	return b.buffer.Write(p)
}

func renderFindingExport(cfg findingExportConfig, findings []FindingDTO, groupBy string) ([]byte, error) {
	tpl, err := parseFindingExportTemplate(cfg.BodyTemplate)
	if err != nil {
		return nil, errors.New("invalid export body template")
	}
	var body findingExportBuffer
	var groups []findingExportGroup
	if groupBy == "asset" {
		groups = groupFindingExports(findings)
	}
	if err := tpl.Execute(&body, struct {
		Count    int
		Findings []FindingDTO
		GroupBy  string
		Groups   []findingExportGroup
	}{len(findings), findings, groupBy, groups}); err != nil {
		if errors.Is(err, errFindingExportTooLarge) {
			return nil, errFindingExportTooLarge
		}
		return nil, errors.New("export template could not be rendered; check template field names")
	}
	if !json.Valid(body.buffer.Bytes()) {
		return nil, errors.New("export template must produce valid JSON; use the json helper to escape values")
	}
	return body.buffer.Bytes(), nil
}

func sendFindingExport(ctx context.Context, cfg findingExportConfig, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, cfg.Method, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("invalid export request")
	}
	req.Header.Set("Content-Type", "application/json")
	for key, value := range cfg.Headers {
		req.Header.Set(key, value)
	}
	client := notify.NewGuardedClient(30 * time.Second)
	// A redirect must never resend a report or credentials to a different endpoint.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("export delivery failed (the receiver may already have accepted it): %s", notify.RedactTransportError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("export service returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (s *Server) exportFindingsToService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServiceID int64 `json:"service_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := decode(w, r, &req); err != nil || req.ServiceID <= 0 {
		writeErr(w, 400, "choose an export service")
		return
	}
	filter, ids, err := findingExportSelection(r.URL.Query())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	groupBy, err := findingExportGrouping(r.URL.Query())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	service, err := s.m.pg.FindingExportServiceByID(r.Context(), req.ServiceID)
	if err != nil {
		findingExportServiceError(w, err)
		return
	}
	canonical, err := canonicalStoredFindingExportConfig(service.Config)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg, err := decodeFindingExportConfig(canonical)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	findings, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(ids) > 0 && len(findings) != len(ids) {
		writeErr(w, 404, "some selected findings no longer exist; refresh and try again")
		return
	}
	if len(findings) == 0 {
		writeErr(w, 400, "no findings to export")
		return
	}
	if err := s.evidenceStore().StageFindingsExport(r.Context(), findings, "", false); err != nil {
		evidenceError(w, err)
		return
	}
	body, err := renderFindingExport(cfg, s.findingExportDTOs(findings), groupBy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	status, err := sendFindingExport(r.Context(), cfg, body)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(findings), "status": status})
}
