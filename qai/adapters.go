package qai

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// protocol describes the REST shape of one vendor. Paths may contain {id},
// {backend}, {project}, {region} and {solver} placeholders filled from the
// provider config and request.
type protocol struct {
	submitPath string
	pollPath   string
	cancelPath string
	randomPath string
}

var protocols = map[VendorID]protocol{
	"ibm-quantum":      {"/runtime/jobs", "/runtime/jobs/{id}", "/runtime/jobs/{id}/cancel", "/v1/random"},
	"azure-quantum":    {"/subscriptions/{subscription}/providers/Microsoft.Quantum/Workspaces/{workspace}/jobs?api-version=2024-01-01-preview", "/subscriptions/{subscription}/providers/Microsoft.Quantum/Workspaces/{workspace}/jobs/{id}?api-version=2024-01-01-preview", "/subscriptions/{subscription}/providers/Microsoft.Quantum/Workspaces/{workspace}/jobs/{id}/cancel?api-version=2024-01-01-preview", ""},
	"aws-braket":       {"/quantumTasks", "/quantumTasks/{id}", "/quantumTasks/{id}/cancel", ""},
	"google-quantum":   {"/v1alpha1/projects/{project}/locations/{location}/processors/{backend}:run", "/v1alpha1/{id}", "", ""},
	"dwave":            {"/solvers/{backend}/problems", "/problems/{id}", "/problems/{id}/cancel", ""},
	"ionq":             {"/v0.3/jobs", "/v0.3/jobs/{id}", "/v0.3/jobs/{id}/cancel", ""},
	"rigetti":          {"/v1/jobs", "/v1/jobs/{id}", "/v1/jobs/{id}/cancel", ""},
	"quantinuum":       {"/v1/job", "/v1/job/{id}", "/v1/job/{id}/cancel", ""},
	"xanadu":           {"/jobs", "/jobs/{id}", "/jobs/{id}/cancel", ""},
	"quera":            {"/quantumTasks", "/quantumTasks/{id}", "/quantumTasks/{id}/cancel", ""},
	"pasqal":           {"/v1/jobs", "/v1/jobs/{id}", "/v1/jobs/{id}/cancel", ""},
	"aqt":              {"/api/v1/jobs", "/api/v1/jobs/{id}", "/api/v1/jobs/{id}/cancel", ""},
	"quantum-inspire":  {"/api/backends/{backend}/jobs/", "/api/jobs/{id}/", "/api/jobs/{id}/cancel/", ""},
	"fujitsu":          {"/da/v1/qubo", "/da/v1/qubo/{id}", "/da/v1/qubo/{id}/cancel", ""},
	"toshiba":          {"/api/v1/qubo", "/api/v1/qubo/{id}", "/api/v1/qubo/{id}/cancel", ""},
	"oneqbit":          {"/v1/optimization/jobs", "/v1/optimization/jobs/{id}", "/v1/optimization/jobs/{id}/cancel", ""},
	"nvidia-quantum":   {"/v1/circuits", "/v1/jobs/{id}", "/v1/jobs/{id}/cancel", ""},
	"qiskit-aer":       {"/api/run", "/api/jobs/{id}", "/api/jobs/{id}/cancel", ""},
	"quantum-machines": {"/api/programs", "/api/jobs/{id}", "/api/jobs/{id}/cancel", ""},
	"qblox":            {"/api/sequences", "/api/jobs/{id}", "/api/jobs/{id}/cancel", ""},
	"qai-gateway":      {"/v1/qai/jobs", "/v1/qai/jobs/{id}", "/v1/qai/jobs/{id}/cancel", "/v1/qai/random"},
	"custom":           {"/jobs", "/jobs/{id}", "/jobs/{id}/cancel", "/random"},
}

// Adapter translates a normalized Request into a vendor's wire format.
// All built-in vendors share one generic JSON adapter parameterized by the
// protocol table; specialized formats can be added by registering here.
type Adapter struct {
	vendor VendorID
	p      protocol
}

// NewAdapter returns the adapter for a vendor id.
func NewAdapter(id VendorID) (*Adapter, error) {
	p, ok := protocols[id]
	if !ok {
		return nil, fmt.Errorf("no adapter for vendor %q", id)
	}
	return &Adapter{vendor: id, p: p}, nil
}

func (a *Adapter) Vendor() VendorID { return a.vendor }

// expand fills path placeholders from the config and request.
func (a *Adapter) expand(tpl string, cfg ProviderConfig, req Request, id string) string {
	backend := firstNonEmpty(req.Backend, cfg.Backend, cfg.Model, "default")
	repl := map[string]string{
		"{id}":           id,
		"{backend}":      backend,
		"{solver}":       backend,
		"{project}":      firstNonEmpty(cfg.Project, cfg.Option("project"), "default"),
		"{subscription}": firstNonEmpty(cfg.Options["subscription"], cfg.Project, "default"),
		"{workspace}":    firstNonEmpty(cfg.Options["workspace"], cfg.Project, "default"),
		"{location}":     firstNonEmpty(cfg.Region, cfg.Option("location"), "us-east-1"),
		"{region}":       firstNonEmpty(cfg.Region, "us-east-1"),
	}
	for k, v := range repl {
		tpl = strings.ReplaceAll(tpl, k, urlPathEscape(v))
	}
	return tpl
}

func urlPathEscape(s string) string {
	s = strings.Trim(s, "/")
	s = strings.ReplaceAll(s, "#", "%23")
	s = strings.ReplaceAll(s, "?", "%3F")
	s = strings.ReplaceAll(s, " ", "%20")
	return s
}

// wireRequest is the normalized payload understood by gateway/custom vendors
// and used as the base document for every other vendor.
func wireRequest(cfg ProviderConfig, req Request) map[string]any {
	params := map[string]any{}
	for k, v := range req.Params {
		params[k] = v
	}
	for k, v := range cfg.Options {
		if !isConfigOnlyOption(k) {
			if _, exists := params[k]; !exists {
				params[k] = v
			}
		}
	}
	return map[string]any{
		"kind":    string(req.Kind),
		"backend": firstNonEmpty(req.Backend, cfg.Backend, cfg.Model, "default"),
		"model":   firstNonEmpty(req.Model, cfg.Model),
		"shots":   req.Shots,
		"program": req.Program,
		"params":  params,
		"prompt":  req.Prompt,
		"system":  req.System,
		"tools":   req.Tools,
	}
}

// isConfigOnlyOptions lists credential/transport options that must never be
// forwarded to the vendor program payload.
func isConfigOnlyOption(k string) bool {
	switch strings.ToLower(k) {
	case "api_key", "token", "credential", "api_key_header", "auth", "proxy", "access_key_id", "secret_access_key", "session_token", "oauth_token_url", "client_id", "oauth_scope", "subscription", "workspace", "region", "location", "timeout":
		return true
	}
	return false
}

// Submit sends a job to the vendor and extracts its external id. A vendor that
// answers synchronously (terminal state in the response) is accepted too.
func (a *Adapter) Submit(ctx context.Context, client *Client, cfg ProviderConfig, req Request) (*Job, *Result, error) {
	if req.Shots <= 0 {
		req.Shots = 100
	}
	path := a.expand(a.p.submitPath, cfg, req, "")
	payload := wireRequest(cfg, req)
	var raw map[string]any
	if _, err := client.Do(ctx, "POST", path, payload, &raw); err != nil {
		return nil, nil, err
	}
	extID := deepString(raw, "id", "job_id", "jobId", "task_id", "taskId", "task_arn", "arn", "name", "operation")
	if extID == "" {
		// A synchronous response is still a valid result: there is no job to poll.
		res := resultFrom(raw)
		if res.State == "" {
			res.State = StateCompleted
		}
		return &Job{Vendor: a.vendor, Kind: req.Kind, ExternalID: "sync", State: res.State}, &res, nil
	}
	return &Job{Vendor: a.vendor, Kind: req.Kind, ExternalID: extID, State: StateQueued}, nil, nil
}

// Poll fetches the current state of a submitted job.
func (a *Adapter) Poll(ctx context.Context, client *Client, cfg ProviderConfig, job *Job) (*Result, error) {
	if job.ExternalID == "sync" {
		res := UnmarshalResult(job.Result)
		return &res, nil
	}
	path := a.expand(a.p.pollPath, cfg, Request{Kind: job.Kind}, job.ExternalID)
	var raw map[string]any
	if _, err := client.Do(ctx, "GET", path, nil, &raw); err != nil {
		return nil, err
	}
	res := resultFrom(raw)
	if res.State == "" {
		res.State = StateRunning
	}
	return &res, nil
}

// Cancel requests cancellation. Some vendors have no cancel endpoint: those
// are reported as unsupported rather than silently ignored.
func (a *Adapter) Cancel(ctx context.Context, client *Client, cfg ProviderConfig, job *Job) error {
	if a.p.cancelPath == "" || job.ExternalID == "sync" {
		return fmt.Errorf("vendor %s does not expose a cancel endpoint", a.vendor)
	}
	path := a.expand(a.p.cancelPath, cfg, Request{Kind: job.Kind}, job.ExternalID)
	_, err := client.Do(ctx, "POST", path, map[string]any{}, nil)
	return err
}

// Random fetches vendor-provided quantum random bytes. The generic envelope
// accepts base64 ("bytes"/"data"/"random") or hex in "hex".
func (a *Adapter) Random(ctx context.Context, client *Client, cfg ProviderConfig, count int) ([]byte, error) {
	if a.p.randomPath == "" {
		return nil, fmt.Errorf("vendor %s does not expose QRNG", a.vendor)
	}
	if count <= 0 || count > 4096 {
		return nil, fmt.Errorf("QRNG byte count must be between 1 and 4096")
	}
	path := a.expand(a.p.randomPath, cfg, Request{}, "")
	if strings.Contains(path, "?") {
		path += "&bytes=" + fmt.Sprint(count)
	} else {
		path += "?bytes=" + fmt.Sprint(count)
	}
	var raw map[string]any
	if _, err := client.Do(ctx, "GET", path, nil, &raw); err != nil {
		return nil, err
	}
	if h := deepString(raw, "hex"); h != "" {
		return hex.DecodeString(strings.TrimPrefix(h, "0x"))
	}
	if s := deepString(raw, "bytes", "data", "random", "value"); s != "" {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil {
			return b, nil
		}
		return []byte(s), nil
	}
	return nil, fmt.Errorf("QRNG response did not contain bytes")
}

// resultFrom normalizes the many vendor result shapes into Result.
func resultFrom(raw map[string]any) Result {
	res := Result{Raw: marshalRaw(raw), Values: map[string]any{}}
	if s := deepString(raw, "status", "state"); s != "" {
		if st, err := ParseJobState(s); err == nil {
			res.State = st
		}
	}
	// Terminal flags used by several vendors.
	for _, flag := range []string{"completed", "done", "success"} {
		if b, ok := deepValue(raw, flag).(bool); ok && b {
			res.State = StateCompleted
		}
	}
	if s := deepString(raw, "error", "error_message", "message"); s != "" && res.State != StateCompleted {
		res.Values["error"] = s
		if res.State == "" {
			res.State = StateFailed
		}
	}
	if counts := deepValueAny(raw, "counts", "histogram", "measurement_counts", "measurementCounts"); counts != nil {
		if m, ok := normalizeCounts(counts); ok {
			res.Counts = m
		}
	}
	if text := deepString(raw, "text", "output", "answer"); text != "" {
		res.Text = text
	}
	// OpenAI-compatible inference responses.
	if choices, ok := deepValue(raw, "choices").([]any); ok && len(choices) > 0 {
		if msg, ok := choices[0].(map[string]any); ok {
			if content, ok := msg["message"].(map[string]any); ok {
				res.Text = firstNonEmpty(deepString(content, "content", "text"), res.Text)
			}
			res.Text = firstNonEmpty(deepString(msg, "text"), res.Text)
		}
	}
	if samples := deepValueAny(raw, "values", "samples", "solutions", "results"); samples != nil {
		res.Values["samples"] = samples
	}
	if res.Text == "" && res.Counts == nil {
		if obj := deepValue(raw, "result"); obj != nil {
			res.Values["result"] = obj
		}
	}
	if res.State == "" {
		res.State = StateCompleted
	}
	return res
}

func normalizeCounts(v any) (map[string]int, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]int, len(m))
	for k, val := range m {
		switch n := val.(type) {
		case float64:
			out[k] = int(n)
		case int:
			out[k] = n
		}
	}
	return out, true
}

func marshalRaw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// deepString searches nested maps/slices for the first non-empty string value
// of any of the given keys (breadth-first, deterministic order by key list).
func deepString(v any, keys ...string) string {
	for _, key := range keys {
		switch x := deepValue(v, key).(type) {
		case string:
			if x != "" {
				return x
			}
		case float64:
			return fmt.Sprintf("%v", x)
		}
	}
	return ""
}

// deepValue finds the first occurrence of key walking maps and slices.
func deepValue(v any, key string) any {
	val, _ := deepValueOK(v, key)
	return val
}

func deepValueOK(v any, key string) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		if val, ok := x[key]; ok {
			return val, true
		}
		for _, child := range x {
			if val, ok := deepValueOK(child, key); ok {
				return val, true
			}
		}
	case []any:
		for _, child := range x {
			if val, ok := deepValueOK(child, key); ok {
				return val, true
			}
		}
	}
	return nil, false
}
