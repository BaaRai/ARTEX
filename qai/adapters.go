package qai

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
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

// isConfigOnlyOption lists credential/transport options that must never be
// forwarded to the vendor program payload.
func isConfigOnlyOption(k string) bool {
	switch strings.ToLower(k) {
	case "api_key", "token", "credential", "api_key_header", "auth", "proxy", "access_key_id", "secret_access_key", "session_token", "oauth_token_url", "client_id", "oauth_scope", "subscription", "workspace", "region", "location", "timeout":
		return true
	}
	return false
}

// BuildVendorPayload translates a normalized Request into the specific wire
// JSON expected by each supported vendor API.
func BuildVendorPayload(vendor VendorID, cfg ProviderConfig, req Request) map[string]any {
	shots := req.Shots
	if shots <= 0 {
		shots = 100
	}
	backend := firstNonEmpty(req.Backend, cfg.Backend, cfg.Model, "default")
	switch vendor {
	case "ibm-quantum":
		programID := firstNonEmpty(cfg.Option("program_id"), "sampler")
		if req.Kind == JobQUBO {
			programID = firstNonEmpty(cfg.Option("program_id"), "estimator")
		}
		params := map[string]any{
			"pubs":    [][]any{{req.Program}},
			"options": map[string]any{"default_shots": shots},
		}
		if len(req.Params) > 0 {
			for k, v := range req.Params {
				params[k] = v
			}
		}
		out := map[string]any{
			"program_id": programID,
			"backend":    backend,
			"params":     params,
		}
		if inst := cfg.Option("instance"); inst != "" {
			out["instance"] = inst
		}
		return out

	case "aws-braket", "quera":
		deviceARN := firstNonEmpty(cfg.Option("device_arn"), backend)
		bucket := firstNonEmpty(cfg.Option("s3_bucket"), cfg.Project, "amazon-braket-quartex")
		prefix := firstNonEmpty(cfg.Option("s3_prefix"), "quartex")
		var actionDoc map[string]any
		if req.Kind == JobQUBO {
			lin, quad := parseQUBOTerms(req.Program)
			actionDoc = map[string]any{
				"braketSchemaHeader": map[string]string{"name": "braket.ir.annealing.problem", "version": "1"},
				"type":               "QUBO",
				"linear":             lin,
				"quadratic":          quad,
			}
		} else {
			actionDoc = map[string]any{
				"braketSchemaHeader": map[string]string{"name": "braket.ir.openqasm.program", "version": "1"},
				"source":             req.Program,
				"inputs":             req.Params,
			}
		}
		actionBytes, _ := json.Marshal(actionDoc)
		return map[string]any{
			"deviceArn":         deviceARN,
			"shots":             shots,
			"action":            string(actionBytes),
			"outputS3Bucket":    bucket,
			"outputS3KeyPrefix": prefix,
		}

	case "azure-quantum":
		providerID := firstNonEmpty(cfg.Option("provider_id"), "ionq")
		inFmt := "qasm.v3"
		outFmt := "microsoft.quantum-results.v1"
		var inputData any = map[string]any{"source": req.Program, "shots": shots}
		if req.Kind == JobQUBO {
			providerID = firstNonEmpty(cfg.Option("provider_id"), "microsoft.qio")
			inFmt = "microsoft.qio.v2"
			lin, quad := parseQUBOTerms(req.Program)
			inputData = map[string]any{"problem": map[string]any{"cost_function": map[string]any{"version": "1.0", "type": "pubo", "terms": quboTermsList(lin, quad)}}}
		}
		return map[string]any{
			"name":             firstNonEmpty(cfg.Name, "quartex-job"),
			"providerId":       providerID,
			"target":           backend,
			"inputDataFormat":  inFmt,
			"outputDataFormat": outFmt,
			"inputParams":      map[string]any{"shots": shots, "params": req.Params},
			"inputData":        inputData,
		}

	case "dwave":
		lin, quad := parseQUBOTerms(req.Program)
		return map[string]any{
			"solver": backend,
			"type":   "qubo",
			"data":   map[string]any{"format": "qp", "lin": lin, "quad": quad},
			"params": map[string]any{"num_reads": shots},
		}

	case "ionq":
		var inputObj any = map[string]any{"format": "qasm3", "body": req.Program}
		if strings.HasPrefix(strings.TrimSpace(req.Program), "{") {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(req.Program), &parsed); err == nil {
				inputObj = parsed
			}
		}
		return map[string]any{
			"target": firstNonEmpty(backend, "simulator"),
			"shots":  shots,
			"name":   "quartex-" + string(req.Kind),
			"input":  inputObj,
		}

	case "google-quantum":
		return map[string]any{
			"program": map[string]any{
				"language": map[string]any{"gate_set": "openqasm3"},
				"source":   req.Program,
			},
			"run_context": map[string]any{"repetitions": shots},
		}

	case "rigetti":
		return map[string]any{
			"quantum_processor_id": backend,
			"language":             "OPENQASM 3.0",
			"program":              req.Program,
			"shots":                shots,
		}

	case "quantinuum":
		return map[string]any{
			"machine":  backend,
			"language": "OPENQASM 3.0",
			"program":  req.Program,
			"count":    shots,
			"options":  req.Params,
		}

	case "xanadu":
		return map[string]any{
			"target":   backend,
			"language": "blackbird",
			"circuit":  req.Program,
			"shots":    shots,
		}

	case "pasqal":
		return map[string]any{
			"device_type": backend,
			"runs":        shots,
			"sequence":    req.Program,
		}

	case "aqt":
		return map[string]any{
			"backend":     backend,
			"repetitions": shots,
			"circuits":    []string{req.Program},
		}

	case "quantum-inspire":
		return map[string]any{
			"backend":         backend,
			"number_of_shots": shots,
			"input":           req.Program,
		}

	case "fujitsu", "toshiba", "oneqbit":
		lin, quad := parseQUBOTerms(req.Program)
		return map[string]any{
			"backend":           backend,
			"number_of_runs":    shots,
			"qubo":              map[string]any{"linear": lin, "quadratic": quad},
			"binary_polynomial": map[string]any{"terms": quboTermsList(lin, quad)},
		}

	case "nvidia-quantum", "qiskit-aer":
		return map[string]any{
			"kind":    string(req.Kind),
			"backend": backend,
			"qasm":    req.Program,
			"program": req.Program,
			"shots":   shots,
			"params":  req.Params,
		}

	case "quantum-machines", "qblox":
		return map[string]any{
			"backend":  backend,
			"shots":    shots,
			"program":  req.Program,
			"sequence": req.Program,
		}

	default:
		return wireRequest(cfg, Request{
			Kind: req.Kind, Program: req.Program, Shots: shots, Backend: req.Backend,
			Model: req.Model, Params: req.Params, Prompt: req.Prompt, System: req.System,
			Tools: req.Tools, MaxBytes: req.MaxBytes,
		})
	}
}

func parseQUBOTerms(program string) (map[string]float64, map[string]float64) {
	lin := map[string]float64{}
	quad := map[string]float64{}
	var doc struct {
		Q map[string]float64 `json:"Q"`
	}
	if err := json.Unmarshal([]byte(program), &doc); err != nil {
		return lin, quad
	}
	for k, w := range doc.Q {
		parts := strings.Split(strings.TrimSpace(k), ",")
		if len(parts) != 2 {
			continue
		}
		a, b := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if a == b {
			lin[a] += w
		} else {
			quad[a+","+b] += w
		}
	}
	return lin, quad
}

func quboTermsList(lin, quad map[string]float64) []map[string]any {
	var terms []map[string]any
	for k, w := range lin {
		terms = append(terms, map[string]any{"c": w, "ids": []string{k}})
	}
	for k, w := range quad {
		parts := strings.Split(k, ",")
		if len(parts) == 2 {
			terms = append(terms, map[string]any{"c": w, "ids": []string{parts[0], parts[1]}})
		}
	}
	return terms
}

// Submit sends a job to the vendor and extracts its external id. Local simulator
// providers (local://...) execute in-process without HTTP calls. A vendor that
// answers synchronously (terminal state in the response) is accepted too.
func (a *Adapter) Submit(ctx context.Context, client *Client, cfg ProviderConfig, req Request) (*Job, *Result, error) {
	if req.Shots <= 0 {
		req.Shots = 100
	}
	if IsLocalSimulator(cfg) {
		return RunLocalSimulator(cfg, req)
	}
	path := a.expand(a.p.submitPath, cfg, req, "")
	payload := BuildVendorPayload(a.vendor, cfg, req)
	var raw map[string]any
	if _, err := client.Do(ctx, "POST", path, payload, &raw); err != nil {
		return nil, nil, err
	}
	extID := deepString(raw, "id", "job_id", "jobId", "task_id", "taskId", "quantumTaskArn", "task_arn", "arn", "name", "operation")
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
	if IsLocalSimulator(cfg) {
		return LocalRandom(count)
	}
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
	if counts := deepValueAny(raw, "counts", "histogram", "measurement_counts", "measurementCounts", "measurementProbabilities", "quasi_dists"); counts != nil {
		if m, ok := normalizeCounts(counts); ok {
			res.Counts = m
		}
	}
	extractNativeVendorResults(raw, &res)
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
	if !ok || len(m) == 0 {
		return nil, false
	}
	out := make(map[string]int, len(m))
	allProb := true
	hasFraction := false
	sum := 0.0
	for _, val := range m {
		switch n := val.(type) {
		case float64:
			sum += n
			if n < 0 || n > 1.0001 {
				allProb = false
			} else if n > 0 && n < 1 && n != math.Trunc(n) {
				hasFraction = true
			}
		case int:
			allProb = false
			sum += float64(n)
		}
	}
	scaleProb := allProb && hasFraction && sum > 0.99 && sum <= 1.01
	for k, val := range m {
		switch n := val.(type) {
		case float64:
			if scaleProb {
				out[k] = int(n*1000 + 0.5)
			} else {
				out[k] = int(n)
			}
		case int:
			out[k] = n
		}
	}
	return out, true
}

func extractNativeVendorResults(raw map[string]any, res *Result) {
	if res == nil || len(raw) == 0 {
		return
	}
	// D-Wave Leap SAPI: {"answer": {"solutions": [[0,1,1]], "energies": [-8.0], "num_occurrences": [100]}}
	if ans, ok := deepValue(raw, "answer").(map[string]any); ok {
		if sols, ok := ans["solutions"].([]any); ok && len(sols) > 0 {
			occs, _ := ans["num_occurrences"].([]any)
			if energies, ok := ans["energies"].([]any); ok {
				res.Values["energies"] = energies
			}
			counts := map[string]int{}
			for i, row := range sols {
				vec, ok := row.([]any)
				if !ok || len(vec) == 0 {
					continue
				}
				var sb strings.Builder
				for _, bit := range vec {
					switch v := bit.(type) {
					case float64:
						if int(v) != 0 {
							sb.WriteByte('1')
						} else {
							sb.WriteByte('0')
						}
					case int:
						if v != 0 {
							sb.WriteByte('1')
						} else {
							sb.WriteByte('0')
						}
					}
				}
				occ := 1
				if i < len(occs) {
					if f, ok := occs[i].(float64); ok && int(f) > 0 {
						occ = int(f)
					} else if iv, ok := occs[i].(int); ok && iv > 0 {
						occ = iv
					}
				}
				counts[sb.String()] += occ
			}
			if len(counts) > 0 && res.Counts == nil {
				res.Counts = counts
				res.Values["bitstring"] = topBitstring(counts)
			}
		}
	}

	// IBM Qiskit Runtime Sampler V2: {"results": [{"data": {"meas": {"samples": ["0x0", "0x3"]}}}]}
	if res.Counts == nil {
		if results, ok := deepValue(raw, "results").([]any); ok && len(results) > 0 {
			if first, ok := results[0].(map[string]any); ok {
				if data, ok := first["data"].(map[string]any); ok {
					for _, reg := range data {
						regMap, ok := reg.(map[string]any)
						if !ok {
							continue
						}
						if samples, ok := regMap["samples"].([]any); ok && len(samples) > 0 {
							if counts := countsFromSampleStrings(samples); len(counts) > 0 {
								res.Counts = counts
								res.Values["bitstring"] = topBitstring(counts)
								break
							}
						}
					}
				}
			}
		}
	}
}

func countsFromSampleStrings(samples []any) map[string]int {
	rawStrs := make([]string, 0, len(samples))
	maxHexBits := 0
	allHex := true
	for _, s := range samples {
		str, ok := s.(string)
		if !ok || strings.TrimSpace(str) == "" {
			continue
		}
		str = strings.TrimSpace(str)
		rawStrs = append(rawStrs, str)
		if strings.HasPrefix(str, "0x") || strings.HasPrefix(str, "0X") {
			if val, err := parseUintBits(str[2:]); err == nil {
				if b := bitLen(val); b > maxHexBits {
					maxHexBits = b
				}
				continue
			}
		}
		allHex = false
	}
	if len(rawStrs) == 0 {
		return nil
	}
	if maxHexBits < 2 {
		maxHexBits = 2
	}
	counts := map[string]int{}
	for _, str := range rawStrs {
		if allHex && (strings.HasPrefix(str, "0x") || strings.HasPrefix(str, "0X")) {
			if val, err := parseUintBits(str[2:]); err == nil {
				counts[formatUintBits(val, maxHexBits)]++
				continue
			}
		}
		counts[str]++
	}
	return counts
}

func parseUintBits(hexStr string) (uint64, error) {
	var v uint64
	_, err := fmt.Sscanf(hexStr, "%x", &v)
	return v, err
}

func bitLen(v uint64) int {
	n := 0
	for v > 0 {
		n++
		v >>= 1
	}
	return n
}

func formatUintBits(v uint64, width int) string {
	buf := make([]byte, width)
	for i := 0; i < width; i++ {
		if (v & (1 << i)) != 0 {
			buf[width-1-i] = '1'
		} else {
			buf[width-1-i] = '0'
		}
	}
	return string(buf)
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
