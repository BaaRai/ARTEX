package mcpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/scope"
	"github.com/Autumn-27/artex/internal/plugin/sendguard"
	"github.com/Autumn-27/artex/traffic"
)

// The three-gate send pipeline (with physical out-of-band human approval):
//
//	gate 1 (rules)   sendguard.Check - hard blockers across URL/headers/body, never overridable
//	gate 2 (agent)   the caller must state purpose, expected result, risk notes and attest minimality
//	gate 3 (human)   out-of-band TTY approval: action=preview writes a pending file on disk and returns
//	                 approval_id; the human operator must run `artex-mcp approve <id>` in an interactive
//	                 terminal and type APPROVE to receive a single-use approval_token. Disk approval
//	                 storage is the sole source of truth across restarts and processes.
const (
	sendMinInterval  = 5 * time.Second
	sendMaxPerRun    = 10
	sendPendingTTL   = 10 * time.Minute
	sendMaxRawOutput = 30000
)

type sendState struct {
	mu    sync.Mutex
	last  time.Time
	count int
}

type responseDiff struct {
	BaselineExchangeID string   `json:"baseline_exchange_id"`
	StatusBefore       int      `json:"status_before"`
	StatusAfter        int      `json:"status_after"`
	StatusChanged      bool     `json:"status_changed"`
	LengthBefore       int      `json:"length_before"`
	LengthAfter        int      `json:"length_after"`
	LengthDelta        int      `json:"length_delta"`
	BodyHashEqual      bool     `json:"body_hash_equal"`
	JSONAddedKeys      []string `json:"json_added_keys"`
	JSONRemovedKeys    []string `json:"json_removed_keys"`
}

// derivedDroppedHeaders are transport/hop-by-hop headers stripped automatically
// when deriving a verification request from a captured exchange.
var derivedDroppedHeaders = map[string]bool{
	"host":                true,
	"content-length":      true,
	"transfer-encoding":   true,
	"connection":          true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"keep-alive":          true,
	"accept-encoding":     true,
	"te":                  true,
	"trailer":             true,
	"upgrade":             true,
}

func sendTools(d Deps) []Tool {
	st := &sendState{}
	return []Tool{{
		Name:        "request_send",
		Title:       "Send one request (out-of-band human CLI approval required)",
		Destructive: true,
		OpenWorld:   true,
		Description: "Send at most ONE HTTP request for minimal manual verification, behind three strict gates: " +
			"(1) hard rules: in-scope target, http(s), non-destructive method, prohibited patterns blocked across URL/headers/body, sensitive write and verification endpoints blocked; " +
			"(2) caller self-check: state purpose, expected_result, risk_notes and minimal=true; " +
			"(3) out-of-band human approval: action=preview saves the exact request on disk and returns approval_id. " +
			"STOP and show the exact request to the operator. The operator must personally run `artex-mcp approve <approval_id>` in an interactive terminal (TTY), type APPROVE, and provide the single-use approval_token. " +
			"Optionally pass from_exchange_id to derive defaults from a recorded exchange (with incremental overrides) and compare_to_exchange_id to compute a structured response diff. " +
			"NEVER run `artex-mcp approve` yourself or attempt automated/batch sending. Max 10 sends per run, 5s minimum interval.",
		Schema: obj(map[string]any{
			"action":                 enum("preview first; call send only with a human-issued approval_token", "preview", "send"),
			"from_exchange_id":       str("optional recorded exchange id to derive default method/url/headers/body from (hop-by-hop headers stripped automatically); explicit fields incrementally override defaults"),
			"compare_to_exchange_id": str("optional baseline exchange id for structured response diff on send (defaults to from_exchange_id when omitted)"),
			"method":                 str("HTTP method (GET/HEAD/OPTIONS/POST/PUT/PATCH)"),
			"url":                    str("absolute http(s) URL, strictly in scope"),
			"headers":                map[string]any{"type": "array", "description": "request headers (when deriving from an exchange, same-name headers overwrite defaults and an empty string value removes that header)", "items": obj(map[string]any{"name": str("header name"), "value": str("header value")})},
			"body":                   str("request body, max 64 KiB"),
			"purpose":                str("gate 2: what single minimal hypothesis does this request verify?"),
			"expected_result":        str("gate 2: what do you expect to observe, and why does it stop at minimum verification?"),
			"risk_notes":             str("gate 2: impact boundary, confirmation of own test account only, no production data change"),
			"minimal":                boolp("gate 2: true = this is the smallest single request that verifies the hypothesis"),
			"approval_id":            str("gate 3: the id returned by preview (send only)"),
			"approval_token":         str("gate 3: single-use token issued by the human running `artex-mcp approve <approval_id>` in an interactive terminal (send only)"),
		}, "action"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var a struct {
				Action              string             `json:"action"`
				FromExchangeID      string             `json:"from_exchange_id"`
				CompareToExchangeID string             `json:"compare_to_exchange_id"`
				Method              string             `json:"method"`
				URL                 string             `json:"url"`
				Headers             []sendguard.Header `json:"headers"`
				Body                *string            `json:"body"`
				Purpose             string             `json:"purpose"`
				ExpectedResult      string             `json:"expected_result"`
				RiskNotes           string             `json:"risk_notes"`
				Minimal             bool               `json:"minimal"`
				ApprovalID          string             `json:"approval_id"`
				ApprovalToken       string             `json:"approval_token"`
			}
			if err := decodeArgs(raw, &a); err != nil {
				return "", err
			}
			p, err := activeProject(d)
			if err != nil {
				return "", err
			}
			rules, err := d.Store.ListScopeRules(p.ID)
			if err != nil {
				return "", err
			}
			matcher := scope.New(rules)

			switch a.Action {
			case "preview":
				if err := selfCheck(a.Purpose, a.ExpectedResult, a.RiskNotes, a.Minimal); err != nil {
					return "", err
				}
				fromID := strings.TrimSpace(a.FromExchangeID)
				method := strings.ToUpper(strings.TrimSpace(a.Method))
				finalURL := strings.TrimSpace(a.URL)
				headers := a.Headers
				body := ""
				if a.Body != nil {
					body = *a.Body
				}
				modifiedFields := []string{}

				if fromID != "" {
					if d.Traffic == nil {
						return "", fmt.Errorf("traffic store unavailable for from_exchange_id %q", fromID)
					}
					meta, err := d.Traffic.Meta(fromID)
					if err != nil {
						return "", fmt.Errorf("load source exchange %q metadata: %w", fromID, err)
					}
					reqRaw, _, err := d.Traffic.Get(fromID)
					if err != nil {
						return "", fmt.Errorf("load source exchange %q request: %w", fromID, err)
					}
					baseMethod, baseURL, baseHeaders, baseBody, baseSpilled := parseCapturedRequest(meta, reqRaw)
					if baseSpilled && a.Body == nil {
						return "", fmt.Errorf("source exchange %q request body was truncated on disk; supply body explicitly to derive from it", fromID)
					}

					method = baseMethod
					if ovMethod := strings.ToUpper(strings.TrimSpace(a.Method)); ovMethod != "" {
						if ovMethod != baseMethod {
							modifiedFields = append(modifiedFields, "method")
						}
						method = ovMethod
					}
					finalURL = baseURL
					if ovURL := strings.TrimSpace(a.URL); ovURL != "" {
						if ovURL != baseURL {
							modifiedFields = append(modifiedFields, "url")
						}
						finalURL = ovURL
					}
					if len(a.Headers) > 0 {
						var hdrMods []string
						headers, hdrMods = mergeDerivedHeaders(baseHeaders, a.Headers)
						modifiedFields = append(modifiedFields, hdrMods...)
					} else {
						headers = baseHeaders
					}
					body = baseBody
					if a.Body != nil {
						if *a.Body != baseBody {
							modifiedFields = append(modifiedFields, "body")
						}
						body = *a.Body
					}
				}

				req := sendguard.Request{Method: method, URL: finalURL, Headers: headers, Body: []byte(body)}
				verdict := sendguard.Check(req, matcher, sendguard.DefaultLimits())
				if !verdict.Allowed {
					return "", fmt.Errorf("gate 1 (rules) refused: %s", strings.Join(verdict.Blockers, "; "))
				}

				compareTo := strings.TrimSpace(a.CompareToExchangeID)
				if compareTo == "" && fromID != "" {
					compareTo = fromID
				}

				id := newApprovalID()
				now := time.Now()
				pendFile := sendguard.PendingApproval{
					ID:                  id,
					RequestHash:         sendguard.RequestHash(req),
					Method:              method,
					URL:                 finalURL,
					Headers:             headers,
					Body:                body,
					DerivedFrom:         fromID,
					ModifiedFields:      modifiedFields,
					CompareToExchangeID: compareTo,
					Purpose:             a.Purpose,
					ExpectedResult:      a.ExpectedResult,
					RiskNotes:           a.RiskNotes,
					Verdict:             verdict,
					CreatedAt:           now,
					ExpiresAt:           now.Add(sendPendingTTL),
				}
				if err := sendguard.SavePending(d.DataDir, pendFile); err != nil {
					return "", fmt.Errorf("save pending approval: %w", err)
				}

				recordedWillBe := d.Traffic != nil && d.Traffic.WillRecord(finalURL)
				out := map[string]any{
					"approval_id": id,
					"preview": map[string]any{
						"method":  method,
						"url":     finalURL,
						"headers": headers,
						"body":    body,
					},
					"risk":             verdict,
					"recorded_will_be": recordedWillBe,
					"expires_in":       "10m",
					"approve_command":  fmt.Sprintf("artex-mcp approve --data %q %s", d.DataDir, id),
					"next": "STOP. Show the exact request, risk verdict and approve_command to the user. " +
						"Do NOT run `artex-mcp approve` yourself (it requires an interactive human TTY). " +
						"Wait for the user to inspect, type APPROVE in their terminal, and give you the single-use approval_token.",
				}
				if !recordedWillBe {
					out["recording_warning"] = "This URL will NOT be recorded by the local proxy (the HTTPS host is currently in passthrough mode or the URL is not recordable); send will not return an exchange_id."
				}
				if fromID != "" {
					out["derived_from"] = fromID
					out["modified_fields"] = modifiedFields
				}
				if compareTo != "" {
					out["compare_to_exchange_id"] = compareTo
				}
				return jsonText(out)

			case "send":
				id := strings.TrimSpace(a.ApprovalID)
				if id == "" {
					return "", fmt.Errorf("gate 3: approval_id is required; run action=preview first")
				}
				token := strings.TrimSpace(a.ApprovalToken)
				if token == "" {
					return "", fmt.Errorf("gate 3 (human) refused: approval_token is required; ask the user to run `artex-mcp approve %s` in their interactive terminal", id)
				}

				// Load the exact previewed request from disk (sole source of truth across restarts/processes).
				pend, err := sendguard.ReadPending(d.DataDir, id)
				if err != nil {
					switch {
					case errors.Is(err, sendguard.ErrApprovalNotFound):
						return "", fmt.Errorf("gate 3: unknown or already used approval_id")
					case errors.Is(err, sendguard.ErrApprovalExpired):
						return "", fmt.Errorf("gate 3: approval expired; preview the request again")
					default:
						return "", fmt.Errorf("gate 3: %w", err)
					}
				}
				guardReq := sendguard.Request{
					Method:  pend.Method,
					URL:     pend.URL,
					Headers: pend.Headers,
					Body:    []byte(pend.Body),
				}

				// Pre-consume checks: never burn a human-approved token if proxy is unavailable,
				// gate 1 (scope/rules) fails, or rate limits reject the request.
				if err := checkProxyReady(d.Traffic); err != nil {
					return "", err
				}
				verdict := sendguard.Check(guardReq, matcher, sendguard.DefaultLimits())
				if !verdict.Allowed {
					return "", fmt.Errorf("gate 1 (rules) refused on send: %s", strings.Join(verdict.Blockers, "; "))
				}

				st.mu.Lock()
				if !st.last.IsZero() && time.Since(st.last) < sendMinInterval {
					wait := sendMinInterval - time.Since(st.last)
					st.mu.Unlock()
					return "", fmt.Errorf("rate limit: wait %s before the next send", wait.Round(time.Millisecond))
				}
				if st.count >= sendMaxPerRun {
					st.mu.Unlock()
					return "", fmt.Errorf("rate limit: %d sends reached for this run", sendMaxPerRun)
				}
				// Gate 3: consume physical out-of-band human CLI approval record + RequestHash binding last.
				if err := sendguard.ConsumeApproved(d.DataDir, id, token, guardReq); err != nil {
					st.mu.Unlock()
					return "", err
				}
				st.last = time.Now()
				st.count++
				st.mu.Unlock()

				replayReq := traffic.ReplayRequest{
					Method:  pend.Method,
					URL:     pend.URL,
					Headers: toReplayHeaders(pend.Headers),
					Body:    []byte(pend.Body),
				}
				sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				res, err := d.Traffic.Replay(sendCtx, replayReq)
				if err != nil {
					return "", fmt.Errorf("send failed: %w", err)
				}

				rawResp, cut := truncateUTF8(res.Raw, sendMaxRawOutput)
				out := map[string]any{
					"status":      res.Status,
					"duration_ms": res.DurationMS,
					"recorded":    res.Recorded,
					"exchange_id": res.ExchangeID,
					"truncated":   res.Truncated || cut,
					"response":    rawResp,
					"note":        "STOP if this verifies the hypothesis: bind the recorded exchange_id as verbatim evidence and do not escalate beyond minimum verification.",
				}

				compareTo := strings.TrimSpace(a.CompareToExchangeID)
				if compareTo == "" {
					compareTo = pend.CompareToExchangeID
				}
				if compareTo == "" {
					compareTo = pend.DerivedFrom
				}
				if compareTo == "" {
					compareTo = strings.TrimSpace(a.FromExchangeID)
				}
				if compareTo != "" {
					diff, diffErr := computeBaselineDiff(d.Traffic, compareTo, res)
					if diffErr != nil {
						out["diff_error"] = diffErr.Error()
					} else {
						out["diff"] = diff
					}
				}
				return jsonText(out)

			default:
				return "", fmt.Errorf("unknown action %q (preview|send)", a.Action)
			}
		},
	}}
}

// checkProxyReady verifies that a recording proxy address is configured and
// accepting local TCP connections before consuming a human-approved token.
func checkProxyReady(tr *traffic.Traffic) error {
	if tr == nil {
		return fmt.Errorf("the recording proxy is not running: sends go through it so the exchange is recorded; start `artex-mcp proxy` or pass --proxy")
	}
	proxyAddr := strings.TrimSpace(tr.ProxyAddr())
	if proxyAddr == "" || proxyAddr == "http://" || proxyAddr == "https://" {
		return fmt.Errorf("the recording proxy is not running: sends go through it so the exchange is recorded; start `artex-mcp proxy` or pass --proxy")
	}
	u, err := url.Parse(proxyAddr)
	if err != nil || u.Host == "" {
		return fmt.Errorf("the recording proxy address %q is invalid", proxyAddr)
	}
	hostPort := u.Host
	if u.Hostname() == "0.0.0.0" && u.Port() != "" {
		hostPort = "127.0.0.1:" + u.Port()
	}
	conn, err := net.DialTimeout("tcp", hostPort, 500*time.Millisecond)
	if err != nil {
		return fmt.Errorf("the recording proxy is not running at %s: start `artex-mcp proxy` or pass --proxy (%w)", proxyAddr, err)
	}
	_ = conn.Close()
	return nil
}

// selfCheck is gate 2: the caller must justify the request and attest it is
// minimal before a preview is even built.
func selfCheck(purpose, expected, riskNotes string, minimal bool) error {
	if len(strings.TrimSpace(purpose)) < 10 {
		return fmt.Errorf("gate 2 (self-check): purpose is required - what exactly does this request verify?")
	}
	if strings.TrimSpace(expected) == "" {
		return fmt.Errorf("gate 2 (self-check): expected_result is required - what do you expect to observe?")
	}
	if strings.TrimSpace(riskNotes) == "" {
		return fmt.Errorf("gate 2 (self-check): risk_notes is required - impact boundary and why it is acceptable")
	}
	if !minimal {
		return fmt.Errorf("gate 2 (self-check): minimal must be true - send the smallest request that verifies the hypothesis")
	}
	return nil
}

// splitHTTPMessage splits a raw HTTP message into its head (start-line + headers)
// and body at the first empty line separator.
func splitHTTPMessage(raw string) (head string, body string) {
	idxCRLF := strings.Index(raw, "\r\n\r\n")
	idxLF := strings.Index(raw, "\n\n")
	switch {
	case idxCRLF >= 0 && (idxLF < 0 || idxCRLF < idxLF):
		return raw[:idxCRLF], raw[idxCRLF+4:]
	case idxLF >= 0:
		return raw[:idxLF], raw[idxLF+2:]
	default:
		return raw, ""
	}
}

// parseCapturedRequest parses a recorded request from Traffic.Meta + Traffic.Get
// and strips hop-by-hop headers (including headers referenced by Connection).
func parseCapturedRequest(meta traffic.ExchangeMeta, reqRaw string) (method, reqURL string, headers []sendguard.Header, body string, spilled bool) {
	head, rawBody := splitHTTPMessage(reqRaw)
	if strings.Contains(rawBody, "@blob sha256:") && strings.Contains(rawBody, "…[truncated]") {
		spilled = true
	}
	body = rawBody
	method = strings.ToUpper(strings.TrimSpace(meta.Method))
	reqURL = strings.TrimSpace(meta.URL)

	lines := strings.Split(head, "\n")
	if len(lines) > 0 && method == "" {
		first := strings.TrimSpace(strings.TrimSuffix(lines[0], "\r"))
		if parts := strings.Fields(first); len(parts) > 0 {
			method = strings.ToUpper(parts[0])
		}
	}

	var rawHeaders []sendguard.Header
	connectionNamed := map[string]bool{}
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "Connection") {
			for _, tok := range strings.Split(val, ",") {
				if tok = strings.ToLower(strings.TrimSpace(tok)); tok != "" {
					connectionNamed[tok] = true
				}
			}
		}
		rawHeaders = append(rawHeaders, sendguard.Header{Name: name, Value: val})
	}

	headers = make([]sendguard.Header, 0, len(rawHeaders))
	for _, h := range rawHeaders {
		lower := strings.ToLower(h.Name)
		if derivedDroppedHeaders[lower] || connectionNamed[lower] {
			continue
		}
		headers = append(headers, h)
	}
	return method, reqURL, headers, body, spilled
}

// mergeDerivedHeaders merges incremental header overrides onto base headers.
// Header matching is case-insensitive; an empty override value removes that
// header. Returns the resulting header slice and modified field descriptors.
func mergeDerivedHeaders(base, overrides []sendguard.Header) ([]sendguard.Header, []string) {
	baseVals := map[string][]string{}
	for _, h := range base {
		k := strings.ToLower(strings.TrimSpace(h.Name))
		baseVals[k] = append(baseVals[k], h.Value)
	}

	var overrideOrder []string
	overrideName := map[string]string{}
	overrideEntries := map[string][]sendguard.Header{}
	for _, h := range overrides {
		name := strings.TrimSpace(h.Name)
		k := strings.ToLower(name)
		if _, seen := overrideEntries[k]; !seen {
			overrideOrder = append(overrideOrder, k)
			overrideName[k] = name
		}
		overrideEntries[k] = append(overrideEntries[k], sendguard.Header{Name: name, Value: h.Value})
	}

	emitted := map[string]bool{}
	merged := make([]sendguard.Header, 0, len(base)+len(overrides))
	for _, h := range base {
		k := strings.ToLower(strings.TrimSpace(h.Name))
		ovs, overridden := overrideEntries[k]
		if !overridden {
			merged = append(merged, h)
			continue
		}
		if emitted[k] {
			continue
		}
		emitted[k] = true
		for _, ov := range ovs {
			if ov.Value != "" {
				merged = append(merged, ov)
			}
		}
	}
	for _, k := range overrideOrder {
		if emitted[k] {
			continue
		}
		emitted[k] = true
		for _, ov := range overrideEntries[k] {
			if ov.Value != "" || ov.Name == "" {
				merged = append(merged, ov)
			}
		}
	}

	var modified []string
	for _, k := range overrideOrder {
		var afterVals []string
		for _, ov := range overrideEntries[k] {
			if ov.Value != "" {
				afterVals = append(afterVals, ov.Value)
			}
		}
		if !stringSliceEqual(baseVals[k], afterVals) {
			display := overrideName[k]
			if display == "" {
				display = k
			}
			modified = append(modified, "headers:"+display)
		}
	}
	return merged, modified
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// computeBaselineDiff compares a newly received replay response against a
// previously recorded baseline exchange.
func computeBaselineDiff(tr *traffic.Traffic, baselineID string, res traffic.ReplayResult) (responseDiff, error) {
	if tr == nil {
		return responseDiff{}, fmt.Errorf("traffic store unavailable")
	}
	meta, err := tr.Meta(baselineID)
	if err != nil {
		return responseDiff{}, fmt.Errorf("load baseline exchange %q metadata: %w", baselineID, err)
	}
	_, baseRespRaw, err := tr.Get(baselineID)
	if err != nil {
		return responseDiff{}, fmt.Errorf("load baseline exchange %q response: %w", baselineID, err)
	}
	_, baseBody := splitHTTPMessage(baseRespRaw)
	baseSpilled := strings.Contains(baseBody, "@blob sha256:") && strings.Contains(baseBody, "…[truncated]")
	_, afterBody := splitHTTPMessage(res.Raw)

	lenBefore := len(baseBody)
	if baseSpilled && meta.RespLen > 0 {
		lenBefore = meta.RespLen
	}
	lenAfter := len(afterBody)

	bodyHashEqual := false
	if !baseSpilled && !res.Truncated {
		hBefore := sha256.Sum256([]byte(baseBody))
		hAfter := sha256.Sum256([]byte(afterBody))
		bodyHashEqual = hBefore == hAfter
	}

	addedKeys, removedKeys := diffJSONKeys(baseBody, afterBody)
	return responseDiff{
		BaselineExchangeID: baselineID,
		StatusBefore:       meta.Status,
		StatusAfter:        res.Status,
		StatusChanged:      meta.Status != res.Status,
		LengthBefore:       lenBefore,
		LengthAfter:        lenAfter,
		LengthDelta:        lenAfter - lenBefore,
		BodyHashEqual:      bodyHashEqual,
		JSONAddedKeys:      addedKeys,
		JSONRemovedKeys:    removedKeys,
	}, nil
}

// diffJSONKeys computes sorted added and removed JSON keys when both bodies
// parse as JSON documents. Non-JSON bodies return empty slices.
func diffJSONKeys(beforeRaw, afterRaw string) (added, removed []string) {
	added = []string{}
	removed = []string{}
	var beforeVal, afterVal any
	if err := json.Unmarshal([]byte(strings.TrimSpace(beforeRaw)), &beforeVal); err != nil {
		return added, removed
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(afterRaw)), &afterVal); err != nil {
		return added, removed
	}
	beforeKeys := map[string]struct{}{}
	afterKeys := map[string]struct{}{}
	collectJSONKeys(beforeVal, "", beforeKeys)
	collectJSONKeys(afterVal, "", afterKeys)
	for k := range afterKeys {
		if _, ok := beforeKeys[k]; !ok {
			added = append(added, k)
		}
	}
	for k := range beforeKeys {
		if _, ok := afterKeys[k]; !ok {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func collectJSONKeys(v any, prefix string, out map[string]struct{}) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			out[key] = struct{}{}
			collectJSONKeys(val, key, out)
		}
	case []any:
		elemPrefix := prefix + "[]"
		for _, item := range x {
			if _, isMap := item.(map[string]any); isMap {
				collectJSONKeys(item, elemPrefix, out)
			}
		}
	}
}

func newApprovalID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func toReplayHeaders(hs []sendguard.Header) []traffic.ReplayHeader {
	out := make([]traffic.ReplayHeader, 0, len(hs))
	for _, h := range hs {
		out = append(out, traffic.ReplayHeader{Name: h.Name, Value: h.Value})
	}
	return out
}
