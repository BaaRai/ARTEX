package vpatch

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

const (
	// MaxRulesConfBytes bounds synthesized ModSecurity SecLang payloads.
	MaxRulesConfBytes = 64 << 10
	// MaxRequestBodyBytes caps the request body inspected in-process by Coraza.
	MaxRequestBodyBytes = 1 << 20
)

// Exchange is a single HTTP request evaluated against candidate SecRules.
type Exchange struct {
	ID      string              `json:"id"`
	Method  string              `json:"method"`
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
	Source  string              `json:"source,omitempty"` // operator_har | captured_baseline | proof | bypass
}

// MatchedRule describes one Coraza rule triggered by an exchange.
type MatchedRule struct {
	ID      int    `json:"id"`
	Message string `json:"message,omitempty"`
	Data    string `json:"data,omitempty"`
}

// EvalResult records the evaluation outcome of one Exchange against a WAF instance.
type EvalResult struct {
	ExchangeID   string        `json:"exchange_id"`
	Method       string        `json:"method,omitempty"`
	URL          string        `json:"url,omitempty"`
	Blocked      bool          `json:"blocked"`
	Status       int           `json:"status,omitempty"`
	MatchedRules []MatchedRule `json:"matched_rules,omitempty"`
}

// ShadowReport summarizes shadow validation of candidate SecRules against both
// exploit proof exchanges (must block) and legitimate baseline corpus (0 FP).
type ShadowReport struct {
	RulesConf            string       `json:"rules_conf"`
	Tested               int          `json:"tested"`
	FalsePositives       int          `json:"false_positives"`
	FalsePositiveSamples []EvalResult `json:"false_positive_samples,omitempty"`
	ProofTested          int          `json:"proof_tested"`
	ProofBlocked         int          `json:"proof_blocked"`
	ProofMissed          []EvalResult `json:"proof_missed,omitempty"`
	CorpusOperatorCount  int          `json:"corpus_operator_count"`
	CorpusCapturedCount  int          `json:"corpus_captured_count"`
	CorpusWarning        string       `json:"corpus_warning,omitempty"`
}

// Passed reports whether every proof exchange was blocked and zero baseline
// exchanges triggered a false positive.
func (r *ShadowReport) Passed() bool {
	if r == nil {
		return false
	}
	return r.FalsePositives == 0 && r.ProofTested > 0 && r.ProofBlocked == r.ProofTested
}

// forbiddenDirectiveRE blocks Coraza/SecLang directives and actions that read
// host files, write logs to disk, or execute external commands.
var forbiddenDirectiveRE = regexp.MustCompile(`(?im)^\s*(include|includeoptional|secauditlog|secauditlogparts|secauditlogtype|secdebuglog|secdatadir|sectmpdir|secuploaddir|secuploadkeepfiles|secstatusengine|seccomponentsignature|secguardianlog|secdefaultaction)\b`)
var forbiddenActionRE = regexp.MustCompile(`(?i)(?:^|[,\s"'])(exec\s*:|@inspectfile\b|@pmfromfile\b|@ipmatchfromfile\b|@rbl\b|@geolookup\b|@gsblookup\b)`)

// SanitizeAndCheckRules validates that rulesConf contains only safe in-memory
// SecRule directives with no host filesystem or command-execution hooks.
func SanitizeAndCheckRules(rulesConf string) (string, error) {
	clean := strings.TrimSpace(rulesConf)
	if clean == "" {
		return "", fmt.Errorf("rules_conf must not be empty")
	}
	if len(clean) > MaxRulesConfBytes {
		return "", fmt.Errorf("rules_conf exceeds maximum size (%d bytes)", MaxRulesConfBytes)
	}
	if m := forbiddenDirectiveRE.FindString(clean); m != "" {
		return "", fmt.Errorf("forbidden ModSecurity directive %q in virtual patch rules", strings.TrimSpace(m))
	}
	if m := forbiddenActionRE.FindString(clean); m != "" {
		return "", fmt.Errorf("forbidden ModSecurity operator/action %q in virtual patch rules", strings.TrimSpace(m))
	}
	if !strings.Contains(strings.ToLower(clean), "secrule") {
		return "", fmt.Errorf("rules_conf must contain at least one SecRule directive")
	}
	return clean, nil
}

// CompileRules compiles ModSecurity SecLang rules into an isolated in-memory
// Coraza WAF instance.
func CompileRules(rulesConf string, detectionOnly bool) (coraza.WAF, error) {
	clean, err := SanitizeAndCheckRules(rulesConf)
	if err != nil {
		return nil, err
	}
	engineMode := "On"
	if detectionOnly {
		engineMode = "DetectionOnly"
	}
	prelude := fmt.Sprintf(
		"SecRuleEngine %s\nSecRequestBodyAccess On\nSecRequestBodyLimit %d\nSecRequestBodyNoFilesLimit %d\nSecRequestBodyLimitAction Reject\n",
		engineMode, MaxRequestBodyBytes, MaxRequestBodyBytes,
	)
	cfg := coraza.NewWAFConfig().WithDirectives(prelude + "\n" + clean)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("compile SecRules: %w", err)
	}
	return waf, nil
}

// EvaluateExchange evaluates one HTTP request through waf in-memory.
func EvaluateExchange(waf coraza.WAF, ex Exchange) (EvalResult, error) {
	res := EvalResult{
		ExchangeID: ex.ID,
		Method:     strings.ToUpper(strings.TrimSpace(ex.Method)),
		URL:        ex.URL,
	}
	if res.Method == "" {
		res.Method = "GET"
	}
	u, err := url.Parse(ex.URL)
	if err != nil {
		return res, fmt.Errorf("parse exchange URL %q: %w", ex.URL, err)
	}
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	host := u.Host

	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	tx.ProcessConnection("127.0.0.1", 50000, "127.0.0.1", 80)
	tx.ProcessURI(uri, res.Method, "HTTP/1.1")

	hasHostHeader := false
	for k, vals := range ex.Headers {
		if strings.EqualFold(k, "Host") {
			hasHostHeader = true
		}
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}
	if !hasHostHeader && host != "" {
		tx.AddRequestHeader("Host", host)
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		res.Blocked = true
		res.Status = it.Status
	}
	if !res.Blocked {
		if len(ex.Body) > 0 {
			body := ex.Body
			if len(body) > MaxRequestBodyBytes {
				body = body[:MaxRequestBodyBytes]
			}
			if it, _, err := tx.WriteRequestBody(body); err == nil && it != nil {
				res.Blocked = true
				res.Status = it.Status
			}
		}
		// Always run ProcessRequestBody so phase:2 rules execute on GET/bodyless requests too.
		if !res.Blocked {
			if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
				res.Blocked = true
				res.Status = it.Status
			}
		}
	}
	for _, mr := range tx.MatchedRules() {
		r := mr.Rule()
		res.MatchedRules = append(res.MatchedRules, MatchedRule{
			ID:      r.ID(),
			Message: mr.Message(),
			Data:    mr.Data(),
		})
	}
	if !res.Blocked && len(res.MatchedRules) > 0 {
		// In DetectionOnly mode, a matched rule is treated as a shadow hit.
		if tx.IsRuleEngineOff() {
			res.Blocked = false
		}
	}
	return res, nil
}

// ValidateShadow compiles rulesConf in enforcement mode in-memory and verifies
// that every exploit proof is blocked while 0 legitimate corpus requests block.
func ValidateShadow(rulesConf string, proofs []Exchange, corpus Corpus) (*ShadowReport, error) {
	clean, err := SanitizeAndCheckRules(rulesConf)
	if err != nil {
		return nil, err
	}
	waf, err := CompileRules(clean, false)
	if err != nil {
		return nil, err
	}
	rep := &ShadowReport{
		RulesConf:           clean,
		ProofTested:         len(proofs),
		Tested:              len(corpus.Exchanges),
		CorpusOperatorCount: corpus.OperatorCount,
		CorpusCapturedCount: corpus.CapturedCount,
		CorpusWarning:       corpus.Warning,
	}
	for _, p := range proofs {
		ev, err := EvaluateExchange(waf, p)
		if err != nil {
			return nil, err
		}
		if ev.Blocked {
			rep.ProofBlocked++
		} else {
			rep.ProofMissed = append(rep.ProofMissed, ev)
		}
	}
	const maxSampleRecords = 10
	for _, ex := range corpus.Exchanges {
		ev, err := EvaluateExchange(waf, ex)
		if err != nil {
			continue
		}
		if ev.Blocked {
			rep.FalsePositives++
			if len(rep.FalsePositiveSamples) < maxSampleRecords {
				rep.FalsePositiveSamples = append(rep.FalsePositiveSamples, ev)
			}
		}
	}
	return rep, nil
}
