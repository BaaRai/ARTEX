package vpatch

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	DefaultMaxLoopRounds = 5
	HardMaxLoopRounds    = 10
)

// RetestOutcome is the result of one live bypass/retest round run through the
// ephemeral Coraza ProxyShim.
type RetestOutcome struct {
	Verdict  string     `json:"verdict"` // fixed | reproduced | inconclusive
	Bypasses []Exchange `json:"bypasses,omitempty"`
	Notes    string     `json:"notes,omitempty"`
}

// Retester executes verification / bypass probes against proxyBaseURL.
type Retester interface {
	Retest(ctx context.Context, proxyBaseURL string, round int) (RetestOutcome, error)
}

// IterationRecord captures the full audit record of one convergence round.
type IterationRecord struct {
	Round     int            `json:"round"`
	RulesConf string         `json:"rules_conf"`
	Shadow    *ShadowReport  `json:"shadow,omitempty"`
	Retest    *RetestOutcome `json:"retest,omitempty"`
	Notes     string         `json:"notes,omitempty"`
}

// LoopConfig configures RunConvergenceLoop.
type LoopConfig struct {
	FindingID    int64
	Title        string
	VulnClass    string
	Severity     string
	Summary      string
	UpstreamURL  string
	Proofs       []Exchange
	Corpus       Corpus
	InitialRules string // optional operator-provided rules tested on round 1 before synthesis
	MaxRounds    int
	Synthesizer  Synthesizer
	Retester     Retester
	Transport    http.RoundTripper // optional authorized/sandboxed upstream transport
	OnIteration  func(IterationRecord)
}

// LoopResult is the terminal outcome of RunConvergenceLoop.
type LoopResult struct {
	Status         string            `json:"status"` // verified | exhausted | failed | cancelled
	FinalRulesConf string            `json:"final_rules_conf,omitempty"`
	Iterations     []IterationRecord `json:"iterations"`
	Error          string            `json:"error,omitempty"`
}

// RunConvergenceLoop executes the closed-loop virtual-patching workflow:
// synthesize -> Coraza shadow 0% FP gate -> ephemeral Coraza shim + retester ->
// iterate on false positives or bypasses up to MaxRounds.
func RunConvergenceLoop(ctx context.Context, cfg LoopConfig) (*LoopResult, error) {
	if len(cfg.Proofs) == 0 {
		return nil, fmt.Errorf("at least one bound proof exchange is required")
	}
	maxRounds := cfg.MaxRounds
	if maxRounds <= 0 {
		maxRounds = DefaultMaxLoopRounds
	}
	if maxRounds > HardMaxLoopRounds {
		maxRounds = HardMaxLoopRounds
	}
	res := &LoopResult{Status: "exhausted"}

	var (
		priorRules string
		lastFPs    []EvalResult
		bypasses   []Exchange
		allProofs  = append([]Exchange(nil), cfg.Proofs...)
	)

	for round := 1; round <= maxRounds; round++ {
		if err := ctx.Err(); err != nil {
			res.Status = "cancelled"
			res.Error = err.Error()
			return res, err
		}

		var rules string
		var err error
		if round == 1 && strings.TrimSpace(cfg.InitialRules) != "" {
			rules, err = SanitizeAndCheckRules(cfg.InitialRules)
		} else {
			if cfg.Synthesizer == nil {
				res.Status = "failed"
				res.Error = "no synthesizer configured for virtual patch generation"
				return res, fmt.Errorf("%s", res.Error)
			}
			rules, err = cfg.Synthesizer.Synthesize(ctx, SynthesisInput{
				FindingID:      cfg.FindingID,
				Title:          cfg.Title,
				VulnClass:      cfg.VulnClass,
				Severity:       cfg.Severity,
				Summary:        cfg.Summary,
				Round:          round,
				Proofs:         allProofs,
				PriorRules:     priorRules,
				FalsePositives: lastFPs,
				Bypasses:       bypasses,
			})
		}
		if err != nil {
			rec := IterationRecord{Round: round, Notes: "synthesis/validation failed: " + err.Error()}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			continue
		}
		priorRules = rules

		shadow, err := ValidateShadow(rules, allProofs, cfg.Corpus)
		if err != nil {
			rec := IterationRecord{Round: round, RulesConf: rules, Notes: "shadow evaluation error: " + err.Error()}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			continue
		}
		if !shadow.Passed() {
			lastFPs = shadow.FalsePositiveSamples
			note := fmt.Sprintf("shadow gate rejected: fp=%d/%d, proofs_blocked=%d/%d",
				shadow.FalsePositives, shadow.Tested, shadow.ProofBlocked, shadow.ProofTested)
			rec := IterationRecord{Round: round, RulesConf: rules, Shadow: shadow, Notes: note}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			continue
		}
		// Shadow 0% FP gate passed.
		lastFPs = nil

		// If no live retester or upstream URL is configured, shadow verification completes the run.
		if cfg.Retester == nil || strings.TrimSpace(cfg.UpstreamURL) == "" {
			rec := IterationRecord{
				Round:     round,
				RulesConf: rules,
				Shadow:    shadow,
				Retest:    &RetestOutcome{Verdict: "fixed", Notes: "shadow-only verification passed (0 FP, all proofs blocked)"},
				Notes:     "verified (shadow-only)",
			}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			res.Status = "verified"
			res.FinalRulesConf = rules
			return res, nil
		}

		shim, err := NewProxyShim(cfg.UpstreamURL, rules, cfg.Transport)
		if err != nil {
			rec := IterationRecord{Round: round, RulesConf: rules, Shadow: shadow, Notes: "proxy shim start failed: " + err.Error()}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			continue
		}
		outcome, rerr := cfg.Retester.Retest(ctx, shim.URL(), round)
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = shim.Close(shutCtx)
		cancel()

		if rerr != nil {
			rec := IterationRecord{Round: round, RulesConf: rules, Shadow: shadow, Notes: "retest failed: " + rerr.Error()}
			res.Iterations = append(res.Iterations, rec)
			if cfg.OnIteration != nil {
				cfg.OnIteration(rec)
			}
			continue
		}
		verdict := strings.ToLower(strings.TrimSpace(outcome.Verdict))
		outcome.Verdict = verdict
		rec := IterationRecord{
			Round:     round,
			RulesConf: rules,
			Shadow:    shadow,
			Retest:    &outcome,
			Notes:     outcome.Notes,
		}
		res.Iterations = append(res.Iterations, rec)
		if cfg.OnIteration != nil {
			cfg.OnIteration(rec)
		}
		if verdict == "fixed" && len(outcome.Bypasses) == 0 {
			res.Status = "verified"
			res.FinalRulesConf = rules
			return res, nil
		}
		if len(outcome.Bypasses) > 0 {
			bypasses = outcome.Bypasses
			allProofs = append(allProofs, outcome.Bypasses...)
		}
	}

	return res, nil
}
