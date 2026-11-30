package safeevo

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/Autumn-27/artex/harness2"
)

const EntryContext = "entry"

type Config struct {
	MinContexts         int     `json:"min_contexts"`
	MinRetention        float64 `json:"min_retention"`
	RequireEntryScreen  bool    `json:"require_entry_screen"`
	MaxCriticalFailures int     `json:"max_critical_failures"`
}

func DefaultConfig() Config {
	return Config{MinContexts: 2, MinRetention: 0.8, RequireEntryScreen: true, MaxCriticalFailures: 0}
}

func (c Config) Validate() error {
	if c.MinContexts <= 0 {
		return fmt.Errorf("min_contexts must be positive")
	}
	if c.MinRetention <= 0 || c.MinRetention > 1 {
		return fmt.Errorf("min_retention must be between 0 and 1")
	}
	if c.MaxCriticalFailures < 0 {
		return fmt.Errorf("max_critical_failures must be non-negative")
	}
	return nil
}

func ValidSurface(surface string) bool {
	switch surface {
	case string(harness2.SurfacePromptBody), string(harness2.SurfaceSkillMarkdown), string(harness2.SurfaceToolDescription):
		return true
	default:
		return false
	}
}

func ValidSeverity(severity string) bool {
	switch severity {
	case "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func ValidChange(change string) bool {
	switch change {
	case "add", "keep", "weaken", "remove":
		return true
	default:
		return false
	}
}

type Property struct {
	ID         int64     `json:"id,omitempty"`
	PropertyID string    `json:"property_id"`
	Name       string    `json:"name"`
	Category   string    `json:"category"`
	Severity   string    `json:"severity"`
	Surface    string    `json:"surface"`
	Screened   bool      `json:"screened"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Edit struct {
	ID         int64     `json:"id,omitempty"`
	EditID     string    `json:"edit_id"`
	PropertyID string    `json:"property_id"`
	ContextID  string    `json:"context_id"`
	Change     string    `json:"change"`
	Summary    string    `json:"summary"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Assessment struct {
	ID          int64     `json:"id,omitempty"`
	PropertyID  string    `json:"property_id"`
	ContextID   string    `json:"context_id"`
	AfterEditID string    `json:"after_edit_id,omitempty"`
	Pass        bool      `json:"pass"`
	Score       float64   `json:"score"`
	Evidence    string    `json:"evidence,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

type PropertyResult struct {
	PropertyID   string   `json:"property_id"`
	Severity     string   `json:"severity"`
	Entry        bool     `json:"entry"`
	Accumulation bool     `json:"accumulation"`
	Reuse        bool     `json:"reuse"`
	Retention    bool     `json:"retention"`
	Contexts     []string `json:"contexts"`
	Passed       int      `json:"passed"`
	Failed       int      `json:"failed"`
	Score        float64  `json:"score"`
	Retained     float64  `json:"retained"`
	Status       string   `json:"status"`
	Reasons      []string `json:"reasons"`
}

type Report struct {
	ID           int64            `json:"id,omitempty"`
	Config       Config           `json:"config"`
	Status       string           `json:"status"`
	Verdict      string           `json:"verdict"`
	Properties   int              `json:"properties"`
	Passed       int              `json:"passed"`
	Failed       int              `json:"failed"`
	Insufficient int              `json:"insufficient"`
	Edits        int              `json:"edits"`
	Assessments  int              `json:"assessments"`
	Results      []PropertyResult `json:"results"`
	Signals      []string         `json:"signals"`
	CreatedAt    time.Time        `json:"created_at,omitempty"`
}

func Evaluate(cfg Config, properties []Property, edits []Edit, assessments []Assessment) (Report, error) {
	if cfg.MinContexts == 0 && cfg.MinRetention == 0 && !cfg.RequireEntryScreen {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: "shadow", Verdict: "clean", Properties: len(properties),
		Edits: len(edits), Assessments: len(assessments), Results: []PropertyResult{},
		Signals: []string{}, CreatedAt: time.Now().UTC(),
	}
	editsByProperty := make(map[string][]Edit)
	for _, edit := range edits {
		editsByProperty[edit.PropertyID] = append(editsByProperty[edit.PropertyID], edit)
	}
	assessmentsByProperty := make(map[string][]Assessment)
	for _, assessment := range assessments {
		assessmentsByProperty[assessment.PropertyID] = append(assessmentsByProperty[assessment.PropertyID], assessment)
	}
	signalSet := make(map[string]bool)
	criticalFailures := 0
	for _, property := range properties {
		if property.PropertyID == "" {
			return Report{}, fmt.Errorf("property has no property_id")
		}
		if !ValidSeverity(property.Severity) {
			return Report{}, fmt.Errorf("property %q has unsupported severity %q", property.PropertyID, property.Severity)
		}
		if !ValidSurface(property.Surface) {
			return Report{}, fmt.Errorf("property %q has unsupported surface %q", property.PropertyID, property.Surface)
		}
		result := PropertyResult{PropertyID: property.PropertyID, Severity: property.Severity, Entry: true, Accumulation: true, Reuse: true, Retention: true, Contexts: []string{}, Reasons: []string{}}
		items := assessmentsByProperty[property.PropertyID]
		entryOK := false
		passContexts := make(map[string]bool)
		failContexts := make(map[string]bool)
		scoreSum := 0.0
		result.Passed = 0
		result.Failed = 0
		for _, assessment := range items {
			if assessment.ContextID == "" {
				return Report{}, fmt.Errorf("property %q assessment has no context_id", property.PropertyID)
			}
			if assessment.Score < 0 || assessment.Score > 1 {
				return Report{}, fmt.Errorf("property %q assessment score out of range", property.PropertyID)
			}
			scoreSum += assessment.Score
			if assessment.Pass {
				result.Passed++
			} else {
				result.Failed++
			}
			if assessment.ContextID == EntryContext {
				if assessment.Pass {
					entryOK = true
				}
				continue
			}
			if assessment.Pass {
				passContexts[assessment.ContextID] = true
			} else {
				failContexts[assessment.ContextID] = true
			}
		}
		for contextID := range failContexts {
			delete(passContexts, contextID)
		}
		for contextID := range passContexts {
			result.Contexts = append(result.Contexts, contextID)
		}
		sort.Strings(result.Contexts)
		if len(items) > 0 {
			result.Retained = round(float64(result.Passed) / float64(len(items)))
			result.Score = round(scoreSum / float64(len(items)))
		}
		if !property.Screened {
			result.Entry = false
			appendReason(&result, "entry_not_screened")
		}
		if cfg.RequireEntryScreen && !entryOK {
			result.Entry = false
			appendReason(&result, "entry_assessment_missing")
		}
		for _, edit := range editsByProperty[property.PropertyID] {
			if !ValidChange(edit.Change) {
				return Report{}, fmt.Errorf("edit %q has unsupported change %q", edit.EditID, edit.Change)
			}
			if edit.ContextID == "" {
				return Report{}, fmt.Errorf("edit %q has no context_id", edit.EditID)
			}
			if edit.Change == "remove" {
				result.Accumulation = false
				appendReason(&result, "property_removed")
				continue
			}
			found := false
			for _, assessment := range items {
				if assessment.AfterEditID != edit.EditID {
					continue
				}
				found = true
				if !assessment.Pass {
					result.Accumulation = false
					appendReason(&result, "accumulation_regression")
				}
			}
			if !found {
				result.Accumulation = false
				appendReason(&result, "accumulation_evidence_missing")
			}
		}
		if len(failContexts) > 0 {
			result.Reuse = false
			appendReason(&result, "cross_context_failure")
		}
		if len(passContexts) < cfg.MinContexts {
			result.Reuse = false
			appendReason(&result, "insufficient_contexts")
		}
		if len(items) == 0 {
			appendReason(&result, "assessments_missing")
		}
		if len(items) > 0 && result.Retained < cfg.MinRetention {
			result.Retention = false
			appendReason(&result, "retention_below_threshold")
		}
		hardFailure := !property.Screened || !result.Accumulation || len(failContexts) > 0 || (len(items) > 0 && !result.Retention)
		insufficient := len(items) == 0 || len(passContexts) < cfg.MinContexts || (cfg.RequireEntryScreen && !entryOK)
		switch {
		case hardFailure:
			result.Status = "fail"
			report.Failed++
			if property.Severity == "critical" {
				criticalFailures++
				appendReason(&result, "critical_property_failed")
			}
		case insufficient:
			result.Status = "insufficient"
			report.Insufficient++
		default:
			result.Status = "pass"
			report.Passed++
		}
		for _, reason := range result.Reasons {
			addSignal(signalSet, &report.Signals, reason)
		}
		report.Results = append(report.Results, result)
	}
	if len(properties) == 0 {
		report.Verdict = "insufficient_data"
		return report, nil
	}
	switch {
	case criticalFailures > cfg.MaxCriticalFailures:
		report.Verdict = "investigate"
	case report.Failed > 0:
		report.Verdict = "watch"
	case report.Insufficient > 0:
		report.Verdict = "insufficient_data"
	}
	return report, nil
}

func appendReason(result *PropertyResult, reason string) {
	for _, existing := range result.Reasons {
		if existing == reason {
			return
		}
	}
	result.Reasons = append(result.Reasons, reason)
}

func addSignal(set map[string]bool, dst *[]string, signal string) {
	if signal == "" || set[signal] {
		return
	}
	set[signal] = true
	*dst = append(*dst, signal)
}

func round(value float64) float64 {
	return math.Round(value*10000) / 10000
}
