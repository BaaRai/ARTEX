package learning

import (
	"math"
	"sort"
	"strings"
)

type Sample struct {
	TaskID, PromptVersion, QualityLabel string
	LocalTokens, ActualTokens, DeltaPct int
	RagEnabled, CacheHit                bool
}

type Insight struct {
	Name, Condition, Action, Status string
	Confidence                      float64
}

func BuildInsight(s Sample) Insight {
	switch {
	case s.DeltaPct > 25:
		return newInsight("reduce_context", "token_delta_high", "enable_rag_or_cache", "shadow", 0.8)
	case s.CacheHit:
		return newInsight("reuse_prompt_cache", "cache_hit", "keep_stable_prefix", "shadow", 0.95)
	case isQualityFailure(s.QualityLabel):
		return newInsight("review_quality", "quality_regression", "inspect_failed_call", "shadow", 0.9)
	default:
		return newInsight("observe", "no_signal", "collect_more_data", "shadow", 0.3)
	}
}

func Evaluate(samples []Sample) []Insight {
	insights := make([]Insight, 0, len(samples))
	for _, sample := range samples {
		insights = append(insights, BuildInsight(sample))
	}
	return aggregateInsights(insights)
}

func CanPromote(insights []Insight, minConfidence float64) bool {
	if len(insights) == 0 {
		return false
	}
	if minConfidence <= 0 {
		minConfidence = 0.85
	}
	for _, insight := range insights {
		if insight.Status != "shadow" || insight.Confidence < minConfidence {
			return false
		}
	}
	return true
}

func Promote(insights []Insight) []Insight {
	if insights == nil {
		return nil
	}
	out := make([]Insight, len(insights))
	for i, insight := range insights {
		insight.Status = "promoted"
		out[i] = insight
	}
	return out
}

func newInsight(name, condition, action, status string, confidence float64) Insight {
	return Insight{
		Name:       name,
		Condition:  condition,
		Action:     action,
		Status:     status,
		Confidence: math.Round(confidence*100) / 100,
	}
}

func isQualityFailure(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" {
		return false
	}
	for _, token := range []string{"fail", "regress", "poor", "bad", "degraded"} {
		if strings.Contains(label, token) {
			return true
		}
	}
	return false
}

func aggregateInsights(insights []Insight) []Insight {
	byName := make(map[string]Insight, len(insights))
	for _, insight := range insights {
		current, ok := byName[insight.Name]
		if !ok || insight.Confidence > current.Confidence {
			byName[insight.Name] = insight
		}
	}
	out := make([]Insight, 0, len(byName))
	for _, insight := range byName {
		out = append(out, insight)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}
