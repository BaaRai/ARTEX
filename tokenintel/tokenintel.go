package tokenintel

import (
	"crypto/sha256"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

const promptVersionPrefixLen = 12

func EstimateTokens(parts ...string) int {
	total := 0
	for _, part := range parts {
		runes := utf8.RuneCountInString(part)
		words := len(strings.Fields(part))
		total += (runes+3)/4 + (words+9)/10
	}
	return total
}

type Diff struct {
	ActualIn  int
	ActualOut int
	LocalIn   int
	LocalOut  int
	DeltaIn   int
	DeltaOut  int
	DeltaPct  float64
	SavingPct float64
}

func ComputeDiff(actualIn, actualOut, localIn, localOut, baselineIn, baselineOut int) Diff {
	actualTotal := actualIn + actualOut
	localTotal := localIn + localOut
	baselineTotal := baselineIn + baselineOut

	d := Diff{
		ActualIn:  actualIn,
		ActualOut: actualOut,
		LocalIn:   localIn,
		LocalOut:  localOut,
		DeltaIn:   actualIn - localIn,
		DeltaOut:  actualOut - localOut,
	}
	if localTotal > 0 {
		d.DeltaPct = round2(float64(actualTotal-localTotal) / float64(localTotal) * 100)
	}
	if baselineTotal > 0 {
		d.SavingPct = round2(float64(baselineTotal-actualTotal) / float64(baselineTotal) * 100)
	}
	return d
}

func EstimateSavedTokens(baseline, actual int) int {
	if baseline <= actual {
		return 0
	}
	return baseline - actual
}

type QualityLabel string

const (
	QualitySuccess       QualityLabel = "success"
	QualityPartial       QualityLabel = "partial"
	QualityFailure       QualityLabel = "failure"
	QualityCacheHit      QualityLabel = "cache_hit"
	QualityRagHit        QualityLabel = "rag_hit"
	QualityToolError     QualityLabel = "tool_error"
	QualityHumanApproved QualityLabel = "human_approved"
)

func QualityScore(label QualityLabel) float64 {
	switch label {
	case QualitySuccess, QualityHumanApproved:
		return 1
	case QualityPartial, QualityCacheHit, QualityRagHit:
		return 0.5
	default:
		return 0
	}
}

func PromptVersion(model string, tools int, systemLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", model, tools, systemLen)))
	return fmt.Sprintf("%x", sum[:])[:promptVersionPrefixLen]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
