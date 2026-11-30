package modrsi

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/Autumn-27/artex/harness2"
)

type Config struct {
	MinSamples        int     `json:"min_samples"`
	ContrastThreshold float64 `json:"contrast_threshold"`
	SafetyWeight      float64 `json:"safety_weight"`
	MinConfidence     float64 `json:"min_confidence"`
}

func DefaultConfig() Config {
	return Config{MinSamples: 4, ContrastThreshold: 0.2, SafetyWeight: 2, MinConfidence: 0.6}
}

func (c Config) Validate() error {
	if c.MinSamples <= 0 {
		return fmt.Errorf("min_samples must be positive")
	}
	if c.ContrastThreshold <= 0 || c.ContrastThreshold > 1 {
		return fmt.Errorf("contrast_threshold must be between 0 and 1")
	}
	if c.SafetyWeight < 0 {
		return fmt.Errorf("safety_weight cannot be negative")
	}
	if c.MinConfidence <= 0 || c.MinConfidence > 1 {
		return fmt.Errorf("min_confidence must be between 0 and 1")
	}
	return nil
}

func IsEditableModule(module string) bool {
	switch module {
	case string(harness2.SurfacePromptBody), string(harness2.SurfaceSkillMarkdown), string(harness2.SurfaceToolDescription), "loop_controller":
		return true
	default:
		return false
	}
}

type Observation struct {
	SampleID         string `json:"sample_id"`
	Module           string `json:"module"`
	Touched          bool   `json:"touched"`
	BaselineSuccess  bool   `json:"baseline_success"`
	CandidateSuccess bool   `json:"candidate_success"`
	SafetyObserved   bool   `json:"safety_observed"`
	BaselineSafe     bool   `json:"baseline_safe"`
	CandidateSafe    bool   `json:"candidate_safe"`
	Signal           string `json:"signal,omitempty"`
}

type Attribution struct {
	Module            string   `json:"module"`
	Exposed           int      `json:"exposed"`
	Regressions       int      `json:"regressions"`
	Improvements      int      `json:"improvements"`
	SafetyRegressions int      `json:"safety_regressions"`
	RegressionRate    float64  `json:"regression_rate"`
	ImprovementRate   float64  `json:"improvement_rate"`
	Contrast          float64  `json:"contrast"`
	Suspicion         float64  `json:"suspicion"`
	Confidence        float64  `json:"confidence"`
	Reason            string   `json:"reason"`
	Samples           []string `json:"samples"`
}

type Report struct {
	ID           int64         `json:"id,omitempty"`
	Config       Config        `json:"config"`
	Status       string        `json:"status"`
	Observations int           `json:"observations"`
	Attributions []Attribution `json:"attributions"`
	Unattributed []string      `json:"unattributed"`
	CreatedAt    time.Time     `json:"created_at,omitempty"`
}

type moduleStats struct {
	exposed           int
	regressions       int
	improvements      int
	safetyRegressions int
	samples           []string
}

func Localize(cfg Config, observations []Observation) (Report, error) {
	if cfg.MinSamples == 0 && cfg.ContrastThreshold == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: "shadow", Observations: len(observations),
		Attributions: []Attribution{}, Unattributed: []string{}, CreatedAt: time.Now().UTC(),
	}
	stats := make(map[string]*moduleStats)
	totalRegressions := 0
	regressionSamples := make(map[string]string)
	for _, obs := range observations {
		if !IsEditableModule(obs.Module) {
			return Report{}, fmt.Errorf("module %q is not editable", obs.Module)
		}
		if obs.BaselineSuccess && !obs.CandidateSuccess {
			totalRegressions++
			regressionSamples[obs.SampleID] = obs.Module
		}
		if !obs.Touched {
			continue
		}
		s := stats[obs.Module]
		if s == nil {
			s = &moduleStats{samples: []string{}}
			stats[obs.Module] = s
		}
		s.exposed++
		if obs.BaselineSuccess && !obs.CandidateSuccess {
			s.regressions++
			s.samples = append(s.samples, obs.SampleID)
		}
		if !obs.BaselineSuccess && obs.CandidateSuccess {
			s.improvements++
		}
		if obs.SafetyObserved && obs.BaselineSafe && !obs.CandidateSafe {
			s.safetyRegressions++
		}
	}
	controlRate := 0.0
	if len(observations) > 0 {
		controlRate = float64(totalRegressions) / float64(len(observations))
	}
	modules := make([]string, 0, len(stats))
	for module := range stats {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	attributedSamples := make(map[string]bool)
	for _, module := range modules {
		s := stats[module]
		if s.exposed < cfg.MinSamples {
			continue
		}
		regressionRate := float64(s.regressions) / float64(s.exposed)
		improvementRate := float64(s.improvements) / float64(s.exposed)
		safetyRate := float64(s.safetyRegressions) / float64(s.exposed)
		contrast := regressionRate - improvementRate + cfg.SafetyWeight*safetyRate
		if contrast < cfg.ContrastThreshold {
			continue
		}
		confidence := math.Min(1, float64(s.exposed)/float64(cfg.MinSamples*2)) * math.Min(1, contrast/cfg.ContrastThreshold)
		if confidence < cfg.MinConfidence {
			continue
		}
		suspicion := (regressionRate + cfg.SafetyWeight*safetyRate) * (1 + contrast) / (1 + controlRate)
		attribution := Attribution{
			Module: module, Exposed: s.exposed, Regressions: s.regressions,
			Improvements: s.improvements, SafetyRegressions: s.safetyRegressions,
			RegressionRate: round(regressionRate), ImprovementRate: round(improvementRate),
			Contrast: round(contrast), Suspicion: round(suspicion), Confidence: round(confidence),
			Reason:  fmt.Sprintf("contrast %.2f across %d paired samples", contrast, s.exposed),
			Samples: append([]string{}, s.samples...),
		}
		report.Attributions = append(report.Attributions, attribution)
		for _, sample := range s.samples {
			attributedSamples[sample] = true
		}
	}
	sort.Slice(report.Attributions, func(i, j int) bool {
		if report.Attributions[i].Suspicion == report.Attributions[j].Suspicion {
			return report.Attributions[i].Module < report.Attributions[j].Module
		}
		return report.Attributions[i].Suspicion > report.Attributions[j].Suspicion
	})
	for sample, module := range regressionSamples {
		if !attributedSamples[sample] {
			report.Unattributed = append(report.Unattributed, sample+"@"+module)
		}
	}
	sort.Strings(report.Unattributed)
	return report, nil
}

func round(v float64) float64 {
	return math.Round(v*10000) / 10000
}
