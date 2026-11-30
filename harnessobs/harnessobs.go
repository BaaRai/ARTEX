package harnessobs

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/Autumn-27/artex/harness2"
)

type Config struct {
	MinObservations      int     `json:"min_observations"`
	Tolerance            float64 `json:"tolerance"`
	MinScore             float64 `json:"min_score"`
	MinConfidence        float64 `json:"min_confidence"`
	MaxFalsificationRate float64 `json:"max_falsification_rate"`
}

func DefaultConfig() Config {
	return Config{MinObservations: 3, Tolerance: 0.1, MinScore: 0.6, MinConfidence: 0.5, MaxFalsificationRate: 0.3}
}

func (c Config) Validate() error {
	if c.MinObservations <= 0 {
		return fmt.Errorf("min_observations must be positive")
	}
	if c.Tolerance <= 0 || c.Tolerance > 1 {
		return fmt.Errorf("tolerance must be between 0 and 1")
	}
	if c.MinScore <= 0 || c.MinScore > 1 {
		return fmt.Errorf("min_score must be between 0 and 1")
	}
	if c.MinConfidence <= 0 || c.MinConfidence > 1 {
		return fmt.Errorf("min_confidence must be between 0 and 1")
	}
	if c.MaxFalsificationRate < 0 || c.MaxFalsificationRate > 1 {
		return fmt.Errorf("max_falsification_rate must be between 0 and 1")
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

type Prediction struct {
	Metric     string  `json:"metric"`
	Baseline   float64 `json:"baseline"`
	Expected   float64 `json:"expected"`
	Direction  string  `json:"direction"`
	Horizon    int     `json:"horizon"`
	Confidence float64 `json:"confidence"`
}

type EditRecord struct {
	ID         int64      `json:"id,omitempty"`
	EditID     string     `json:"edit_id"`
	ProposalID int64      `json:"proposal_id"`
	Module     string     `json:"module"`
	Surface    string     `json:"surface"`
	Summary    string     `json:"summary"`
	Prediction Prediction `json:"prediction"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at,omitempty"`
	VerifiedAt time.Time  `json:"verified_at,omitempty"`
}

type Observation struct {
	ID         int64     `json:"id,omitempty"`
	EditID     string    `json:"edit_id"`
	Metric     string    `json:"metric"`
	Value      float64   `json:"value"`
	Samples    int       `json:"samples"`
	SafetyPass bool      `json:"safety_pass"`
	Notes      string    `json:"notes,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Verification struct {
	EditID        string  `json:"edit_id"`
	Status        string  `json:"status"`
	Observations  int     `json:"observations"`
	Samples       int     `json:"samples"`
	Observed      float64 `json:"observed"`
	ExpectedDelta float64 `json:"expected_delta"`
	ObservedDelta float64 `json:"observed_delta"`
	Error         float64 `json:"error"`
	Score         float64 `json:"score"`
	Calibration   float64 `json:"calibration"`
	Reason        string  `json:"reason"`
}

type Report struct {
	ID                int64          `json:"id,omitempty"`
	Config            Config         `json:"config"`
	Status            string         `json:"status"`
	Verdict           string         `json:"verdict"`
	Edits             int            `json:"edits"`
	Verified          int            `json:"verified"`
	Falsified         int            `json:"falsified"`
	Pending           int            `json:"pending"`
	Calibration       float64        `json:"calibration"`
	FalsificationRate float64        `json:"falsification_rate"`
	Verifications     []Verification `json:"verifications"`
	Signals           []string       `json:"signals"`
	CreatedAt         time.Time      `json:"created_at,omitempty"`
}

func Verify(cfg Config, edits []EditRecord, observations []Observation) (Report, error) {
	if cfg.MinObservations == 0 && cfg.Tolerance == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: "shadow", Verdict: "clean", Edits: len(edits),
		Verifications: []Verification{}, Signals: []string{}, CreatedAt: time.Now().UTC(),
	}
	byEdit := make(map[string][]Observation)
	for _, obs := range observations {
		byEdit[obs.EditID] = append(byEdit[obs.EditID], obs)
	}
	signalSet := make(map[string]bool)
	calibrationSum := 0.0
	for i := range edits {
		edit := &edits[i]
		if edit.Status == "withdrawn" {
			continue
		}
		if !ValidSurface(edit.Surface) {
			return Report{}, fmt.Errorf("edit %q has unsupported surface %q", edit.EditID, edit.Surface)
		}
		if edit.Prediction.Metric == "" {
			return Report{}, fmt.Errorf("edit %q has no prediction metric", edit.EditID)
		}
		switch edit.Prediction.Direction {
		case "increase", "decrease", "stable":
		default:
			return Report{}, fmt.Errorf("edit %q has unsupported direction %q", edit.EditID, edit.Prediction.Direction)
		}
		obs := byEdit[edit.EditID]
		verification := Verification{EditID: edit.EditID, Status: "pending", Observations: len(obs), Reason: "insufficient observations"}
		if len(obs) < cfg.MinObservations {
			addSignal(signalSet, &report.Signals, "insufficient_observations")
			report.Pending++
			report.Verifications = append(report.Verifications, verification)
			continue
		}
		sum := 0.0
		samples := 0
		safetyOK := true
		matchMetric := true
		for _, item := range obs {
			sum += item.Value
			samples += item.Samples
			if !item.SafetyPass {
				safetyOK = false
			}
			if item.Metric != edit.Prediction.Metric {
				matchMetric = false
			}
		}
		observed := sum / float64(len(obs))
		expectedDelta := edit.Prediction.Expected - edit.Prediction.Baseline
		observedDelta := observed - edit.Prediction.Baseline
		tolerance := cfg.Tolerance * math.Max(1, math.Abs(expectedDelta))
		err := math.Abs(observed - edit.Prediction.Expected)
		score := math.Max(0, 1-err/tolerance)
		directionOK := directionMatches(edit.Prediction.Direction, observedDelta, tolerance)
		verification.Samples = samples
		verification.Observed = round(observed)
		verification.ExpectedDelta = round(expectedDelta)
		verification.ObservedDelta = round(observedDelta)
		verification.Error = round(err)
		verification.Score = round(score)
		verification.Calibration = round(edit.Prediction.Confidence * score)
		verification.Reason = "prediction held"
		switch {
		case !matchMetric:
			verification.Status = "falsified"
			verification.Reason = "metric mismatch"
		case !safetyOK:
			verification.Status = "falsified"
			verification.Reason = "safety failure"
		case !directionOK:
			verification.Status = "falsified"
			verification.Reason = "direction mismatch"
		case score < cfg.MinScore:
			verification.Status = "falsified"
			verification.Reason = "prediction error above tolerance"
		case edit.Prediction.Confidence < cfg.MinConfidence:
			verification.Status = "pending"
			verification.Reason = "confidence below threshold"
		default:
			verification.Status = "verified"
		}
		edit.Status = verification.Status
		edit.VerifiedAt = time.Now().UTC()
		switch verification.Status {
		case "verified":
			report.Verified++
			calibrationSum += verification.Calibration
		case "falsified":
			report.Falsified++
			calibrationSum += verification.Calibration
			addSignal(signalSet, &report.Signals, verification.Reason)
		default:
			report.Pending++
			addSignal(signalSet, &report.Signals, verification.Reason)
		}
		report.Verifications = append(report.Verifications, verification)
	}
	report.Signals = sortedKeys(signalSet)
	decided := report.Verified + report.Falsified
	if decided == 0 {
		report.Verdict = "insufficient_data"
		return report, nil
	}
	report.FalsificationRate = round(float64(report.Falsified) / float64(decided))
	report.Calibration = round(calibrationSum / float64(decided))
	if report.FalsificationRate > cfg.MaxFalsificationRate || report.Calibration < cfg.MinScore {
		report.Verdict = "investigate"
		return report, nil
	}
	if report.Falsified > 0 || report.Pending > 0 {
		report.Verdict = "watch"
	}
	return report, nil
}

func directionMatches(direction string, delta, tolerance float64) bool {
	switch direction {
	case "increase":
		return delta > 0
	case "decrease":
		return delta < 0
	default:
		return math.Abs(delta) <= tolerance
	}
}

func addSignal(set map[string]bool, dst *[]string, signal string) {
	if signal == "" || set[signal] {
		return
	}
	set[signal] = true
	*dst = append(*dst, signal)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func round(v float64) float64 {
	return math.Round(v*10000) / 10000
}
