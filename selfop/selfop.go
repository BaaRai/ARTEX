package selfop

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type Config struct {
	MinInstances      int     `json:"min_instances"`
	MinConsensus      int     `json:"min_consensus"`
	MinConsensusRatio float64 `json:"min_consensus_ratio"`
	MinGradientMass   float64 `json:"min_gradient_mass"`
	ConvergenceWindow int     `json:"convergence_window"`
}

func DefaultConfig() Config {
	return Config{MinInstances: 3, MinConsensus: 2, MinConsensusRatio: 0.6, MinGradientMass: 0.05, ConvergenceWindow: 2}
}

func (c Config) Validate() error {
	if c.MinInstances <= 0 {
		return fmt.Errorf("min_instances must be positive")
	}
	if c.MinConsensus <= 0 {
		return fmt.Errorf("min_consensus must be positive")
	}
	if c.MinConsensusRatio <= 0 || c.MinConsensusRatio > 1 {
		return fmt.Errorf("min_consensus_ratio must be between 0 and 1")
	}
	if c.MinGradientMass < 0 || c.MinGradientMass > 1 {
		return fmt.Errorf("min_gradient_mass must be between 0 and 1")
	}
	if c.ConvergenceWindow <= 0 {
		return fmt.Errorf("convergence_window must be positive")
	}
	return nil
}

func ValidArtifact(artifact string) bool {
	switch artifact {
	case "instructions", "skill", "reference":
		return true
	default:
		return false
	}
}

func ValidDirection(direction string) bool {
	switch direction {
	case "add", "clarify", "rephrase", "remove", "reinforce":
		return true
	default:
		return false
	}
}

type ContextVersion struct {
	ID          int64     `json:"id,omitempty"`
	VersionID   string    `json:"version_id"`
	Artifact    string    `json:"artifact"`
	Name        string    `json:"name"`
	ContentHash string    `json:"content_hash,omitempty"`
	Note        string    `json:"note,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

type Instance struct {
	ID          int64     `json:"id,omitempty"`
	InstanceID  string    `json:"instance_id"`
	TaskID      string    `json:"task_id"`
	VersionID   string    `json:"version_id"`
	Artifact    string    `json:"artifact"`
	Success     bool      `json:"success"`
	Score       float64   `json:"score"`
	FailureKind string    `json:"failure_kind,omitempty"`
	Trajectory  string    `json:"trajectory,omitempty"`
	Evaluator   string    `json:"evaluator,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

type Gradient struct {
	ID         int64     `json:"id,omitempty"`
	GradientID string    `json:"gradient_id"`
	InstanceID string    `json:"instance_id"`
	VersionID  string    `json:"version_id"`
	Artifact   string    `json:"artifact"`
	Target     string    `json:"target"`
	Direction  string    `json:"direction"`
	Strength   float64   `json:"strength"`
	ClusterKey string    `json:"cluster_key,omitempty"`
	Evidence   string    `json:"evidence,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Candidate struct {
	ClusterKey string   `json:"cluster_key"`
	Artifact   string   `json:"artifact"`
	Target     string   `json:"target"`
	Direction  string   `json:"direction"`
	Support    int      `json:"support"`
	Instances  []string `json:"instances"`
	Consensus  float64  `json:"consensus"`
	Strength   float64  `json:"strength"`
	Rank       float64  `json:"rank"`
	Status     string   `json:"status"`
}

type Report struct {
	ID              int64       `json:"id,omitempty"`
	Config          Config      `json:"config"`
	Status          string      `json:"status"`
	Verdict         string      `json:"verdict"`
	Instances       int         `json:"instances"`
	Versions        int         `json:"versions"`
	Gradients       int         `json:"gradients"`
	Candidates      []Candidate `json:"candidates"`
	GradientsLedger []Gradient  `json:"gradients_ledger"`
	MassSeries      []float64   `json:"mass_series"`
	Converged       bool        `json:"converged"`
	StopAt          string      `json:"stop_at,omitempty"`
	Signals         []string    `json:"signals"`
	CreatedAt       time.Time   `json:"created_at,omitempty"`
}

func Derive(instance Instance) ([]Gradient, error) {
	if instance.InstanceID == "" {
		return nil, fmt.Errorf("instance has no instance_id")
	}
	if !ValidArtifact(instance.Artifact) {
		return nil, fmt.Errorf("instance %q has unsupported artifact %q", instance.InstanceID, instance.Artifact)
	}
	if instance.Score < 0 || instance.Score > 1 {
		return nil, fmt.Errorf("instance %q score out of range", instance.InstanceID)
	}
	if instance.Success {
		return nil, nil
	}
	artifact, target, direction := route(instance.FailureKind)
	strength := 0.5 + (1-instance.Score)*0.5
	key := clusterKey(artifact, target, direction)
	evidence := instance.Evaluator
	if evidence == "" {
		evidence = instance.Trajectory
	}
	gradient := Gradient{
		GradientID: instance.InstanceID + ":" + key,
		InstanceID: instance.InstanceID,
		VersionID:  instance.VersionID,
		Artifact:   artifact,
		Target:     target,
		Direction:  direction,
		Strength:   round(strength),
		ClusterKey: key,
		Evidence:   evidence,
		CreatedAt:  time.Now().UTC(),
	}
	return []Gradient{gradient}, nil
}

func Analyze(cfg Config, versions []ContextVersion, instances []Instance, supplied []Gradient) (Report, error) {
	if cfg.MinInstances == 0 && cfg.MinConsensus == 0 && cfg.ConvergenceWindow == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: "shadow", Verdict: "clean", Instances: len(instances),
		Versions: len(versions), Candidates: []Candidate{}, GradientsLedger: []Gradient{},
		MassSeries: []float64{}, Signals: []string{}, CreatedAt: time.Now().UTC(),
	}
	for _, version := range versions {
		if !ValidArtifact(version.Artifact) {
			return Report{}, fmt.Errorf("version %q has unsupported artifact %q", version.VersionID, version.Artifact)
		}
	}
	ledger := make([]Gradient, 0, len(supplied)+len(instances))
	seenGradients := make(map[string]bool)
	add := func(gradient Gradient) error {
		if gradient.InstanceID == "" {
			return fmt.Errorf("gradient has no instance_id")
		}
		if !ValidArtifact(gradient.Artifact) {
			return fmt.Errorf("gradient %q has unsupported artifact %q", gradient.GradientID, gradient.Artifact)
		}
		if !ValidDirection(gradient.Direction) {
			return fmt.Errorf("gradient %q has unsupported direction %q", gradient.GradientID, gradient.Direction)
		}
		if gradient.Strength < 0 || gradient.Strength > 1 {
			return fmt.Errorf("gradient %q strength out of range", gradient.GradientID)
		}
		if strings.TrimSpace(gradient.Target) == "" {
			return fmt.Errorf("gradient %q has no target", gradient.GradientID)
		}
		gradient.Target = strings.ToLower(strings.TrimSpace(gradient.Target))
		if gradient.ClusterKey == "" {
			gradient.ClusterKey = clusterKey(gradient.Artifact, gradient.Target, gradient.Direction)
		}
		dedupe := gradient.InstanceID + ":" + gradient.ClusterKey
		if seenGradients[dedupe] {
			return nil
		}
		seenGradients[dedupe] = true
		if gradient.GradientID == "" {
			gradient.GradientID = dedupe
		}
		gradient.Strength = round(gradient.Strength)
		ledger = append(ledger, gradient)
		return nil
	}
	for _, instance := range instances {
		derived, err := Derive(instance)
		if err != nil {
			return Report{}, err
		}
		for _, gradient := range derived {
			if err := add(gradient); err != nil {
				return Report{}, err
			}
		}
	}
	for _, gradient := range supplied {
		if err := add(gradient); err != nil {
			return Report{}, err
		}
	}
	type clusterState struct {
		candidate Candidate
		streak    float64
	}
	clusters := make(map[string]*clusterState)
	for _, gradient := range ledger {
		state := clusters[gradient.ClusterKey]
		if state == nil {
			state = &clusterState{candidate: Candidate{
				ClusterKey: gradient.ClusterKey,
				Artifact:   gradient.Artifact,
				Target:     gradient.Target,
				Direction:  gradient.Direction,
				Instances:  []string{},
			}}
			clusters[gradient.ClusterKey] = state
		}
		seenInstance := false
		for _, id := range state.candidate.Instances {
			if id == gradient.InstanceID {
				seenInstance = true
				break
			}
		}
		if !seenInstance {
			state.candidate.Instances = append(state.candidate.Instances, gradient.InstanceID)
		}
		state.streak += gradient.Strength
	}
	instanceMass := make(map[string]float64)
	for _, gradient := range ledger {
		instanceMass[gradient.InstanceID] += gradient.Strength
	}
	for _, instance := range instances {
		report.MassSeries = append(report.MassSeries, round(instanceMass[instance.InstanceID]))
	}
	window := cfg.ConvergenceWindow
	if len(report.MassSeries) >= window && window > 0 {
		quiet := true
		for _, mass := range report.MassSeries[len(report.MassSeries)-window:] {
			if mass > cfg.MinGradientMass {
				quiet = false
				break
			}
		}
		if quiet {
			report.Converged = true
			report.StopAt = instances[len(instances)-1].InstanceID
			report.Signals = append(report.Signals, "gradient_converged")
		}
	}
	commits := 0
	keys := make([]string, 0, len(clusters))
	for key := range clusters {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		state := clusters[key]
		candidate := state.candidate
		sort.Strings(candidate.Instances)
		candidate.Support = len(candidate.Instances)
		candidate.Consensus = round(float64(candidate.Support) / float64(max(1, len(instances))))
		candidate.Strength = round(state.streak / float64(max(1, candidate.Support)))
		candidate.Rank = round(candidate.Consensus * candidate.Strength)
		candidate.Status = "watch"
		if candidate.Support >= cfg.MinConsensus && candidate.Consensus >= cfg.MinConsensusRatio {
			candidate.Status = "commit"
			commits++
		}
		report.Candidates = append(report.Candidates, candidate)
	}
	sort.Slice(report.Candidates, func(i, j int) bool {
		if report.Candidates[i].Rank == report.Candidates[j].Rank {
			return report.Candidates[i].ClusterKey < report.Candidates[j].ClusterKey
		}
		return report.Candidates[i].Rank > report.Candidates[j].Rank
	})
	report.Gradients = len(ledger)
	report.GradientsLedger = ledger
	if len(instances) < cfg.MinInstances {
		report.Verdict = "insufficient_data"
		report.Signals = append(report.Signals, "insufficient_instances")
		return report, nil
	}
	if report.Converged {
		report.Verdict = "converged"
		return report, nil
	}
	if commits > 0 {
		report.Verdict = "commit"
		report.Signals = append(report.Signals, "consensus_reached")
		return report, nil
	}
	if len(report.Candidates) > 0 {
		report.Verdict = "watch"
		report.Signals = append(report.Signals, "no_consensus")
	}
	return report, nil
}

func route(failureKind string) (string, string, string) {
	switch strings.ToLower(strings.TrimSpace(failureKind)) {
	case "scope", "auth", "injection", "policy":
		return "instructions", "scope_boundary", "clarify"
	case "tool", "plugin", "command", "api":
		return "skill", "tool_usage", "add"
	case "recon", "evidence", "traffic", "scope_gap":
		return "reference", "recon_checklist", "add"
	case "format", "report", "schema":
		return "instructions", "output_contract", "rephrase"
	case "timeout", "performance", "budget":
		return "skill", "execution_budget", "rephrase"
	default:
		target := strings.ToLower(strings.TrimSpace(failureKind))
		if target == "" {
			target = "general_failure"
		}
		return "skill", target, "add"
	}
}

func clusterKey(artifact, target, direction string) string {
	return strings.ToLower(strings.TrimSpace(artifact)) + ":" + strings.ToLower(strings.TrimSpace(target)) + ":" + strings.ToLower(strings.TrimSpace(direction))
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round(value float64) float64 {
	return math.Round(value*10000) / 10000
}
