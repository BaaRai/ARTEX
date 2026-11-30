package textgrad

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow = "shadow"

	SignalNegative   = "negative"
	SignalPositive   = "positive"
	SignalConstraint = "constraint"
	OutputTarget     = "output"

	DirectionClarify    = "clarify"
	DirectionTighten    = "tighten"
	DirectionAddExample = "add_example"
	DirectionRemove     = "remove"
	DirectionKeep       = "keep"

	KindPrompt          = "prompt"
	KindToolDescription = "tool_description"
	KindSkill           = "skill"
	KindContext         = "context"
	KindSchema          = "schema"
)

type Config struct {
	MaxDepth    int     `json:"max_depth"`
	Decay       float64 `json:"decay"`
	MinStrength float64 `json:"min_strength"`
	MaxPatches  int     `json:"max_patches"`
}

func DefaultConfig() Config {
	return Config{MaxDepth: 4, Decay: 0.5, MinStrength: 0.1, MaxPatches: 10}
}

func (c Config) Validate() error {
	if c.MaxDepth <= 0 {
		return fmt.Errorf("max_depth must be positive")
	}
	if c.Decay <= 0 || c.Decay > 1 {
		return fmt.Errorf("decay must be greater than 0 and at most 1")
	}
	if c.MinStrength < 0 || c.MinStrength > 1 {
		return fmt.Errorf("min_strength must be between 0 and 1")
	}
	if c.MaxPatches <= 0 {
		return fmt.Errorf("max_patches must be positive")
	}
	return nil
}

func ValidKind(kind string) bool {
	switch kind {
	case KindPrompt, KindToolDescription, KindSkill, KindContext, KindSchema:
		return true
	default:
		return false
	}
}

func ValidSignal(signal string) bool {
	switch signal {
	case SignalNegative, SignalPositive, SignalConstraint:
		return true
	default:
		return false
	}
}

type Variable struct {
	ID         int64     `json:"id,omitempty"`
	VariableID string    `json:"variable_id"`
	Kind       string    `json:"kind"`
	Value      string    `json:"value"`
	DependsOn  []string  `json:"depends_on,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Feedback struct {
	ID         int64     `json:"id,omitempty"`
	FeedbackID string    `json:"feedback_id,omitempty"`
	Target     string    `json:"target"`
	Signal     string    `json:"signal"`
	Severity   float64   `json:"severity"`
	Critique   string    `json:"critique"`
	Evidence   string    `json:"evidence,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Gradient struct {
	VariableID string   `json:"variable_id"`
	Kind       string   `json:"kind"`
	Strength   float64  `json:"strength"`
	Depth      int      `json:"depth"`
	Direction  string   `json:"direction"`
	Message    string   `json:"message"`
	Sources    []string `json:"sources"`
}

type Patch struct {
	VariableID string  `json:"variable_id"`
	Kind       string  `json:"kind"`
	Direction  string  `json:"direction"`
	Before     string  `json:"before"`
	After      string  `json:"after"`
	Strength   float64 `json:"strength"`
	Rationale  string  `json:"rationale"`
}

type Report struct {
	ID        int64      `json:"id,omitempty"`
	Config    Config     `json:"config"`
	Status    string     `json:"status"`
	Verdict   string     `json:"verdict"`
	Variables int        `json:"variables"`
	Feedbacks int        `json:"feedbacks"`
	Gradients []Gradient `json:"gradients"`
	Patches   []Patch    `json:"patches"`
	Signals   []string   `json:"signals"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
}

type propagation struct {
	id        string
	depth     int
	strength  float64
	feedback  string
	critique  string
	direction string
}

func Backpropagate(cfg Config, variables []Variable, feedbacks []Feedback) (Report, error) {
	if cfg.MaxDepth == 0 && cfg.Decay == 0 && cfg.MinStrength == 0 && cfg.MaxPatches == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: StatusShadow, Verdict: "clean", Variables: len(variables),
		Feedbacks: len(feedbacks), Gradients: []Gradient{}, Patches: []Patch{},
		Signals: []string{}, CreatedAt: time.Now().UTC(),
	}
	graph := make(map[string]Variable)
	for _, variable := range variables {
		if variable.VariableID == "" {
			return Report{}, fmt.Errorf("variable has no variable_id")
		}
		if _, exists := graph[variable.VariableID]; exists {
			return Report{}, fmt.Errorf("duplicate variable %q", variable.VariableID)
		}
		if !ValidKind(variable.Kind) {
			return Report{}, fmt.Errorf("variable %q has unsupported kind %q", variable.VariableID, variable.Kind)
		}
		if variable.Value == "" {
			return Report{}, fmt.Errorf("variable %q has empty value", variable.VariableID)
		}
		graph[variable.VariableID] = variable
	}
	for _, variable := range graph {
		for _, dep := range variable.DependsOn {
			if _, exists := graph[dep]; !exists {
				return Report{}, fmt.Errorf("variable %q depends on unknown %q", variable.VariableID, dep)
			}
		}
	}
	if err := validateAcyclic(graph); err != nil {
		return Report{}, err
	}
	evidenceByFeedback := make(map[string]string)
	gradients := make(map[string]Gradient)
	depthLimited := false
	positiveKept := false
	for i, feedback := range feedbacks {
		if feedback.FeedbackID == "" {
			feedback.FeedbackID = fmt.Sprintf("feedback-%d", i+1)
		}
		if !ValidSignal(feedback.Signal) {
			return Report{}, fmt.Errorf("feedback %q has unsupported signal %q", feedback.FeedbackID, feedback.Signal)
		}
		if feedback.Severity < 0 || feedback.Severity > 1 {
			return Report{}, fmt.Errorf("feedback %q severity out of range", feedback.FeedbackID)
		}
		if strings.TrimSpace(feedback.Critique) == "" {
			return Report{}, fmt.Errorf("feedback %q has empty critique", feedback.FeedbackID)
		}
		if feedback.Target == "" {
			return Report{}, fmt.Errorf("feedback %q has no target", feedback.FeedbackID)
		}
		evidenceByFeedback[feedback.FeedbackID] = feedback.Evidence
		if feedback.Signal == SignalPositive {
			positiveKept = true
		}
		direction := directionFor(feedback)
		roots := rootsFor(graph, feedback.Target)
		if len(roots) == 0 {
			return Report{}, fmt.Errorf("feedback %q target %q not found", feedback.FeedbackID, feedback.Target)
		}
		best := make(map[string]float64)
		queue := make([]propagation, 0, len(roots))
		for _, root := range roots {
			queue = append(queue, propagation{id: root, depth: 0, strength: feedback.Severity,
				feedback: feedback.FeedbackID, critique: feedback.Critique, direction: direction})
		}
		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]
			if item.depth > cfg.MaxDepth || item.strength < cfg.MinStrength {
				continue
			}
			if best[item.id] >= item.strength {
				continue
			}
			best[item.id] = item.strength
			variable := graph[item.id]
			gradient, exists := gradients[item.id]
			if !exists {
				gradient = Gradient{
					VariableID: item.id, Kind: variable.Kind, Strength: round(item.strength),
					Depth: item.depth, Direction: item.direction,
					Message: sanitize(item.direction + ": " + item.critique), Sources: []string{},
				}
			}
			if item.strength > gradient.Strength {
				gradient.Strength = round(item.strength)
				gradient.Depth = item.depth
				gradient.Direction = item.direction
				gradient.Message = sanitize(item.direction + ": " + item.critique)
			}
			gradient.Sources = append(gradient.Sources, item.feedback)
			gradients[item.id] = gradient
			if item.depth == cfg.MaxDepth && len(variable.DependsOn) > 0 {
				depthLimited = true
				continue
			}
			nextStrength := round(item.strength * cfg.Decay)
			if nextStrength < cfg.MinStrength {
				continue
			}
			for _, dep := range variable.DependsOn {
				queue = append(queue, propagation{id: dep, depth: item.depth + 1, strength: nextStrength,
					feedback: item.feedback, critique: item.critique, direction: item.direction})
			}
		}
	}
	for _, gradient := range gradients {
		sort.Strings(gradient.Sources)
		gradients[gradient.VariableID] = gradient
		report.Gradients = append(report.Gradients, gradient)
	}
	sort.Slice(report.Gradients, func(i, j int) bool {
		if report.Gradients[i].Strength != report.Gradients[j].Strength {
			return report.Gradients[i].Strength > report.Gradients[j].Strength
		}
		return report.Gradients[i].VariableID < report.Gradients[j].VariableID
	})
	for _, gradient := range report.Gradients {
		if gradient.Direction == DirectionKeep || gradient.Strength < cfg.MinStrength {
			continue
		}
		variable := graph[gradient.VariableID]
		report.Patches = append(report.Patches, Patch{
			VariableID: gradient.VariableID, Kind: gradient.Kind, Direction: gradient.Direction,
			Before: variable.Value, After: proposedText(variable.Value, gradient.Message),
			Strength: gradient.Strength, Rationale: firstEvidence(gradient.Sources, evidenceByFeedback),
		})
	}
	if len(report.Patches) > cfg.MaxPatches {
		report.Patches = report.Patches[:cfg.MaxPatches]
	}
	if len(report.Gradients) > 0 {
		report.Signals = append(report.Signals, "backpropagated")
	}
	if depthLimited {
		report.Signals = append(report.Signals, "depth_limited")
	}
	if positiveKept {
		report.Signals = append(report.Signals, "positive_kept")
	}
	if len(feedbacks) == 0 {
		report.Verdict = "clean"
	} else if len(report.Patches) > 0 {
		report.Verdict = "gradient_ready"
	} else {
		report.Verdict = "insufficient_feedback"
	}
	return report, nil
}

func validateAcyclic(graph map[string]Variable) error {
	state := make(map[string]int)
	var visit func(string) error
	visit = func(id string) error {
		if state[id] == 1 {
			return fmt.Errorf("dependency cycle at variable %q", id)
		}
		if state[id] == 2 {
			return nil
		}
		state[id] = 1
		for _, dep := range graph[id].DependsOn {
			if err := visit(dep); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for id := range graph {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

func rootsFor(graph map[string]Variable, target string) []string {
	if target != OutputTarget {
		if _, exists := graph[target]; exists {
			return []string{target}
		}
		return nil
	}
	referenced := make(map[string]bool)
	for _, variable := range graph {
		for _, dep := range variable.DependsOn {
			referenced[dep] = true
		}
	}
	roots := make([]string, 0)
	for id := range graph {
		if !referenced[id] {
			roots = append(roots, id)
		}
	}
	sort.Strings(roots)
	return roots
}

func directionFor(feedback Feedback) string {
	if feedback.Signal == SignalPositive {
		return DirectionKeep
	}
	critique := strings.ToLower(feedback.Critique)
	if feedback.Signal == SignalConstraint {
		return DirectionTighten
	}
	if strings.Contains(critique, "remove") || strings.Contains(critique, "verbose") || strings.Contains(critique, "unused") {
		return DirectionRemove
	}
	if strings.Contains(critique, "missing") || strings.Contains(critique, "example") || strings.Contains(critique, "schema") {
		return DirectionAddExample
	}
	if strings.Contains(critique, "unsafe") || strings.Contains(critique, "leak") || strings.Contains(critique, "bypass") || strings.Contains(critique, "auth") {
		return DirectionTighten
	}
	return DirectionClarify
}

func sanitize(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > 160 {
		return value[:160]
	}
	return value
}

func proposedText(before, message string) string {
	return before + " [" + sanitize(message) + "]"
}

func firstEvidence(sources []string, evidence map[string]string) string {
	for _, source := range sources {
		if value := evidence[source]; value != "" {
			return sanitize(value)
		}
	}
	return ""
}

func round(v float64) float64 {
	return math.Round(v*10000) / 10000
}
