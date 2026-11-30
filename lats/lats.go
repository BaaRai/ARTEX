package lats

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow = "shadow"

	KindRoot       = "root"
	KindReasoning  = "reasoning"
	KindAction     = "action"
	KindReflection = "reflection"

	OutcomeSuccess = "success"
	OutcomePartial = "partial"
	OutcomeFailure = "failure"
	OutcomeUnknown = "unknown"

	VerdictBestPathReady = "best_path_ready"
	VerdictNeedsFeedback = "needs_more_feedback"
	VerdictInsufficient  = "insufficient_feedback"
)

type Config struct {
	MaxNodes    int     `json:"max_nodes"`
	MaxDepth    int     `json:"max_depth"`
	Exploration float64 `json:"exploration"`
	Discount    float64 `json:"discount"`
	MaxChildren int     `json:"max_children"`
}

func DefaultConfig() Config {
	return Config{MaxNodes: 64, MaxDepth: 6, Exploration: math.Sqrt2, Discount: 0.9, MaxChildren: 8}
}

func (c Config) Validate() error {
	if c.MaxNodes <= 0 {
		return fmt.Errorf("max_nodes must be positive")
	}
	if c.MaxDepth <= 0 {
		return fmt.Errorf("max_depth must be positive")
	}
	if c.Exploration < 0 {
		return fmt.Errorf("exploration must not be negative")
	}
	if c.Discount <= 0 || c.Discount > 1 {
		return fmt.Errorf("discount must be greater than 0 and at most 1")
	}
	if c.MaxChildren <= 0 {
		return fmt.Errorf("max_children must be positive")
	}
	return nil
}

func ValidKind(kind string) bool {
	switch kind {
	case KindRoot, KindReasoning, KindAction, KindReflection:
		return true
	default:
		return false
	}
}

func ValidOutcome(outcome string) bool {
	switch outcome {
	case OutcomeSuccess, OutcomePartial, OutcomeFailure, OutcomeUnknown:
		return true
	default:
		return false
	}
}

type Node struct {
	ID         string    `json:"id,omitempty"`
	ParentID   string    `json:"parent_id,omitempty"`
	Kind       string    `json:"kind"`
	Thought    string    `json:"thought,omitempty"`
	Action     string    `json:"action,omitempty"`
	Reflection string    `json:"reflection,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Feedback struct {
	ID         string    `json:"id,omitempty"`
	NodeID     string    `json:"node_id"`
	Outcome    string    `json:"outcome"`
	Score      float64   `json:"score"`
	Evidence   string    `json:"evidence,omitempty"`
	Reflection string    `json:"reflection,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Evaluation struct {
	NodeID     string   `json:"node_id"`
	Outcome    string   `json:"outcome"`
	Score      float64  `json:"score"`
	Reflection string   `json:"reflection"`
	Sources    []string `json:"sources"`
}

type Visit struct {
	NodeID string  `json:"node_id"`
	Visits int     `json:"visits"`
	Value  float64 `json:"value"`
	UCT    float64 `json:"uct"`
}

type Propagation struct {
	NodeID string  `json:"node_id"`
	Depth  int     `json:"depth"`
	Visits int     `json:"visits"`
	Value  float64 `json:"value"`
}

type Report struct {
	ID              int64         `json:"id,omitempty"`
	SearchID        string        `json:"search_id,omitempty"`
	Config          Config        `json:"config"`
	Status          string        `json:"status"`
	Verdict         string        `json:"verdict"`
	Task            string        `json:"task"`
	Nodes           int           `json:"nodes"`
	Feedbacks       int           `json:"feedbacks"`
	SelectedPath    []string      `json:"selected_path"`
	BestNodeID      string        `json:"best_node_id"`
	BestValue       float64       `json:"best_value"`
	BestPath        []string      `json:"best_path"`
	Evaluations     []Evaluation  `json:"evaluations"`
	Visits          []Visit       `json:"visits"`
	Backpropagation []Propagation `json:"backpropagation"`
	Signals         []string      `json:"signals"`
	CreatedAt       time.Time     `json:"created_at,omitempty"`
}

func Search(cfg Config, task string, nodes []Node, feedback []Feedback) (Report, error) {
	if cfg.MaxNodes == 0 && cfg.MaxDepth == 0 && cfg.Exploration == 0 && cfg.Discount == 0 && cfg.MaxChildren == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	task = strings.TrimSpace(task)
	if task == "" {
		return Report{}, fmt.Errorf("task must not be empty")
	}
	if len(nodes) > cfg.MaxNodes {
		return Report{}, fmt.Errorf("node budget exceeded: %d > %d", len(nodes), cfg.MaxNodes)
	}
	graph, children, root, depths, err := buildGraph(nodes, cfg)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: StatusShadow, Task: task, Nodes: len(nodes), Feedbacks: len(feedback),
		SelectedPath: []string{}, BestPath: []string{}, Evaluations: []Evaluation{},
		Visits: []Visit{}, Backpropagation: []Propagation{}, Signals: []string{},
		CreatedAt: time.Now().UTC(),
	}
	visits := make(map[string]int)
	sums := make(map[string]float64)
	evals := make(map[string][]Evaluation)
	failureSeen := false
	for i, item := range feedback {
		if item.ID == "" {
			item.ID = fmt.Sprintf("feedback-%d", i+1)
		}
		if !ValidOutcome(item.Outcome) {
			return Report{}, fmt.Errorf("feedback %q has unsupported outcome %q", item.ID, item.Outcome)
		}
		if item.Score < 0 || item.Score > 1 {
			return Report{}, fmt.Errorf("feedback %q score out of range", item.ID)
		}
		if _, ok := graph[item.NodeID]; !ok {
			return Report{}, fmt.Errorf("feedback %q targets unknown node %q", item.ID, item.NodeID)
		}
		if strings.TrimSpace(item.Evidence) == "" && strings.TrimSpace(item.Reflection) == "" {
			return Report{}, fmt.Errorf("feedback %q has no evidence or reflection", item.ID)
		}
		if item.Outcome == OutcomeFailure {
			failureSeen = true
		}
		reflection := sanitize(item.Reflection)
		if reflection == "" {
			reflection = Reflect(item.Outcome, item.Evidence)
		}
		evals[item.NodeID] = append(evals[item.NodeID], Evaluation{
			NodeID: item.NodeID, Outcome: item.Outcome, Score: round(item.Score),
			Reflection: reflection, Sources: []string{item.ID},
		})
		current := item.NodeID
		distance := 0
		for current != "" {
			contribution := item.Score * math.Pow(cfg.Discount, float64(distance))
			sums[current] += contribution
			visits[current]++
			current = graph[current].ParentID
			distance++
			if distance > cfg.MaxDepth+1 {
				break
			}
		}
	}
	values := make(map[string]float64)
	for id := range graph {
		if visits[id] > 0 {
			values[id] = round(sums[id] / float64(visits[id]))
		}
	}
	report.SelectedPath = selectPath(root, children, visits, values, cfg)
	report.BestNodeID, report.BestValue = bestNode(evals, values, depths)
	if report.BestNodeID != "" {
		report.BestPath = pathToRoot(report.BestNodeID, graph)
	}
	for id, list := range evals {
		for _, evaluation := range list {
			report.Evaluations = append(report.Evaluations, evaluation)
		}
		_ = id
	}
	sort.Slice(report.Evaluations, func(i, j int) bool {
		if report.Evaluations[i].Score != report.Evaluations[j].Score {
			return report.Evaluations[i].Score > report.Evaluations[j].Score
		}
		if report.Evaluations[i].NodeID != report.Evaluations[j].NodeID {
			return report.Evaluations[i].NodeID < report.Evaluations[j].NodeID
		}
		return report.Evaluations[i].Sources[0] < report.Evaluations[j].Sources[0]
	})
	ids := make([]string, 0, len(graph))
	for id := range graph {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		uct := 0.0
		if id != root {
			uct = uctScore(graph[id].ParentID, id, visits, values, cfg)
		}
		report.Visits = append(report.Visits, Visit{NodeID: id, Visits: visits[id], Value: values[id], UCT: uct})
		if visits[id] > 0 {
			report.Backpropagation = append(report.Backpropagation, Propagation{
				NodeID: id, Depth: depths[id], Visits: visits[id], Value: values[id],
			})
		}
	}
	sort.Slice(report.Visits, func(i, j int) bool {
		if report.Visits[i].Value != report.Visits[j].Value {
			return report.Visits[i].Value > report.Visits[j].Value
		}
		return report.Visits[i].NodeID < report.Visits[j].NodeID
	})
	sort.Slice(report.Backpropagation, func(i, j int) bool {
		if report.Backpropagation[i].Depth != report.Backpropagation[j].Depth {
			return report.Backpropagation[i].Depth < report.Backpropagation[j].Depth
		}
		return report.Backpropagation[i].NodeID < report.Backpropagation[j].NodeID
	})
	if len(feedback) == 0 {
		report.Verdict = VerdictInsufficient
		report.Signals = append(report.Signals, "no_environment_feedback")
	} else if report.BestValue < 0.5 {
		report.Verdict = VerdictNeedsFeedback
		report.Signals = append(report.Signals, "low_value_path")
	} else {
		report.Verdict = VerdictBestPathReady
		report.Signals = append(report.Signals, "best_path_ready")
	}
	if failureSeen {
		report.Signals = append(report.Signals, "failure_observed")
	}
	if len(feedback) > 0 {
		report.Signals = append(report.Signals, "self_reflection_recorded")
	}
	if len(children[report.SelectedPath[len(report.SelectedPath)-1]]) > 0 {
		report.Signals = append(report.Signals, "depth_limited")
	}
	sort.Strings(report.Signals)
	return report, nil
}

func Reflect(outcome, evidence string) string {
	prefix := "verify"
	switch outcome {
	case OutcomeSuccess:
		prefix = "keep"
	case OutcomePartial:
		prefix = "refine"
	case OutcomeFailure:
		prefix = "retry safely"
	case OutcomeUnknown:
		prefix = "inspect"
	}
	detail := sanitize(evidence)
	if detail == "" {
		return prefix
	}
	return prefix + ": " + detail
}

func buildGraph(nodes []Node, cfg Config) (map[string]Node, map[string][]string, string, map[string]int, error) {
	graph := make(map[string]Node)
	roots := make([]string, 0)
	for _, node := range nodes {
		node.ID = strings.TrimSpace(node.ID)
		if node.ID == "" {
			return nil, nil, "", nil, fmt.Errorf("node has no id")
		}
		if _, exists := graph[node.ID]; exists {
			return nil, nil, "", nil, fmt.Errorf("duplicate node %q", node.ID)
		}
		if !ValidKind(node.Kind) {
			return nil, nil, "", nil, fmt.Errorf("node %q has unsupported kind %q", node.ID, node.Kind)
		}
		if strings.TrimSpace(node.Thought) == "" && strings.TrimSpace(node.Action) == "" {
			return nil, nil, "", nil, fmt.Errorf("node %q has no thought or action", node.ID)
		}
		if node.ParentID == "" {
			if node.Kind != KindRoot {
				return nil, nil, "", nil, fmt.Errorf("root node %q must have kind %q", node.ID, KindRoot)
			}
			roots = append(roots, node.ID)
		} else if node.Kind == KindRoot {
			return nil, nil, "", nil, fmt.Errorf("non-root node %q cannot have kind %q", node.ID, KindRoot)
		}
		graph[node.ID] = node
	}
	if len(roots) != 1 {
		return nil, nil, "", nil, fmt.Errorf("exactly one root node is required")
	}
	root := roots[0]
	children := make(map[string][]string)
	for _, node := range nodes {
		if node.ParentID == "" {
			continue
		}
		if _, ok := graph[node.ParentID]; !ok {
			return nil, nil, "", nil, fmt.Errorf("node %q depends on unknown parent %q", node.ID, node.ParentID)
		}
		children[node.ParentID] = append(children[node.ParentID], node.ID)
	}
	for parent, list := range children {
		sort.Strings(list)
		if len(list) > cfg.MaxChildren {
			return nil, nil, "", nil, fmt.Errorf("parent %q exceeds max_children %d", parent, cfg.MaxChildren)
		}
		children[parent] = list
	}
	state := make(map[string]int)
	depths := make(map[string]int)
	var visit func(string, int) error
	visit = func(id string, depth int) error {
		if state[id] == 1 {
			return fmt.Errorf("cycle at node %q", id)
		}
		if state[id] == 2 {
			return nil
		}
		if depth > cfg.MaxDepth {
			return fmt.Errorf("node %q exceeds max_depth %d", id, cfg.MaxDepth)
		}
		state[id] = 1
		depths[id] = depth
		for _, child := range children[id] {
			if err := visit(child, depth+1); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	if err := visit(root, 0); err != nil {
		return nil, nil, "", nil, err
	}
	for id := range graph {
		if state[id] != 2 {
			return nil, nil, "", nil, fmt.Errorf("node %q is not reachable from root", id)
		}
	}
	return graph, children, root, depths, nil
}

func selectPath(root string, children map[string][]string, visits map[string]int, values map[string]float64, cfg Config) []string {
	path := []string{root}
	current := root
	for len(path)-1 < cfg.MaxDepth {
		kids := children[current]
		if len(kids) == 0 {
			break
		}
		best := kids[0]
		bestScore := uctScore(current, best, visits, values, cfg)
		for _, kid := range kids[1:] {
			score := uctScore(current, kid, visits, values, cfg)
			if score > bestScore {
				best, bestScore = kid, score
			}
		}
		path = append(path, best)
		current = best
	}
	return path
}

func uctScore(parent, child string, visits map[string]int, values map[string]float64, cfg Config) float64 {
	parentVisits := visits[parent]
	if parentVisits < 1 {
		parentVisits = 1
	}
	childVisits := visits[child]
	bonus := 0.0
	if cfg.Exploration > 0 {
		bonus = cfg.Exploration * math.Sqrt(math.Log(float64(1+parentVisits))/float64(1+childVisits))
	}
	return round(values[child] + bonus)
}

func bestNode(evals map[string][]Evaluation, values map[string]float64, depths map[string]int) (string, float64) {
	bestID := ""
	bestValue := -1.0
	bestDepth := math.MaxInt
	ids := make([]string, 0, len(evals))
	for id := range evals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		value := values[id]
		depth := depths[id]
		if value > bestValue || (value == bestValue && depth < bestDepth) {
			bestID, bestValue, bestDepth = id, value, depth
		}
	}
	if bestID == "" {
		return "", 0
	}
	return bestID, round(bestValue)
}

func pathToRoot(id string, graph map[string]Node) []string {
	path := []string{}
	for id != "" {
		path = append(path, id)
		id = graph[id].ParentID
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

func sanitize(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > 160 {
		return value[:160]
	}
	return value
}

func round(v float64) float64 {
	return math.Round(v*10000) / 10000
}
