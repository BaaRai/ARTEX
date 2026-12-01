package qaiqrt

import (
	"context"
	"encoding/json"
)

const (
	ObservationCertificate = "certificate"
	ObservationTLS         = "tls"
	ObservationJWT         = "jwt"
	ObservationSignature   = "signature"
	ObservationConfig      = "config"
	ObservationFinding     = "finding"
	ObservationTraffic     = "traffic"
	ObservationUnknown     = "unknown"
)

const (
	NodeAsset     = "asset"
	NodeEvidence  = "evidence"
	NodeAlgorithm = "algorithm"
	NodeProtocol  = "protocol"
	NodeCandidate = "candidate"
)

const (
	RelObservedOn = "qrt_observed_on"
	RelUses       = "qrt_uses"
	RelExposes    = "qrt_exposes"
	RelDerived    = "qrt_derived_from"
	RelMitigates  = "qrt_mitigates"
)

type EvidenceRef struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
}

type Observation struct {
	Kind         string   `json:"kind"`
	Label        string   `json:"label,omitempty"`
	Text         string   `json:"text"`
	Target       string   `json:"target,omitempty"`
	Source       string   `json:"source,omitempty"`
	AssetIDs     []int64  `json:"asset_ids,omitempty"`
	TrafficIDs   []string `json:"traffic_ids,omitempty"`
	FindingIDs   []int64  `json:"finding_ids,omitempty"`
	NodeIDs      []int64  `json:"node_ids,omitempty"`
	Sensitivity  string   `json:"sensitivity,omitempty"`
	LongLived    bool     `json:"long_lived,omitempty"`
	Public       bool     `json:"public,omitempty"`
	ExploredNode int64    `json:"exploration_node_id,omitempty"`
}

type Scope struct {
	TaskID   int64   `json:"task_id"`
	AssetIDs []int64 `json:"asset_ids,omitempty"`
}

type Node struct {
	Key               string         `json:"key"`
	Kind              string         `json:"kind"`
	Label             string         `json:"label"`
	Payload           map[string]any `json:"payload,omitempty"`
	PQC               []PQCEntry     `json:"pqc,omitempty"`
	Score             float64        `json:"score"`
	Evidence          []EvidenceRef  `json:"evidence,omitempty"`
	AssetIDs          []int64        `json:"asset_ids,omitempty"`
	ExplorationNodeID int64          `json:"exploration_node_id,omitempty"`
}

type PQCEntry struct {
	ID            string `json:"id"`
	Algorithm     string `json:"algorithm"`
	Evidence      string `json:"evidence"`
	Severity      string `json:"severity"`
	QuantumImpact string `json:"quantum_impact"`
	Replacement   string `json:"replacement"`
	Note          string `json:"note"`
}

type Edge struct {
	From     string        `json:"from"`
	To       string        `json:"to"`
	Rel      string        `json:"rel"`
	Weight   float64       `json:"weight"`
	Evidence []EvidenceRef `json:"evidence,omitempty"`
}

type Summary struct {
	Observations int     `json:"observations"`
	Algorithms   int     `json:"algorithms"`
	Assets       int     `json:"assets"`
	Critical     int     `json:"critical"`
	High         int     `json:"high"`
	Score        float64 `json:"score"`
}

type Graph struct {
	ID      int64            `json:"id"`
	TaskID  int64            `json:"task_id"`
	Scope   Scope            `json:"scope"`
	Nodes   map[string]*Node `json:"nodes"`
	Edges   []Edge           `json:"edges"`
	Summary Summary          `json:"summary"`
}

type GraphSummary struct {
	ID        int64   `json:"id"`
	TaskID    int64   `json:"task_id"`
	CreatedAt string  `json:"created_at"`
	Summary   Summary `json:"summary"`
}

type Candidate struct {
	Key          string        `json:"key"`
	Title        string        `json:"title"`
	Summary      string        `json:"summary"`
	Benefit      float64       `json:"benefit"`
	Cost         float64       `json:"cost"`
	Score        float64       `json:"score"`
	AssetIDs     []int64       `json:"asset_ids,omitempty"`
	AlgorithmIDs []string      `json:"algorithm_ids,omitempty"`
	Evidence     []EvidenceRef `json:"evidence,omitempty"`
	Intent       string        `json:"intent"`
	NIST         []string      `json:"nist,omitempty"`
	Priority     int           `json:"priority"`
	Selected     bool          `json:"selected"`
}

type RunResult struct {
	ID         int64              `json:"id"`
	GraphID    int64              `json:"graph_id"`
	TaskID     int64              `json:"task_id"`
	Mode       string             `json:"mode"`
	Vendor     string             `json:"vendor"`
	Backend    string             `json:"backend"`
	Solver     string             `json:"solver"`
	Problem    json.RawMessage    `json:"problem,omitempty"`
	Result     json.RawMessage    `json:"result,omitempty"`
	Selected   []string           `json:"selected,omitempty"`
	Warning    string             `json:"warning,omitempty"`
	Candidates []Candidate        `json:"candidates"`
	Score      map[string]float64 `json:"score,omitempty"`
	CreatedAt  string             `json:"created_at,omitempty"`
}

type RunSummary struct {
	ID        int64  `json:"id"`
	GraphID   int64  `json:"graph_id"`
	TaskID    int64  `json:"task_id"`
	Mode      string `json:"mode"`
	Vendor    string `json:"vendor"`
	Solver    string `json:"solver"`
	Selected  int    `json:"selected"`
	CreatedAt string `json:"created_at"`
}

type OptimizeOptions struct {
	Mode          string  `json:"mode"`
	Vendor        string  `json:"vendor"`
	Backend       string  `json:"backend"`
	Shots         int     `json:"shots"`
	Budget        int     `json:"budget"`
	MaxCandidates int     `json:"max_candidates"`
	Penalty       float64 `json:"penalty"`
}

type QDTHorizon struct {
	Label      string  `json:"label"`
	Year       int     `json:"year"`
	Confidence float64 `json:"confidence"`
	Note       string  `json:"note,omitempty"`
}

type QDTInput struct {
	Horizons              []QDTHorizon       `json:"horizons,omitempty"`
	DefaultRetentionYears float64            `json:"default_retention_years,omitempty"`
	Retention             map[string]float64 `json:"retention,omitempty"`
	Owners                map[string]string  `json:"owners,omitempty"`
	ThirdParty            map[string]bool    `json:"third_party,omitempty"`
	NowYear               int                `json:"now_year,omitempty"`
	BudgetMonths          float64            `json:"budget_months,omitempty"`
}

type QDTEntry struct {
	Key                   string        `json:"key"`
	RuleID                string        `json:"rule_id"`
	Algorithm             string        `json:"algorithm"`
	AssetIDs              []int64       `json:"asset_ids,omitempty"`
	Evidence              []EvidenceRef `json:"evidence,omitempty"`
	RetentionYears        float64       `json:"retention_years"`
	CryptoHalfLifeYears   float64       `json:"crypto_half_life_years"`
	DecryptByYear         float64       `json:"decrypt_by_year"`
	SafeUntilYear         float64       `json:"safe_until_year"`
	MigrationDeadlineYear float64       `json:"migration_deadline_year"`
	LeadTimeMonths        int           `json:"lead_time_months"`
	RiskNow               float64       `json:"risk_now"`
	RiskAtRetention       float64       `json:"risk_at_retention"`
	MigrationCost         float64       `json:"migration_cost"`
	WindowStatus          string        `json:"window_status"`
	ExposureStatus        string        `json:"exposure_status"`
	EvidenceConfidence    string        `json:"evidence_confidence"`
	Criticality           string        `json:"criticality"`
	Owner                 string        `json:"owner"`
	ThirdParty            bool          `json:"third_party"`
	PriorityScore         float64       `json:"priority_score"`
	MigrationWave         int           `json:"migration_wave"`
	Replacement           string        `json:"replacement"`
	NIST                  []string      `json:"nist,omitempty"`
	HorizonDetails        []QDTHorizon  `json:"horizon_details,omitempty"`
}

type QDTRun struct {
	ID        int64              `json:"id"`
	GraphID   int64              `json:"graph_id"`
	QRTRunID  int64              `json:"qrt_run_id,omitempty"`
	TaskID    int64              `json:"task_id"`
	Horizons  []QDTHorizon       `json:"horizons"`
	Entries   []QDTEntry         `json:"entries"`
	Summary   map[string]float64 `json:"summary"`
	Warning   string             `json:"warning,omitempty"`
	CreatedAt string             `json:"created_at,omitempty"`
}

type QDTSummary struct {
	ID        int64   `json:"id"`
	GraphID   int64   `json:"graph_id"`
	QRTRunID  int64   `json:"qrt_run_id,omitempty"`
	TaskID    int64   `json:"task_id"`
	CreatedAt string  `json:"created_at"`
	AvgRisk   float64 `json:"avg_risk"`
	Urgent    int     `json:"urgent"`
	Closed    int     `json:"closed"`
}

type Store interface {
	SaveGraph(*Graph) (int64, error)
	LoadGraph(id, taskID int64) (*Graph, error)
	ListGraphs(taskID int64) ([]GraphSummary, error)
	SaveRun(*RunResult) (int64, error)
	LoadRun(id, taskID int64) (*RunResult, error)
	ListRuns(taskID int64) ([]RunSummary, error)
	SaveQDT(*QDTRun) (int64, error)
	LoadQDT(id, taskID int64) (*QDTRun, error)
	ListQDT(taskID int64) ([]QDTSummary, error)
	SaveDynamicRun(*DynamicRun) (int64, error)
	LoadDynamicRun(id, taskID int64) (*DynamicRun, error)
	ListDynamicRuns(taskID int64) ([]DynamicSummary, error)
}

type GraphSink interface {
	AddFact(ctx context.Context, taskID int64, node *Node, assetIDs []int64) (int64, error)
	AddEdge(ctx context.Context, taskID int64, from, to int64, rel string) error
}

type IntentSink interface {
	Create(ctx context.Context, taskID int64, summary string, assetIDs, parentIDs []int64, priority int) (int64, error)
}
