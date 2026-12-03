package detect

import (
	"encoding/json"
	"errors"
)

// SnapFinding is the finding part of a run snapshot.
type SnapFinding struct {
	ID        int64  `json:"id"`
	TaskID    *int64 `json:"task_id"`
	NodeID    *int64 `json:"node_id"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Report    string `json:"report"`
}

// Snapshot is the part of a stored run snapshot the engine reads.
type Snapshot struct {
	Finding      *SnapFinding `json:"finding"`
	Assets       []Asset      `json:"assets"`
	Traffic      []TrafficRef `json:"traffic"`
	TrafficTotal int          `json:"traffic_total"`
	Truncated    []string     `json:"truncated"`
}

// DecodeSnapshot decodes a stored snapshot. A snapshot that does not decode is an input error.
func DecodeSnapshot(raw []byte) (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("snapshot does not decode")
	}
	if s.Finding == nil || s.Finding.ID == 0 {
		return nil, errors.New("snapshot has no finding")
	}
	return &s, nil
}
