package db

import "encoding/json"

// BlindValidatorContext is the only context an independent validator receives
// about a candidate finding. It deliberately excludes every field the finder
// authored as prose: summary, name, severity, evidence, report, counterevidence,
// confidence rationale, POE level, verification note and free-form traffic
// notes. It also excludes response bodies and headers, which can carry tokens.
//
// The validator sees the target through the task's own asset IDs, the bound
// traffic IDs/roles and the A1 machine assertion specs. It must re-execute the
// baseline (control) and verification (reproduction) experiments itself, bind
// the resulting snapshots, and let A1 decide the machine verdict.
type BlindValidatorContext struct {
	FindingID  int64                     `json:"finding_id,string"`
	TaskID     *int64                    `json:"task_id,string,omitempty"`
	AssetIDs   []int64                   `json:"asset_ids,omitempty"`
	Traffic    []BlindValidatorTraffic   `json:"traffic"`
	Assertions []BlindValidatorAssertion `json:"assertions"`
}

type BlindValidatorTraffic struct {
	TrafficID       string `json:"traffic_id"`
	SourceTrafficID string `json:"source_traffic_id,omitempty"`
	Role            string `json:"role"`
}

// BlindValidatorAssertion is the A1 spec only. Result and Detail are dropped:
// the validator must not inherit a previous verdict or evaluator prose.
type BlindValidatorAssertion struct {
	Role      string          `json:"role"`
	Kind      string          `json:"kind"`
	TrafficID string          `json:"traffic_id,omitempty"`
	Spec      json.RawMessage `json:"spec"`
}

// NewBlindValidatorContext projects a finding into validator-safe context.
// The inputs are read-only; nothing here changes the finding or its verdict.
func NewBlindValidatorContext(f *DBFinding, traffic *FindingTraffic, assertions []FindingAssertion) BlindValidatorContext {
	out := BlindValidatorContext{}
	if f == nil {
		return out
	}
	out.FindingID = f.ID
	out.TaskID = f.TaskID
	out.AssetIDs = append([]int64(nil), f.AssetIDs...)
	if traffic != nil {
		out.Traffic = make([]BlindValidatorTraffic, 0, len(traffic.Bindings))
		for _, b := range traffic.Bindings {
			out.Traffic = append(out.Traffic, BlindValidatorTraffic{
				TrafficID:       b.Snapshot.ID,
				SourceTrafficID: b.Snapshot.SourceTrafficID,
				Role:            b.Role,
			})
		}
	}
	out.Assertions = make([]BlindValidatorAssertion, 0, len(assertions))
	for _, a := range assertions {
		spec := append(json.RawMessage(nil), a.Spec...)
		out.Assertions = append(out.Assertions, BlindValidatorAssertion{
			Role:      a.Role,
			Kind:      a.Kind,
			TrafficID: a.TrafficID,
			Spec:      spec,
		})
	}
	return out
}
