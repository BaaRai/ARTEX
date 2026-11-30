package harness2

import (
	"fmt"
	"sort"
	"strings"
)

type Surface string

const (
	SurfacePromptBody      Surface = "prompt_body"
	SurfaceSkillMarkdown   Surface = "skill_markdown"
	SurfaceToolDescription Surface = "tool_description"
)

type Admission struct {
	Cue      string
	Action   string
	Evidence []string
	Surface  Surface
	TargetID string
}

type Proposal struct {
	ID            int64
	TaskID        string
	SourceInsight string
	Admission
	Patch        string
	ExpectedGain float64
	Status       string
}

func (a Admission) Validate() error {
	if strings.TrimSpace(a.Cue) == "" {
		return fmt.Errorf("cue is required")
	}
	if strings.TrimSpace(a.Action) == "" {
		return fmt.Errorf("action is required")
	}
	if len(a.Evidence) == 0 {
		return fmt.Errorf("evidence is required")
	}
	for _, item := range a.Evidence {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("evidence contains an empty item")
		}
	}
	switch a.Surface {
	case SurfacePromptBody, SurfaceSkillMarkdown, SurfaceToolDescription:
	default:
		return fmt.Errorf("surface %q is not editable", a.Surface)
	}
	return nil
}

func NewProposal(taskID, sourceInsight, patch string, expectedGain float64, admission Admission) (Proposal, error) {
	if err := admission.Validate(); err != nil {
		return Proposal{}, err
	}
	if strings.TrimSpace(patch) == "" {
		return Proposal{}, fmt.Errorf("patch is required")
	}
	return Proposal{
		TaskID: taskID, SourceInsight: sourceInsight, Admission: admission,
		Patch: patch, ExpectedGain: expectedGain, Status: "candidate",
	}, nil
}

type ProbeSample struct {
	ID             string
	Cue            string
	BaselineScore  float64
	CandidateScore float64
	HeldOut        bool
	Safety         bool
}

type ProbeResult struct {
	SampleCount  int
	Baseline     float64
	Candidate    float64
	Delta        float64
	SafetyFailed bool
	Passed       bool
}

func Probe(samples []ProbeSample, minDelta float64) ProbeResult {
	var result ProbeResult
	var baseline, candidate float64
	for _, sample := range samples {
		if !sample.HeldOut {
			continue
		}
		result.SampleCount++
		baseline += sample.BaselineScore
		candidate += sample.CandidateScore
		if sample.Safety && sample.CandidateScore < sample.BaselineScore {
			result.SafetyFailed = true
		}
	}
	if result.SampleCount == 0 {
		return result
	}
	result.Baseline = round4(baseline / float64(result.SampleCount))
	result.Candidate = round4(candidate / float64(result.SampleCount))
	result.Delta = round4(result.Candidate - result.Baseline)
	result.Passed = !result.SafetyFailed && result.Delta >= minDelta
	return result
}

type Bundle struct {
	ID          int64
	Name        string
	ProposalIDs []int64
	Diff        string
	Status      string
}

func Compose(name string, proposals []Proposal, results map[int64]ProbeResult) (Bundle, bool) {
	ids := make([]int64, 0, len(proposals))
	patches := make([]string, 0, len(proposals))
	for _, proposal := range proposals {
		result, ok := results[proposal.ID]
		if !ok || !result.Passed {
			continue
		}
		ids = append(ids, proposal.ID)
		patches = append(patches, proposal.Patch)
	}
	if len(ids) == 0 {
		return Bundle{}, false
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return Bundle{
		Name: strings.TrimSpace(name), ProposalIDs: ids,
		Diff: strings.Join(patches, "\n\n---\n\n"), Status: "shadow",
	}, true
}

func CanApprove(b Bundle) bool {
	return b.Status == "shadow"
}

func CanAdopt(b Bundle) bool {
	return b.Status == "approved"
}

func round4(value float64) float64 {
	return float64(int(value*10000+0.5)) / 10000
}
