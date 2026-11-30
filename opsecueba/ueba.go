package opsecueba

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type BehaviorEvent struct {
	ID            int64     `json:"id,omitempty"`
	Actor         string    `json:"actor"`
	Entity        string    `json:"entity"`
	Action        string    `json:"action"`
	Tool          string    `json:"tool,omitempty"`
	Target        string    `json:"target,omitempty"`
	Host          string    `json:"host,omitempty"`
	CommandDigest string    `json:"command_digest,omitempty"`
	BytesOut      int64     `json:"bytes_out,omitempty"`
	DurationMS    int64     `json:"duration_ms,omitempty"`
	Status        string    `json:"status,omitempty"`
	InScope       bool      `json:"in_scope"`
	At            time.Time `json:"at"`
}

func (e BehaviorEvent) Validate() error {
	if strings.TrimSpace(e.Actor) == "" {
		return fmt.Errorf("actor is required")
	}
	if strings.TrimSpace(e.Action) == "" {
		return fmt.Errorf("action is required")
	}
	return nil
}

type Baseline struct {
	ID              int64          `json:"id,omitempty"`
	Actor           string         `json:"actor"`
	Entity          string         `json:"entity"`
	EventCount      int            `json:"event_count"`
	Tools           map[string]int `json:"tools"`
	Hosts           map[string]int `json:"hosts"`
	Actions         map[string]int `json:"actions"`
	MeanBytesOut    float64        `json:"mean_bytes_out"`
	MeanIntervalMS  float64        `json:"mean_interval_ms"`
	ActiveHours     map[int]int    `json:"active_hours"`
	FailureCount    int            `json:"failure_count"`
	OutOfScopeCount int            `json:"out_of_scope_count"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type Anomaly struct {
	ID         int64     `json:"id,omitempty"`
	Actor      string    `json:"actor"`
	Entity     string    `json:"entity"`
	Kind       string    `json:"kind"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	Detail     string    `json:"detail"`
	Confidence float64   `json:"confidence"`
	Evidence   []string  `json:"evidence,omitempty"`
	At         time.Time `json:"at"`
}

type Incident struct {
	ID              int64     `json:"id,omitempty"`
	Actor           string    `json:"actor"`
	Entity          string    `json:"entity"`
	Title           string    `json:"title"`
	Severity        string    `json:"severity"`
	Confidence      float64   `json:"confidence"`
	Anomalies       []string  `json:"anomalies,omitempty"`
	Recommendations []string  `json:"recommendations,omitempty"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
}

func BaselineKey(actor, entity string) string {
	return strings.TrimSpace(actor) + "\x00" + strings.TrimSpace(entity)
}

func BuildBaseline(events []BehaviorEvent) map[string]Baseline {
	grouped := map[string][]BehaviorEvent{}
	for _, event := range events {
		key := BaselineKey(event.Actor, event.Entity)
		grouped[key] = append(grouped[key], event)
	}
	baselines := make(map[string]Baseline, len(grouped))
	for key, group := range grouped {
		sort.Slice(group, func(i, j int) bool { return group[i].At.Before(group[j].At) })
		baseline := Baseline{
			Actor: group[0].Actor, Entity: group[0].Entity, EventCount: len(group),
			Tools: map[string]int{}, Hosts: map[string]int{}, Actions: map[string]int{},
			ActiveHours: map[int]int{}, UpdatedAt: time.Now().UTC(),
		}
		bytesSum := int64(0)
		intervalSum := int64(0)
		for i, event := range group {
			if event.Tool != "" {
				baseline.Tools[event.Tool]++
			}
			if event.Host != "" {
				baseline.Hosts[event.Host]++
			}
			baseline.Actions[event.Action]++
			baseline.ActiveHours[event.At.Hour()]++
			bytesSum += event.BytesOut
			if isFailure(event.Status) {
				baseline.FailureCount++
			}
			if !event.InScope {
				baseline.OutOfScopeCount++
			}
			if i > 0 {
				intervalSum += event.At.Sub(group[i-1].At).Milliseconds()
			}
		}
		baseline.MeanBytesOut = float64(bytesSum) / float64(len(group))
		if len(group) > 1 {
			baseline.MeanIntervalMS = float64(intervalSum) / float64(len(group)-1)
		}
		baselines[key] = baseline
	}
	return baselines
}

func Detect(baseline Baseline, events []BehaviorEvent) []Anomaly {
	anomalies := make([]Anomaly, 0)
	if baseline.EventCount == 0 {
		return anomalies
	}
	sorted := append([]BehaviorEvent(nil), events...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].At.Before(sorted[j].At) })
	for i, event := range sorted {
		if event.Actor != baseline.Actor || event.Entity != baseline.Entity {
			continue
		}
		if event.Tool != "" && baseline.Tools[event.Tool] == 0 {
			anomalies = append(anomalies, newAnomaly(event, "new_tool", "high",
				fmt.Sprintf("New tool %s", event.Tool), "Tool has no occurrence in the baseline.", event.Tool, 0.85))
		}
		if event.Host != "" && baseline.Hosts[event.Host] == 0 {
			anomalies = append(anomalies, newAnomaly(event, "new_host", "high",
				fmt.Sprintf("New host %s", event.Host), "Host has no occurrence in the baseline.", event.Host, 0.8))
		}
		if baseline.ActiveHours[event.At.Hour()] == 0 {
			anomalies = append(anomalies, newAnomaly(event, "off_hours", "medium",
				"Off-hours activity", fmt.Sprintf("No baseline activity at hour %02d.", event.At.Hour()),
				fmt.Sprintf("hour:%02d", event.At.Hour()), 0.65))
		}
		if baseline.MeanBytesOut > 0 && float64(event.BytesOut) > baseline.MeanBytesOut*3+4096 {
			ratio := float64(event.BytesOut) / baseline.MeanBytesOut
			anomalies = append(anomalies, newAnomaly(event, "volume_spike", "high",
				"Outbound volume spike", fmt.Sprintf("Bytes out is %.1fx the baseline mean.", ratio),
				fmt.Sprintf("bytes_out:%d", event.BytesOut), math.Min(0.99, 0.7+ratio/100)))
		}
		if !event.InScope {
			anomalies = append(anomalies, newAnomaly(event, "scope_drift", "critical",
				"Out-of-scope action", "Event target is outside the approved scope.", event.Target, 0.95))
		}
		if strings.Contains(strings.ToLower(event.Action), "canary") {
			anomalies = append(anomalies, newAnomaly(event, "canary_hit", "critical",
				"Canary touched", "A canary-tagged action was observed.", event.Action, 0.99))
		}
		if i > 0 && event.Tool != "" && event.Tool == sorted[i-1].Tool &&
			event.At.Sub(sorted[i-1].At).Milliseconds() < 1000 {
			anomalies = append(anomalies, newAnomaly(event, "tool_burst", "medium",
				"Tool burst", "Two consecutive tool events fired within one second.", event.Tool, 0.7))
		}
		if isFailure(event.Status) && float64(baseline.FailureCount)/float64(baseline.EventCount) < 0.1 {
			anomalies = append(anomalies, newAnomaly(event, "failure_anomaly", "medium",
				"Unusual failure", "Failure rate is rare in the baseline.", event.Status, 0.6))
		}
	}
	return anomalies
}

func Correlate(anomalies []Anomaly, assessment Assessment) []Incident {
	if len(anomalies) == 0 && assessment.Score < 50 {
		return []Incident{}
	}
	grouped := map[string][]Anomaly{}
	for _, anomaly := range anomalies {
		key := BaselineKey(anomaly.Actor, anomaly.Entity)
		grouped[key] = append(grouped[key], anomaly)
	}
	if len(grouped) == 0 {
		key := BaselineKey("", "")
		grouped[key] = []Anomaly{}
	}
	incidents := make([]Incident, 0, len(grouped))
	now := time.Now().UTC()
	for _, group := range grouped {
		actor := ""
		entity := ""
		if len(group) > 0 {
			actor, entity = group[0].Actor, group[0].Entity
		}
		severity := "low"
		confidence := 0.0
		kinds := make([]string, 0, len(group))
		for _, anomaly := range group {
			kinds = append(kinds, anomaly.Kind)
			if severityRank(anomaly.Severity) > severityRank(severity) {
				severity = anomaly.Severity
			}
			if anomaly.Confidence > confidence {
				confidence = anomaly.Confidence
			}
		}
		title := "OPSEC posture drift"
		if len(kinds) > 0 {
			title = strings.ReplaceAll(strings.Join(kinds, "+"), "_", " ")
		}
		recommendations := append([]string(nil), assessment.Recommendations...)
		if assessment.Score >= 75 && severityRank(severity) < severityRank("high") {
			severity = "high"
		}
		confidence = math.Min(0.99, confidence+float64(assessment.Score)/1000)
		incidents = append(incidents, Incident{
			Actor: actor, Entity: entity, Title: title, Severity: severity, Confidence: confidence,
			Anomalies: uniqueStrings(kinds), Recommendations: uniqueStrings(recommendations),
			Status: "open", CreatedAt: now,
		})
	}
	sort.Slice(incidents, func(i, j int) bool {
		if severityRank(incidents[i].Severity) == severityRank(incidents[j].Severity) {
			return incidents[i].Confidence > incidents[j].Confidence
		}
		return severityRank(incidents[i].Severity) > severityRank(incidents[j].Severity)
	})
	return incidents
}

func newAnomaly(event BehaviorEvent, kind, severity, title, detail, evidence string, confidence float64) Anomaly {
	return Anomaly{
		Actor: event.Actor, Entity: event.Entity, Kind: kind, Severity: severity, Title: title,
		Detail: detail, Confidence: confidence, Evidence: []string{evidence}, At: event.At,
	}
}

func isFailure(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == "error" || s == "failed" || s == "failure" || s == "denied" || s == "blocked" || s == "rejected"
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
