package opsecueba

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type Signal struct {
	ID        int64     `json:"id,omitempty"`
	Source    string    `json:"source"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Actor     string    `json:"actor,omitempty"`
	Entity    string    `json:"entity,omitempty"`
	Target    string    `json:"target,omitempty"`
	Indicator string    `json:"indicator,omitempty"`
	Evidence  []string  `json:"evidence,omitempty"`
	At        time.Time `json:"at"`
}

func (s Signal) Validate() error {
	if strings.TrimSpace(s.Source) == "" {
		return fmt.Errorf("source is required")
	}
	if strings.TrimSpace(s.Kind) == "" {
		return fmt.Errorf("kind is required")
	}
	if severityWeight(s.Severity) < 0 {
		return fmt.Errorf("unknown severity %q", s.Severity)
	}
	return nil
}

type TrafficSample struct {
	ID        int64     `json:"id,omitempty"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	UserAgent string    `json:"user_agent,omitempty"`
	Headers   []string  `json:"headers,omitempty"`
	At        time.Time `json:"at"`
	BytesOut  int64     `json:"bytes_out,omitempty"`
	Status    int       `json:"status,omitempty"`
}

type Fingerprint struct {
	Samples          int      `json:"samples"`
	UniqueUA         int      `json:"unique_ua"`
	UAUniqueness     float64  `json:"ua_uniqueness"`
	HeaderSignatures int      `json:"header_signatures"`
	RareHeaderRatio  float64  `json:"rare_header_ratio"`
	TimingCV         float64  `json:"timing_cv"`
	BytesOutCV       float64  `json:"bytes_out_cv"`
	Fingerprintable  bool     `json:"fingerprintable"`
	Findings         []string `json:"findings,omitempty"`
}

type Dimension struct {
	Name     string   `json:"name"`
	Score    int      `json:"score"`
	Level    string   `json:"level"`
	Findings []string `json:"findings,omitempty"`
}

type Assessment struct {
	Score           int         `json:"score"`
	Level           string      `json:"level"`
	Dimensions      []Dimension `json:"dimensions"`
	Fingerprint     Fingerprint `json:"fingerprint"`
	Recommendations []string    `json:"recommendations,omitempty"`
	EvaluatedAt     time.Time   `json:"evaluated_at"`
}

type dimensionRule struct {
	name   string
	kinds  map[string]bool
	weight float64
	advice string
}

var dimensionRules = []dimensionRule{
	{name: "exposure", kinds: set("evidence_exposure", "secret_output", "pii_output", "public_link", "canary_hit"), weight: 0.22, advice: "Mask sensitive values and keep evidence inside the approved store."},
	{name: "noise", kinds: set("scan_burst", "request_flood", "repeat_probe", "rate_limit"), weight: 0.16, advice: "Apply jitter, host pacing and GET dedup before the next wave."},
	{name: "scope", kinds: set("out_of_scope", "scope_change", "unapproved_target", "third_party_hit"), weight: 0.20, advice: "Freeze the task and re-confirm target scope before continuing."},
	{name: "credential", kinds: set("credential_reuse", "credential_in_log", "shared_secret", "key_reuse"), weight: 0.16, advice: "Rotate the exposed secret and use per-target credentials."},
	{name: "persistence", kinds: set("persistence", "ssh_key", "cron", "service_install", "web_shell"), weight: 0.12, advice: "Remove unapproved persistence and verify the rollback path."},
	{name: "exfiltration", kinds: set("large_upload", "external_post", "dns_tunnel", "covert_channel"), weight: 0.14, advice: "Throttle egress and review outbound payloads against scope."},
}

func set(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

func severityWeight(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return 0
	case "low":
		return 20
	case "medium":
		return 50
	case "high":
		return 80
	case "critical":
		return 100
	default:
		return -1
	}
}

func Assess(signals []Signal, traffic []TrafficSample, hits []CanaryHit) Assessment {
	fp := assessFingerprint(traffic)
	dimensions := make([]Dimension, 0, len(dimensionRules))
	total := 0.0
	criticalDimensions := 0
	for _, rule := range dimensionRules {
		score := 0
		findings := make([]string, 0)
		for _, s := range signals {
			if !rule.kinds[strings.ToLower(s.Kind)] {
				continue
			}
			w := severityWeight(s.Severity)
			if w > score {
				score = w
			}
			if s.Indicator != "" {
				findings = append(findings, s.Indicator)
			} else {
				findings = append(findings, s.Kind)
			}
		}
		if rule.name == "noise" {
			noise := int(fp.UAUniqueness * 100)
			if int(fp.RareHeaderRatio*100) > noise {
				noise = int(fp.RareHeaderRatio * 100)
			}
			if fp.TimingCV > 0 && fp.TimingCV < 0.15 {
				noise = 90
				findings = append(findings, "regular request timing")
			}
			if noise > score {
				score = noise
			}
		}
		if rule.name == "exposure" && len(hits) > 0 {
			if score < 80 {
				score = 80
			}
			findings = append(findings, fmt.Sprintf("%d canary hit(s)", len(hits)))
		}
		if rule.name == "exfiltration" && fp.BytesOutCV > 1.5 {
			if score < 70 {
				score = 70
			}
			findings = append(findings, "outbound volume burst")
		}
		if score > 0 {
			findings = uniqueStrings(findings)
			if len(findings) > 5 {
				findings = findings[:5]
			}
			total += float64(score) * rule.weight
			if score >= 75 {
				criticalDimensions++
			}
			dimensions = append(dimensions, Dimension{Name: rule.name, Score: score, Level: scoreLevel(score), Findings: findings})
		}
	}
	total += float64(criticalDimensions) * 5
	if total > 100 {
		total = 100
	}
	score := int(math.Round(total))
	recommendations := make([]string, 0)
	for _, d := range dimensions {
		if d.Score >= 50 {
			for _, rule := range dimensionRules {
				if rule.name == d.Name {
					recommendations = append(recommendations, rule.advice)
					break
				}
			}
		}
	}
	return Assessment{
		Score: score, Level: scoreLevel(score), Dimensions: dimensions, Fingerprint: fp,
		Recommendations: uniqueStrings(recommendations), EvaluatedAt: time.Now().UTC(),
	}
}

func assessFingerprint(traffic []TrafficSample) Fingerprint {
	fp := Fingerprint{Samples: len(traffic), Findings: []string{}}
	if len(traffic) == 0 {
		return fp
	}
	sorted := append([]TrafficSample(nil), traffic...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].At.Before(sorted[j].At) })
	ua := map[string]int{}
	headerSets := map[string]int{}
	for _, sample := range sorted {
		agent := strings.TrimSpace(sample.UserAgent)
		if agent == "" {
			agent = "missing"
		}
		ua[agent]++
		headers := append([]string(nil), sample.Headers...)
		sort.Strings(headers)
		headerSets[strings.Join(headers, "|")]++
		if isGenericAgent(agent) {
			fp.Findings = appendUnique(fp.Findings, "generic client signature")
		}
	}
	fp.UniqueUA = len(ua)
	fp.UAUniqueness = float64(fp.UniqueUA) / float64(len(sorted))
	fp.HeaderSignatures = len(headerSets)
	minHeaderRatio := 1.0
	for _, count := range headerSets {
		ratio := float64(count) / float64(len(sorted))
		if ratio < minHeaderRatio {
			minHeaderRatio = ratio
		}
	}
	fp.RareHeaderRatio = 1 - minHeaderRatio
	intervals := make([]float64, 0, len(sorted)-1)
	bytesOut := make([]float64, 0, len(sorted))
	for i, sample := range sorted {
		bytesOut = append(bytesOut, float64(sample.BytesOut))
		if i > 0 {
			intervals = append(intervals, float64(sample.At.Sub(sorted[i-1].At).Milliseconds()))
		}
	}
	fp.TimingCV = coefficientOfVariation(intervals)
	fp.BytesOutCV = coefficientOfVariation(bytesOut)
	if fp.UAUniqueness > 0.5 {
		fp.Findings = appendUnique(fp.Findings, "high user-agent diversity")
	}
	if len(sorted) >= 4 && fp.RareHeaderRatio > 0.7 {
		fp.Findings = appendUnique(fp.Findings, "rare header fingerprint")
	}
	if len(intervals) >= 4 && fp.TimingCV > 0 && fp.TimingCV < 0.15 {
		fp.Findings = appendUnique(fp.Findings, "regular request cadence")
	}
	if len(sorted) >= 4 && fp.BytesOutCV > 1.5 {
		fp.Findings = appendUnique(fp.Findings, "outbound volume burst")
	}
	fp.Fingerprintable = len(fp.Findings) > 0
	return fp
}

func isGenericAgent(agent string) bool {
	a := strings.ToLower(agent)
	for _, needle := range []string{"curl", "wget", "python", "go-http-client", "axios", "postman"} {
		if strings.Contains(a, needle) {
			return true
		}
	}
	return false
}

func coefficientOfVariation(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(len(values))
	if mean <= 0 {
		return 0
	}
	variance := 0.0
	for _, v := range values {
		d := v - mean
		variance += d * d
	}
	return math.Sqrt(variance/float64(len(values))) / mean
}

func scoreLevel(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "elevated"
	default:
		return "low"
	}
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = appendUnique(out, v)
	}
	return out
}

func appendUnique(out []string, v string) []string {
	if v == "" {
		return out
	}
	for _, existing := range out {
		if existing == v {
			return out
		}
	}
	return append(out, v)
}
