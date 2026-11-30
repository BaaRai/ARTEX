package opsecueba

import (
	"strings"
	"testing"
	"time"
)

func TestAssessAndFingerprint(t *testing.T) {
	base := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	traffic := make([]TrafficSample, 0, 6)
	for i := 0; i < 6; i++ {
		traffic = append(traffic, TrafficSample{
			Host: "target.internal", Method: "GET", UserAgent: "curl/8.0",
			Headers: []string{"Authorization", "X-Request-Id"}, At: base.Add(time.Duration(i) * 2 * time.Second),
			BytesOut: int64(100 + i*5),
		})
	}
	signals := []Signal{
		{Source: "guard", Kind: "out_of_scope", Severity: "critical", Indicator: "third-party host"},
		{Source: "evidence", Kind: "secret_output", Severity: "high", Indicator: "token in evidence"},
	}
	assessment := Assess(signals, traffic, []CanaryHit{{Tag: "asset"}})
	if assessment.Score < 50 || assessment.Level == "low" {
		t.Fatalf("assessment = %+v", assessment)
	}
	if !assessment.Fingerprint.Fingerprintable {
		t.Fatalf("fingerprint = %+v", assessment.Fingerprint)
	}
	if assessment.Fingerprint.TimingCV > 0.15 {
		t.Fatalf("timing cv = %f", assessment.Fingerprint.TimingCV)
	}
	if len(assessment.Recommendations) == 0 {
		t.Fatal("expected recommendations")
	}
}

func TestCanaryMintVerifyAndCheck(t *testing.T) {
	token := Mint("local-secret", "Billing DB", 42)
	if !Verify(token, "local-secret") {
		t.Fatal("valid token failed verification")
	}
	if Verify(token, "other-secret") {
		t.Fatal("invalid token passed verification")
	}
	hits := Check("leaked value: "+token.Value+" in proxy log", []CanaryToken{token}, "traffic", "/api/log")
	if len(hits) != 1 || hits[0].CanaryID != token.ID || strings.Contains(hits[0].Excerpt, token.Value) {
		t.Fatalf("hits = %+v", hits)
	}
}

func TestUEBABaselineDetectAndCorrelate(t *testing.T) {
	base := time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	history := make([]BehaviorEvent, 0, 6)
	for i := 0; i < 6; i++ {
		history = append(history, BehaviorEvent{
			Actor: "worker-1", Entity: "task-7", Action: "http_get", Tool: "curl",
			Host: "target.internal", BytesOut: 100, InScope: true, At: base.Add(time.Duration(i) * time.Minute),
		})
	}
	baseline := BuildBaseline(history)["worker-1\x00task-7"]
	if baseline.EventCount != 6 || baseline.MeanBytesOut != 100 {
		t.Fatalf("baseline = %+v", baseline)
	}
	recent := []BehaviorEvent{{
		Actor: "worker-1", Entity: "task-7", Action: "canary_hit", Tool: "powershell",
		Host: "evil.example", BytesOut: 9000, InScope: false, At: base.Add(3 * time.Hour),
	}}
	anomalies := Detect(baseline, recent)
	kinds := map[string]bool{}
	for _, anomaly := range anomalies {
		kinds[anomaly.Kind] = true
	}
	for _, kind := range []string{"new_tool", "new_host", "off_hours", "volume_spike", "scope_drift", "canary_hit"} {
		if !kinds[kind] {
			t.Fatalf("missing %s in %v", kind, kinds)
		}
	}
	incidents := Correlate(anomalies, Assess(nil, nil, nil))
	if len(incidents) != 1 || incidents[0].Severity != "critical" {
		t.Fatalf("incidents = %+v", incidents)
	}
}

func TestSignalValidation(t *testing.T) {
	if err := (Signal{}).Validate(); err == nil {
		t.Fatal("expected validation error")
	}
	if err := (Signal{Source: "guard", Kind: "scan_burst", Severity: "low"}).Validate(); err != nil {
		t.Fatal(err)
	}
}
