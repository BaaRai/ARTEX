package qaiqrt

import (
	"strings"
	"testing"
)

func qdtTestGraph() *Graph {
	return BuildGraph(7, []Observation{
		{
			Kind:       ObservationCertificate,
			Text:       "Signature Algorithm: sha256WithRSAEncryption\nPublic-Key: (2048 bit)",
			AssetIDs:   []int64{11},
			Source:     "certificate transparency",
			Public:     true,
			LongLived:  true,
			TrafficIDs: []string{"traffic-9"},
		},
		{
			Kind:   ObservationTLS,
			Text:   "TLS_RSA_WITH_AES_128_CBC_SHA; TLS 1.2",
			Target: "api.example.test:443",
			Source: "tls-scan",
		},
	}, []int64{11})
}

func TestComputeQDTHalfLifeAndDeadlines(t *testing.T) {
	g := qdtTestGraph()
	q := ComputeQDT(g, nil, QDTInput{
		NowYear:               2026,
		DefaultRetentionYears: 7,
		Retention:             map[string]float64{"rsa": 15},
		Owners:                map[string]string{"rsa": "pki-team"},
		ThirdParty:            map[string]bool{"rsa": true},
		BudgetMonths:          6,
	})
	if len(q.Entries) == 0 {
		t.Fatal("expected QDT entries")
	}
	var rsa *QDTEntry
	for i := range q.Entries {
		if q.Entries[i].RuleID == "rsa" {
			rsa = &q.Entries[i]
			break
		}
	}
	if rsa == nil {
		t.Fatalf("rsa entry missing: %+v", q.Entries)
	}
	if rsa.CryptoHalfLifeYears <= 0 || rsa.DecryptByYear <= 2026 {
		t.Fatalf("invalid half-life timeline: %+v", rsa)
	}
	if rsa.MigrationDeadlineYear >= rsa.DecryptByYear {
		t.Fatalf("deadline must precede decrypt year: %+v", rsa)
	}
	if rsa.RiskAtRetention < rsa.RiskNow {
		t.Fatalf("risk should rise across retention: now %.2f, retention %.2f", rsa.RiskNow, rsa.RiskAtRetention)
	}
	if rsa.LeadTimeMonths != 6 {
		t.Fatalf("lead time months = %d, want 6", rsa.LeadTimeMonths)
	}
	if rsa.Owner != "pki-team" || !rsa.ThirdParty {
		t.Fatalf("paper 2605.16549 metadata missing: %+v", rsa)
	}
	if rsa.EvidenceConfidence == "" || rsa.Criticality == "" {
		t.Fatalf("evidence confidence/criticality missing: %+v", rsa)
	}
	if rsa.ExposureStatus == "" || rsa.MigrationWave < 1 || rsa.MigrationWave > 4 || rsa.PriorityScore <= 0 {
		t.Fatalf("exposure register fields missing: %+v", rsa)
	}
	if rsa.WindowStatus == "" {
		t.Fatal("missing window status")
	}
	if q.Summary["expected_crqc_year"] <= 2026 {
		t.Fatalf("expected CRQC year = %v", q.Summary["expected_crqc_year"])
	}
}

func TestComputeQDTCustomHorizons(t *testing.T) {
	q := ComputeQDT(qdtTestGraph(), nil, QDTInput{
		NowYear: 2026,
		Horizons: []QDTHorizon{
			{Label: "near", Year: 2029, Confidence: 0.5},
			{Label: "far", Year: 2040, Confidence: 0.5},
		},
	})
	if len(q.Horizons) != 2 {
		t.Fatalf("horizons = %d, want 2", len(q.Horizons))
	}
	if q.Summary["expected_crqc_year"] < 2030 || q.Summary["expected_crqc_year"] > 2040 {
		t.Fatalf("expected weighted year, got %v", q.Summary["expected_crqc_year"])
	}
	for _, e := range q.Entries {
		if len(e.HorizonDetails) != 2 {
			t.Fatalf("entry %s has %d horizon details", e.Key, len(e.HorizonDetails))
		}
	}
}

func TestQDTMarkdown(t *testing.T) {
	q := ComputeQDT(qdtTestGraph(), nil, QDTInput{NowYear: 2026})
	md := QDTMarkdown(q, qdtTestGraph())
	for _, want := range []string{"QUARTEX-QDT", "Crypto half-life", "Scenario horizon", "Exposure", "Migration wave", "rsa"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}
