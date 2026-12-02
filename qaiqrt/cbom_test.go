package qaiqrt

import (
	"strings"
	"testing"
)

func TestBuildCBOMFromGraph(t *testing.T) {
	g := qdtTestGraph()
	q := ComputeQDT(g, nil, QDTInput{
		NowYear:               2026,
		DefaultRetentionYears: 10,
		Owners:                map[string]string{"rsa": "pki-team"},
	})
	bom := BuildCBOM(g, nil, q)
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.6" {
		t.Fatalf("unexpected BOM header: %+v", bom)
	}
	serial, _ := bom["serialNumber"].(string)
	if !strings.HasPrefix(serial, "urn:uuid:") {
		t.Fatalf("serialNumber = %q", serial)
	}
	components, ok := bom["components"].([]any)
	if !ok || len(components) == 0 {
		t.Fatalf("components = %T %+v", bom["components"], bom["components"])
	}
	var rsa map[string]any
	for _, raw := range components {
		c, _ := raw.(map[string]any)
		if strings.Contains(strings.ToLower(c["name"].(string)), "rsa") {
			rsa = c
			break
		}
	}
	if rsa == nil {
		t.Fatal("RSA crypto asset missing from CBOM")
	}
	crypto, ok := rsa["cryptoProperties"].(map[string]any)
	if !ok || crypto["assetType"] != "algorithm" {
		t.Fatalf("cryptoProperties = %+v", rsa["cryptoProperties"])
	}
	algorithm, _ := crypto["algorithm"].(map[string]any)
	if algorithm["variant"] != "RSA" {
		t.Fatalf("variant = %v", algorithm["variant"])
	}
	evidence, _ := rsa["evidence"].(map[string]any)
	if len(evidence["occurrences"].([]any)) == 0 {
		t.Fatal("expected evidence occurrences")
	}
	props := rsa["properties"].([]any)
	var qerOwner bool
	for _, raw := range props {
		p, _ := raw.(map[string]any)
		if p["name"] == "qer.owner" && p["value"] == "pki-team" {
			qerOwner = true
		}
	}
	if !qerOwner {
		t.Fatalf("QER owner annotation missing: %+v", props)
	}
	deps, ok := bom["dependencies"].([]any)
	if !ok || len(deps) == 0 {
		t.Fatalf("dependencies = %+v", bom["dependencies"])
	}
}

func TestBuildCBOMEmptyGraph(t *testing.T) {
	bom := BuildCBOM(nil, nil, nil)
	components, _ := bom["components"].([]any)
	if len(components) != 0 {
		t.Fatalf("empty graph produced components: %+v", components)
	}
}
