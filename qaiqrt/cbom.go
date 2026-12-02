package qaiqrt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var cbomModeRE = regexp.MustCompile(`(?i)\b(CBC|GCM|CTR|ECB|OFB|CFB)\b`)

func BuildCBOM(g *Graph, run *RunResult, qdt *QDTRun) map[string]any {
	components := []any{}
	dependencies := []any{}
	if g == nil {
		return map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
			"serialNumber": cbomSerial(0, 0, nil),
			"metadata": map[string]any{
				"timestamp": time.Now().UTC().Format(time.RFC3339),
				"tools":     []any{map[string]any{"vendor": "ARTEX", "name": "QUARTEX-QRT CBOM", "version": "1"}},
				"component": map[string]any{"type": "application", "name": "empty-graph"},
			},
			"components": components, "dependencies": dependencies,
		}
	}
	qdtByRule := map[string]QDTEntry{}
	if qdt != nil {
		for _, e := range qdt.Entries {
			qdtByRule[e.RuleID] = e
		}
	}
	runByKey := map[string]Candidate{}
	if run != nil {
		for _, c := range run.Candidates {
			runByKey[c.Key] = c
		}
	}
	keys := sortedNodeKeys(g.Nodes)
	refs := make(map[string]string, len(keys))
	for _, key := range keys {
		n := g.Nodes[key]
		ref := cbomRef(n)
		refs[key] = ref
		components = append(components, cbomComponent(n, ref, qdtByRule, runByKey))
	}
	for _, edge := range g.Edges {
		from, okFrom := refs[edge.From]
		to, okTo := refs[edge.To]
		if !okFrom || !okTo {
			continue
		}
		dependencies = append(dependencies, map[string]any{
			"ref": from, "dependsOn": []string{to},
			"properties": cbomProperties(map[string]string{
				"qrt.relation": edge.Rel,
				"qrt.weight":   fmt.Sprintf("%.2f", edge.Weight),
				"qrt.evidence": cbomEvidenceLine(edge.Evidence),
			}),
		})
	}
	return map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": cbomSerial(g.ID, g.TaskID, keys),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     []any{map[string]any{"vendor": "ARTEX", "name": "QUARTEX-QRT CBOM", "version": "1"}},
			"component": map[string]any{
				"type": "application", "bom-ref": fmt.Sprintf("qrt:graph:%d", g.ID),
				"name": fmt.Sprintf("task-%d-qrt-graph-%d", g.TaskID, g.ID),
				"properties": cbomProperties(map[string]string{
					"qrt.observations": fmt.Sprintf("%d", g.Summary.Observations),
					"qrt.algorithms":   fmt.Sprintf("%d", g.Summary.Algorithms),
					"qrt.score":        fmt.Sprintf("%.0f", g.Summary.Score),
				}),
			},
		},
		"components":   components,
		"dependencies": dependencies,
	}
}

func cbomComponent(n *Node, ref string, qdtByRule map[string]QDTEntry, runByKey map[string]Candidate) map[string]any {
	props := map[string]string{
		"qrt.key":   n.Key,
		"qrt.kind":  n.Kind,
		"qrt.score": fmt.Sprintf("%.2f", n.Score),
	}
	assetIDs := []string{}
	for _, id := range n.AssetIDs {
		assetIDs = append(assetIDs, fmt.Sprintf("%d", id))
	}
	if len(assetIDs) > 0 {
		props["qrt.asset_ids"] = strings.Join(assetIDs, ",")
	}
	if n.ExplorationNodeID > 0 {
		props["qrt.exploration_node_id"] = fmt.Sprintf("%d", n.ExplorationNodeID)
	}
	component := map[string]any{
		"type":        cbomComponentType(n.Kind),
		"bom-ref":     ref,
		"name":        n.Label,
		"description": n.Label,
		"properties":  cbomProperties(props),
		"evidence": map[string]any{
			"occurrences": cbomOccurrences(n.Evidence),
		},
	}
	if n.Kind != NodeAlgorithm && n.Kind != NodeProtocol {
		return component
	}
	p := PQCEntry{}
	if len(n.PQC) > 0 {
		p = n.PQC[0]
	}
	evidence := cbomEvidenceLine(n.Evidence)
	algorithm := map[string]any{
		"variant": cbomVariant(p, n.Label),
	}
	if primitive := cbomPrimitive(p, n.Label, evidence); primitive != "" {
		algorithm["primitive"] = primitive
	}
	if mode := cbomModeRE.FindString(evidence); mode != "" {
		algorithm["mode"] = strings.ToUpper(mode)
	}
	crypto := map[string]any{
		"assetType": cbomAssetType(n.Kind),
		"algorithm": algorithm,
	}
	if materials := cbomMaterials(n.Evidence); len(materials) > 0 {
		crypto["relatedCryptoMaterials"] = materials
	}
	component["cryptoProperties"] = crypto
	extra := map[string]string{
		"qrt.pqc.id":          p.ID,
		"qrt.pqc.severity":    p.Severity,
		"qrt.pqc.impact":      p.QuantumImpact,
		"qrt.pqc.replacement": p.Replacement,
		"qrt.operation":       cbomOperation(p.ID, n.Label),
	}
	if c, ok := runByKey[n.Key]; ok {
		extra["qrt.selected"] = fmt.Sprintf("%t", c.Selected)
		extra["qrt.cost"] = fmt.Sprintf("%.1f", c.Cost)
		extra["qrt.intent"] = c.Intent
		if len(c.NIST) > 0 {
			extra["qrt.nist"] = strings.Join(c.NIST, " · ")
		}
	}
	if e, ok := qdtByRule[p.ID]; ok {
		extra["qer.exposure_status"] = e.ExposureStatus
		extra["qer.priority_score"] = fmt.Sprintf("%.2f", e.PriorityScore)
		extra["qer.migration_wave"] = fmt.Sprintf("%d", e.MigrationWave)
		extra["qer.owner"] = e.Owner
		extra["qer.evidence_confidence"] = e.EvidenceConfidence
	}
	component["properties"] = append(component["properties"].([]any), cbomProperties(extra)...)
	return component
}

func cbomProperties(values map[string]string) []any {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		if values[k] == "" {
			continue
		}
		out = append(out, map[string]any{"name": k, "value": values[k]})
	}
	return out
}

func cbomOccurrences(refs []EvidenceRef) []any {
	out := make([]any, 0, len(refs))
	for _, r := range refs {
		occ := map[string]any{"location": r.Kind + ":" + r.Value}
		if r.Detail != "" {
			occ["additionalData"] = r.Detail
		}
		out = append(out, occ)
	}
	return out
}

func cbomEvidenceLine(refs []EvidenceRef) string {
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		parts = append(parts, strings.ToLower(r.Kind+" "+r.Value+" "+r.Detail))
	}
	return strings.Join(parts, " ")
}

func cbomMaterials(refs []EvidenceRef) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, r := range refs {
		hay := strings.ToLower(r.Kind + " " + r.Value)
		material := ""
		switch {
		case strings.Contains(hay, "cert"), strings.Contains(hay, "x509"):
			material = "certificate"
		case strings.Contains(hay, "key"), strings.Contains(hay, "jwt"):
			material = "key"
		case strings.Contains(hay, "traffic"), strings.Contains(hay, "target"):
			material = "captured-traffic"
		case strings.Contains(hay, "finding"):
			material = "finding"
		}
		if material == "" || seen[material] {
			continue
		}
		seen[material] = true
		out = append(out, map[string]any{"type": material, "description": r.Value})
	}
	return out
}

func cbomRef(n *Node) string {
	if n == nil {
		return "qrt:unknown"
	}
	return fmt.Sprintf("qrt:%s:%s", n.Kind, n.Key)
}

func cbomComponentType(kind string) string {
	switch kind {
	case NodeAlgorithm, NodeProtocol:
		return "cryptographic-asset"
	case NodeAsset:
		return "application"
	case NodeEvidence:
		return "data"
	default:
		return "application"
	}
}

func cbomAssetType(kind string) string {
	if kind == NodeProtocol {
		return "protocol"
	}
	return "algorithm"
}

func cbomVariant(p PQCEntry, label string) string {
	if p.ID != "" {
		switch p.ID {
		case "rsa":
			return "RSA"
		case "ecdsa":
			return "ECDSA"
		case "ecdh":
			return "ECDH"
		case "aes128":
			return "AES-128"
		case "sha1":
			return "SHA-1"
		case "md5":
			return "MD5"
		case "3des":
			return "3DES"
		case "tls12":
			return "TLS 1.2"
		case "x509":
			return "X.509"
		}
	}
	if i := strings.Index(label, "("); i > 0 {
		return strings.TrimSpace(label[:i])
	}
	return label
}

func cbomPrimitive(p PQCEntry, label, evidence string) string {
	hay := strings.ToLower(label + " " + evidence + " " + p.Algorithm)
	for _, v := range []string{"signature", "key exchange", "encryption", "hash", "certificate"} {
		if strings.Contains(hay, v) {
			return v
		}
	}
	switch p.ID {
	case "rsa", "ecdsa":
		return "signature"
	case "ecdh":
		return "key exchange"
	case "aes128", "3des":
		return "encryption"
	case "sha1", "md5":
		return "hash"
	case "x509":
		return "certificate"
	}
	return ""
}

func cbomOperation(ruleID, label string) string {
	hay := strings.ToLower(ruleID + " " + label)
	switch {
	case strings.Contains(hay, "sign"), strings.Contains(hay, "jwt"), strings.Contains(hay, "rsa"), strings.Contains(hay, "ecdsa"):
		return "sign/verify"
	case strings.Contains(hay, "ecdh"), strings.Contains(hay, "key exchange"), strings.Contains(hay, "tls"):
		return "key-exchange"
	case strings.Contains(hay, "encrypt"), strings.Contains(hay, "aes"), strings.Contains(hay, "3des"):
		return "encrypt/decrypt"
	case strings.Contains(hay, "sha"), strings.Contains(hay, "md5"), strings.Contains(hay, "hash"):
		return "hash"
	default:
		return "observed"
	}
}

func cbomSerial(graphID, taskID int64, keys []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%d:", taskID, graphID)
	for _, k := range keys {
		h.Write([]byte(k))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", sum[0:8], sum[8:12], sum[12:16], sum[16:20], sum[20:32])
}
