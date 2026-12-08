package qaiqrt

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/qai"
)

var (
	tlsSuiteRE   = regexp.MustCompile(`(?i)\bTLS_[A-Z0-9_]+\b`)
	jwtAlgRE     = regexp.MustCompile(`(?i)"alg"\s*:\s*"([A-Za-z0-9_-]+)"`)
	certSigRE    = regexp.MustCompile(`(?i)signature algorithm:\s*([^\n]+)`)
	certKeyRE    = regexp.MustCompile(`(?i)public-key:\s*\(([0-9]+)\s*bit\)`)
	configLineRE = regexp.MustCompile(`(?im)^\s*(ssl_protocols|ssl_ciphers?|cipher|signature_algorithm|jwt[^\s]*alg|private_key)\s+(.+)$`)
	tlsLegacyRE  = regexp.MustCompile(`(?i)\bTLSv?(?:1\.0|1\.1|1\.2)\b|\bTLS 1\.[012]\b`)
)

func BuildGraph(taskID int64, observations []Observation, scope []int64) *Graph {
	g := &Graph{
		TaskID: taskID,
		Scope:  Scope{TaskID: taskID, AssetIDs: append([]int64(nil), scope...)},
		Nodes:  map[string]*Node{},
		Edges:  []Edge{},
	}
	allowed := map[int64]bool{}
	for _, id := range scope {
		allowed[id] = true
	}
	for _, o := range observations {
		if len(scope) > 0 && !assetInScope(o.AssetIDs, allowed) {
			continue
		}
		refs := evidenceRefs(o)
		label := o.Label
		if label == "" {
			label = o.Target
		}
		if label == "" {
			label = o.Kind
		}
		if label == "" {
			label = ObservationUnknown
		}
		obsKey := nodeKey(NodeEvidence, label, o.Source, o.Target)
		obsNode := ensureNode(g, obsKey, NodeEvidence, label)
		se := parseObservationStructured(o)
		obsNode.Payload = map[string]any{
			"observation_kind": o.Kind,
			"target":           o.Target,
			"source":           o.Source,
			"text":             snippet(o.Text, 600),
			"sensitivity":      o.Sensitivity,
			"public":           o.Public,
			"long_lived":       o.LongLived,
		}
		if len(se.Certs) > 0 {
			obsNode.Payload["parsed_certs"] = se.Certs
		}
		if len(se.JWTs) > 0 {
			obsNode.Payload["parsed_jwts"] = se.JWTs
		}
		if len(se.TLS) > 0 {
			obsNode.Payload["parsed_tls"] = se.TLS
		}
		obsNode.Evidence = appendUniqueRefs(obsNode.Evidence, refs)
		obsNode.AssetIDs = unionInt64(obsNode.AssetIDs, o.AssetIDs)
		if o.ExploredNode > 0 {
			obsNode.ExplorationNodeID = o.ExploredNode
		}
		for _, aid := range o.AssetIDs {
			assetKey := nodeKey(NodeAsset, fmt.Sprintf("asset-%d", aid))
			assetNode := ensureNode(g, assetKey, NodeAsset, fmt.Sprintf("asset %d", aid))
			assetNode.AssetIDs = unionInt64(assetNode.AssetIDs, []int64{aid})
			assetNode.Evidence = appendUniqueRefs(assetNode.Evidence, refs)
			g.Edges = appendEdge(g.Edges, Edge{
				From: assetKey, To: obsKey, Rel: RelObservedOn, Weight: 1,
				Evidence: refs,
			})
		}
		for _, fid := range o.FindingIDs {
			key := nodeKey(NodeEvidence, fmt.Sprintf("finding-%d", fid))
			fNode := ensureNode(g, key, NodeEvidence, fmt.Sprintf("finding %d", fid))
			fNode.Payload = map[string]any{"finding_id": fid}
			g.Edges = appendEdge(g.Edges, Edge{
				From: key, To: obsKey, Rel: RelDerived, Weight: 1,
				Evidence: []EvidenceRef{{Kind: "finding", Value: fmt.Sprint(fid)}},
			})
		}
		for _, n := range o.NodeIDs {
			key := nodeKey(NodeEvidence, fmt.Sprintf("node-%d", n))
			nNode := ensureNode(g, key, NodeEvidence, fmt.Sprintf("exploration node %d", n))
			nNode.ExplorationNodeID = n
			g.Edges = appendEdge(g.Edges, Edge{
				From: key, To: obsKey, Rel: RelDerived, Weight: 1,
				Evidence: []EvidenceRef{{Kind: "exploration_node", Value: fmt.Sprint(n)}},
			})
		}
		issues := collectIssues(o, se)
		for _, iss := range issues {
			algKey := nodeKey(NodeAlgorithm, iss.ID)
			alg := ensureNode(g, algKey, NodeAlgorithm, iss.Algorithm)
			alg.PQC = appendPQC(alg.PQC, iss)
			alg.Payload = map[string]any{
				"rule_id": iss.ID, "replacement": iss.Replacement,
				"quantum_impact": iss.QuantumImpact, "note": iss.Note,
			}
			alg.Score = maxFloat(alg.Score, issueScore(iss, o))
			alg.Evidence = appendUniqueRefs(alg.Evidence, refs)
			alg.AssetIDs = unionInt64(alg.AssetIDs, o.AssetIDs)
			obsNode.Score = maxFloat(obsNode.Score, alg.Score)
			g.Edges = appendEdge(g.Edges, Edge{
				From: obsKey, To: algKey, Rel: RelUses, Weight: weightForIssue(iss),
				Evidence: refs,
			})
			for _, aid := range o.AssetIDs {
				assetKey := nodeKey(NodeAsset, fmt.Sprintf("asset-%d", aid))
				g.Edges = appendEdge(g.Edges, Edge{
					From: algKey, To: assetKey, Rel: RelExposes, Weight: weightForIssue(iss),
					Evidence: refs,
				})
			}
		}
		if strings.Contains(strings.ToLower(o.Text), "tls") || o.Kind == ObservationTLS {
			protoKey := nodeKey(NodeProtocol, "tls")
			proto := ensureNode(g, protoKey, NodeProtocol, "TLS")
			proto.Evidence = appendUniqueRefs(proto.Evidence, refs)
			g.Edges = appendEdge(g.Edges, Edge{
				From: obsKey, To: protoKey, Rel: RelUses, Weight: 1, Evidence: refs,
			})
		}
	}
	finalizeGraph(g)
	return g
}

func ensureNode(g *Graph, key, kind, label string) *Node {
	if n, ok := g.Nodes[key]; ok {
		return n
	}
	n := &Node{Key: key, Kind: kind, Label: label, Payload: map[string]any{}}
	g.Nodes[key] = n
	return n
}

func appendEdge(edges []Edge, e Edge) []Edge {
	for i := range edges {
		if edges[i].From == e.From && edges[i].To == e.To && edges[i].Rel == e.Rel {
			edges[i].Weight = maxFloat(edges[i].Weight, e.Weight)
			edges[i].Evidence = appendUniqueRefs(edges[i].Evidence, e.Evidence)
			return edges
		}
	}
	return append(edges, e)
}

func finalizeGraph(g *Graph) {
	keys := make([]string, 0, len(g.Nodes))
	for k := range g.Nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	assets := map[string]bool{}
	var maxScore float64
	for _, k := range keys {
		n := g.Nodes[k]
		if n.Kind == NodeAsset {
			assets[k] = true
		}
		if n.Kind == NodeAlgorithm {
			g.Summary.Algorithms++
			for _, p := range n.PQC {
				switch p.Severity {
				case "critical":
					g.Summary.Critical++
				case "high":
					g.Summary.High++
				}
			}
		}
		maxScore = maxFloat(maxScore, n.Score)
	}
	g.Summary.Assets = len(assets)
	g.Summary.Observations = len(keys)
	g.Summary.Score = maxScore
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].Rel != g.Edges[j].Rel {
			return g.Edges[i].Rel < g.Edges[j].Rel
		}
		return g.Edges[i].To < g.Edges[j].To
	})
}

func collectIssues(o Observation, se structuredEvidence) []PQCEntry {
	seen := map[string]bool{}
	var out []PQCEntry
	add := func(e PQCEntry) {
		if e.ID == "" || seen[e.ID] {
			return
		}
		seen[e.ID] = true
		out = append(out, e)
	}
	collectStructuredIssues(o, se, add)
	convert := func(issues []qai.CryptoIssue) {
		for _, i := range issues {
			add(PQCEntry{
				ID: i.ID, Algorithm: i.Algorithm, Evidence: i.Evidence,
				Severity: i.Severity, QuantumImpact: i.QuantumImpact,
				Replacement: i.Replacement, Note: i.Note,
			})
		}
	}
	sanitized := sanitizeForFallbackPQC(o.Text)
	convert(qai.AssessPQC(sanitized))
	for _, suite := range tlsSuiteRE.FindAllString(sanitized, -1) {
		upper := strings.ToUpper(suite)
		if strings.Contains(upper, "RSA") {
			add(syntheticIssue("rsa", sanitized))
		}
		if strings.Contains(upper, "ECDHE") || strings.Contains(upper, "ECDSA") {
			add(syntheticIssue("ecdsa", sanitized))
		}
		if strings.Contains(upper, "AES_128") {
			add(syntheticIssue("aes128", sanitized))
		}
		if strings.Contains(upper, "3DES") || strings.Contains(upper, "DES_CBC3") {
			add(syntheticIssue("3des", sanitized))
		}
	}
	for _, alg := range jwtAlgRE.FindAllStringSubmatch(sanitized, -1) {
		if len(alg) < 2 {
			continue
		}
		switch strings.ToUpper(alg[1]) {
		case "RS256", "RS512", "ES256", "ES512", "PS256", "PS512":
			add(syntheticIssue("rs256", sanitized))
		}
	}
	for _, sig := range certSigRE.FindAllStringSubmatch(sanitized, -1) {
		if len(sig) < 2 {
			continue
		}
		if strings.Contains(strings.ToLower(sig[1]), "rsa") {
			add(syntheticIssue("rsa", sig[1]))
		}
		if strings.Contains(strings.ToLower(sig[1]), "ecdsa") {
			add(syntheticIssue("ecdsa", sig[1]))
		}
		if strings.Contains(strings.ToLower(sig[1]), "sha1") {
			add(syntheticIssue("sha1", sig[1]))
		}
	}
	if certKeyRE.MatchString(sanitized) {
		add(syntheticIssue("x509", sanitized))
	}
	for _, line := range configLineRE.FindAllStringSubmatch(sanitized, -1) {
		if len(line) < 3 {
			continue
		}
		convert(qai.AssessPQC(line[0]))
		if tlsLegacyRE.MatchString(line[2]) {
			add(syntheticIssue("tls12", line[0]))
		}
	}
	return out
}

func syntheticIssue(id, evidence string) PQCEntry {
	known := map[string]PQCEntry{}
	for _, i := range qai.AssessPQC(evidence) {
		known[i.ID] = PQCEntry{
			ID: i.ID, Algorithm: i.Algorithm, Evidence: i.Evidence,
			Severity: i.Severity, QuantumImpact: i.QuantumImpact,
			Replacement: i.Replacement, Note: i.Note,
		}
	}
	if hit, ok := known[id]; ok {
		hit.Evidence = snippet(evidence, 220)
		return hit
	}
	rules := map[string]PQCEntry{
		"rsa":    {ID: "rsa", Algorithm: "RSA (any key size)", Severity: "critical", QuantumImpact: "shor", Replacement: "ML-KEM-768 + ML-DSA-65", Note: "RSA public-key operations are broken by Shor's algorithm."},
		"ecdsa":  {ID: "ecdsa", Algorithm: "ECDSA / ECDH", Severity: "critical", QuantumImpact: "shor", Replacement: "ML-DSA-65 / ML-KEM-768", Note: "Elliptic-curve discrete log is broken by Shor's algorithm."},
		"aes128": {ID: "aes128", Algorithm: "AES-128", Severity: "medium", QuantumImpact: "grover", Replacement: "AES-256", Note: "Grover halves the effective symmetric key strength."},
		"3des":   {ID: "3des", Algorithm: "3DES / DES", Severity: "high", QuantumImpact: "grover", Replacement: "AES-256-GCM", Note: "Small effective key size; Grover lowers it further."},
		"rs256":  {ID: "rs256", Algorithm: "JWT RS256 / ES256", Severity: "high", QuantumImpact: "shor", Replacement: "ML-DSA-65 or PS256 with 4096-bit RSA", Note: "Token signatures become forgeable with a CRQC."},
		"sha1":   {ID: "sha1", Algorithm: "SHA-1", Severity: "high", QuantumImpact: "none-hash", Replacement: "SHA-256", Note: "SHA-1 is classically broken and quantum-weak."},
		"x509":   {ID: "x509", Algorithm: "X.509 certificate chain without PQ signature", Severity: "medium", QuantumImpact: "shor", Replacement: "Hybrid PQ certificates (ML-DSA + ECDSA)", Note: "Long-lived certificates need quantum-resistant signatures."},
		"tls12":  {ID: "tls12", Algorithm: "TLS 1.0 / 1.1 / 1.2 (non-hybrid)", Severity: "medium", QuantumImpact: "protocol", Replacement: "TLS 1.3 with hybrid X25519+ML-KEM-768", Note: "Classical key exchange has no post-quantum guarantee."},
	}
	r := rules[id]
	r.Evidence = snippet(evidence, 220)
	return r
}

func issueScore(e PQCEntry, o Observation) float64 {
	base := map[string]float64{"critical": 90, "high": 70, "medium": 45, "low": 20}[e.Severity]
	if base == 0 {
		base = 10
	}
	switch e.QuantumImpact {
	case "shor":
		base += 8
	case "grover":
		base += 4
	case "protocol", "none-hash":
		base += 2
	}
	if o.LongLived {
		base += 6
	}
	if o.Public {
		base += 4
	}
	switch strings.ToLower(o.Sensitivity) {
	case "high", "secret", "regulated":
		base += 5
	case "medium", "internal":
		base += 2
	}
	return clamp(base, 0, 100)
}

func weightForIssue(e PQCEntry) float64 {
	switch e.Severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func evidenceRefs(o Observation) []EvidenceRef {
	var refs []EvidenceRef
	if o.Target != "" {
		refs = append(refs, EvidenceRef{Kind: "target", Value: o.Target})
	}
	if o.Source != "" {
		refs = append(refs, EvidenceRef{Kind: "source", Value: o.Source})
	}
	for _, id := range o.TrafficIDs {
		refs = append(refs, EvidenceRef{Kind: "traffic", Value: id})
	}
	for _, id := range o.FindingIDs {
		refs = append(refs, EvidenceRef{Kind: "finding", Value: fmt.Sprint(id)})
	}
	for _, id := range o.NodeIDs {
		refs = append(refs, EvidenceRef{Kind: "exploration_node", Value: fmt.Sprint(id)})
	}
	return refs
}

func appendUniqueRefs(dst, src []EvidenceRef) []EvidenceRef {
	for _, s := range src {
		dup := false
		for _, d := range dst {
			if d.Kind == s.Kind && d.Value == s.Value {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, s)
		}
	}
	return dst
}

func appendPQC(dst []PQCEntry, e PQCEntry) []PQCEntry {
	for _, d := range dst {
		if d.ID == e.ID {
			return dst
		}
	}
	return append(dst, e)
}

func unionInt64(dst, src []int64) []int64 {
	for _, s := range src {
		dup := false
		for _, d := range dst {
			if d == s {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, s)
		}
	}
	return dst
}

func assetInScope(ids []int64, allowed map[int64]bool) bool {
	if len(allowed) == 0 || len(ids) == 0 {
		return true
	}
	for _, id := range ids {
		if allowed[id] {
			return true
		}
	}
	return false
}

func nodeKey(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		p = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(p, "-")
		p = strings.Trim(p, "-")
		if p != "" {
			if b.Len() > 0 {
				b.WriteByte(':')
			}
			b.WriteString(p)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func snippet(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
