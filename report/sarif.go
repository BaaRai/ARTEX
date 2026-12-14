package report

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// SARIF 2.1.0 export (VDP intake format). Byte-exact and deterministic for a
// given (findings, resolver, now) triple: VDP platforms re-import rescans and
// dedupe on the stable fingerprint, so the same finding must serialize to the
// same bytes every time. Locations are artifact URIs only (no offsets —
// evidence is raw traffic text, not a source file), and message.text is
// truncated at the byte budget below.
const (
	sarifSchema      = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
	sarifVersion     = "2.1.0"
	sarifToolName    = "ARTEx"
	sarifToolInfoURI = "https://drael.sh/artex"
	sarifToolVersion = "artex-bench-v2"
	sarifMessageMax  = 2000 // max bytes in result.message.text
)

// FindingsSARIF renders findings as a SARIF 2.1.0 log. `resolve` maps each
// finding's vulnclass to a CWE; unresolved classes become synthetic
// ARTX-<slug> rules so the log stays valid without inventing CWEs. `now` is
// injected for deterministic output.
func FindingsSARIF(findings []*db.DBFinding, resolve ResolveCWE, now time.Time) []byte {
	if resolve == nil {
		resolve = DefaultCWEResolver().Callback()
	}

	type ruleRef struct {
		id  string
		idx int
		obj map[string]any
	}
	var rules []map[string]any
	ruleIdx := map[string]int{}
	addRule := func(id, name, url string) int {
		if i, ok := ruleIdx[id]; ok {
			return i
		}
		obj := map[string]any{"id": id}
		if name != "" {
			obj["name"] = name
		}
		if url != "" {
			obj["helpUri"] = url
		}
		ruleIdx[id] = len(rules)
		rules = append(rules, obj)
		return ruleIdx[id]
	}

	results := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		ref, ok := resolve(f.VulnClass, f.Name)
		ruleID, ruleName, ruleURL := ref.ID, ref.Name, ref.URL
		if !ok {
			slug := cweSlug(f.VulnClass)
			ruleID, ruleName = "ARTX-"+slug, slug
			ruleURL = ""
		}
		idx := addRule(ruleID, ruleName, ruleURL)

		msg := ""
		switch s := strings.ToLower(f.Severity); s {
		case "critical", "high":
			msg = "error"
		case "medium":
			msg = "warning"
		default: // low or unset
			msg = "note"
		}

		text := sarifMessageText(f.Name, f.Summary)

		uri := "-"
		for _, b := range f.TrafficBindings {
			if b.Snapshot.URL != "" {
				uri = b.Snapshot.URL
				break
			}
		}

		props := map[string]any{}
		if f.CvssVector != "" {
			props["cvss_vector"] = f.CvssVector
		}
		if f.CvssScore != nil {
			props["cvss_score"] = *f.CvssScore
		}
		if f.PoELevel > 0 {
			props["poe_level"] = f.PoELevel
		}
		if f.VerificationStatus != "" {
			props["verification_status"] = f.VerificationStatus
		}
		if f.ReportState != "" {
			props["report_state"] = f.ReportState
		}

		sum := sha1.Sum([]byte("artex-finding-" + strconv.FormatInt(f.ID, 10)))
		result := map[string]any{
			"ruleId":       ruleID,
			"ruleIndex":    idx,
			"level":        msg,
			"fingerprints": map[string]any{"artex/v1": hex.EncodeToString(sum[:])},
			"message":      map[string]any{"text": text},
			"locations": []any{
				map[string]any{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": uri},
					},
				},
			},
		}
		if len(props) > 0 {
			result["properties"] = props
		}
		results = append(results, result)
	}

	envelope := map[string]any{
		"$schema": sarifSchema,
		"version": sarifVersion,
		"runs": []any{
			map[string]any{
				"invocations": []any{map[string]any{"executionSuccessful": true, "startTimeUtc": now.UTC().Format(time.RFC3339)}},
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           sarifToolName,
						"version":        sarifToolVersion,
						"informationUri": sarifToolInfoURI,
						"rules":          anySlice(rules),
					},
				},
				"results": results,
			},
		},
	}
	b, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		// All values are JSON-native; failure means a stray NaN/Inf score.
		return []byte(`{"$schema":"` + sarifSchema + `","version":"` + sarifVersion + `","runs":[{"results":[{"level":"error","ruleId":"ARTX-encode","message":{"text":"sarif encode error"}}]}]}` + "\n")
	}
	return append(b, '\n')
}

// sarifMessageText joins name+summary (": ") and truncates at the byte budget
// on rune boundaries. No ellipsis: the truncated tail is raw finding text and
// byte-stable truncation keeps fingerprints and rescans comparable.
func sarifMessageText(name, summary string) string {
	text := ""
	switch {
	case name != "" && summary != "":
		text = name + ": " + summary
	case name != "":
		text = name
	default:
		text = summary
	}
	if len(text) <= sarifMessageMax {
		return text
	}
	runes := []rune(text)
	n := 0
	for n < len(runes) && len(string(runes[:n+1])) <= sarifMessageMax {
		n++
	}
	return string(runes[:n])
}

func anySlice(rules []map[string]any) []any {
	out := make([]any, 0, len(rules))
	for _, r := range rules {
		out = append(out, r)
	}
	return out
}
