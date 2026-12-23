package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxRecordBytes = 16 * 1024 * 1024
const maxChunkBytes = 16 * 1024
const maxMentionLinks = 4096

var (
	cveMention  = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,19}\b`)
	cweMention  = regexp.MustCompile(`(?i)\bCWE-[0-9]{1,5}\b`)
	ghsaMention = regexp.MustCompile(`(?i)\bGHSA-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}\b`)
)

type Document struct {
	ExternalID  string
	Title       string
	URL         string
	ContentType string
	ModifiedAt  string
	Raw         []byte
}

type Chunk struct {
	Ordinal int
	Text    string
}

type Entity struct {
	Kind             string
	Key              string
	Label            string
	Data             json.RawMessage
	HilbertIndex     *int64
	HyperbolicCoords []float32
}

type EntityLink struct {
	FromKind string
	FromKey  string
	Relation string
	ToKind   string
	ToKey    string
}

type EntityEnrichment struct {
	Kind       string
	Key        string
	Source     string
	ValueKind  string
	Data       json.RawMessage
	ObservedAt string
}

type DerivedDocument struct {
	Title       string
	Content     string
	Chunks      []Chunk
	Entities    []Entity
	entitySet   map[string]struct{}
	Links       []EntityLink
	Enrichments []EntityEnrichment
	linkSet     map[string]struct{}
}

type ParseRefusal struct{ Reason string }

func (e ParseRefusal) Error() string { return e.Reason }

// Derive extracts bounded text, identifiers and graph relations from one untrusted source record.
func Derive(doc Document) (DerivedDocument, error) {
	if len(doc.Raw) == 0 || len(doc.Raw) > maxRecordBytes {
		return DerivedDocument{}, ParseRefusal{Reason: "record size is outside the accepted range"}
	}
	if !utf8.Valid(doc.Raw) {
		return DerivedDocument{}, ParseRefusal{Reason: "record is not valid UTF-8"}
	}
	out := DerivedDocument{Title: strings.TrimSpace(doc.Title)}
	content := string(doc.Raw)
	if json.Valid(doc.Raw) {
		var envelope struct {
			DataType    string `json:"dataType"`
			CVEMetadata struct {
				CVEID string `json:"cveId"`
			} `json:"cveMetadata"`
			Containers struct {
				CNA cnaContainer `json:"cna"`
			} `json:"containers"`
			OSVID     string        `json:"id"`
			Aliases   []string      `json:"aliases"`
			Summary   string        `json:"summary"`
			Details   string        `json:"details"`
			Affected  []osvAffected `json:"affected"`
			MISPEvent *mispEvent    `json:"Event"`
		}
		if err := json.Unmarshal(doc.Raw, &envelope); err != nil {
			return DerivedDocument{}, ParseRefusal{Reason: "JSON record could not be parsed"}
		}
		var err error
		switch {
		case strings.EqualFold(envelope.DataType, "CVE_RECORD"):
			content, err = deriveCVE(envelope.CVEMetadata.CVEID, envelope.Containers.CNA, &out)
			if err != nil {
				return DerivedDocument{}, err
			}
			if out.Title == "" {
				out.Title = doc.Title
			}
		case envelope.OSVID != "":
			content, err = deriveOSV(envelope.OSVID, envelope.Aliases, envelope.Summary, envelope.Details, envelope.Affected, &out)
			if err != nil {
				return DerivedDocument{}, err
			}
		case envelope.MISPEvent != nil:
			content, err = deriveMISP(*envelope.MISPEvent, &out)
			if err != nil {
				return DerivedDocument{}, err
			}
		default:
			content = string(doc.Raw)
		}
	}
	content = strings.TrimSpace(content)
	if content == "" {
		return DerivedDocument{}, ParseRefusal{Reason: "record has no searchable text"}
	}
	if out.Title == "" {
		out.Title = doc.Title
	}
	if out.Title == "" {
		out.Title = doc.ExternalID
	}
	out.Content = content
	if err := addTextMentions(content, &out); err != nil {
		return DerivedDocument{}, err
	}
	out.Chunks = splitChunks(content)
	if len(out.Chunks) == 0 {
		return DerivedDocument{}, errors.New("knowledge chunking produced no chunks")
	}
	return out, nil
}

type cnaContainer struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	ProblemTypes []struct {
		Descriptions []struct {
			CWEID       string `json:"cweId"`
			Description string `json:"description"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	Metrics []struct {
		CVSSV31 struct {
			Vector string `json:"vectorString"`
		} `json:"cvssV3_1"`
		CVSSV30 struct {
			Vector string `json:"vectorString"`
		} `json:"cvssV3_0"`
	} `json:"metrics"`
	Affected []struct {
		Vendor   string `json:"vendor"`
		Product  string `json:"product"`
		Versions []struct {
			Version string `json:"version"`
			Status  string `json:"status"`
		} `json:"versions"`
	} `json:"affected"`
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

type mispEvent struct {
	Info        string `json:"info"`
	Date        string `json:"date"`
	Description string `json:"Event"`
	Attributes  []struct {
		Type     string `json:"type"`
		Category string `json:"category"`
		Value    string `json:"value"`
		Comment  string `json:"comment"`
	} `json:"Attribute"`
}

func deriveCVE(rawID string, cna cnaContainer, out *DerivedDocument) (string, error) {
	id := normalizeCVE(rawID)
	if id == "" {
		return "", ParseRefusal{Reason: "CVE JSON 5 record has no valid CVE id"}
	}
	if strings.TrimSpace(cna.Title) == "" && len(cna.Descriptions) == 0 {
		return "", ParseRefusal{Reason: "CVE JSON 5 record has no title or description"}
	}
	out.Title = id
	if cna.Title != "" {
		out.Title += ": " + strings.TrimSpace(cna.Title)
	}
	addEntity(out, Entity{Kind: "cve", Key: id, Label: cna.Title})
	if curve, ok := cveCurveFeatures(cna); ok {
		index, err := HilbertIndex4(curve)
		if err == nil {
			key := HilbertSQLKey(index)
			out.Entities[len(out.Entities)-1].HilbertIndex = &key
		}
	}
	var parts []string
	if cna.Title != "" {
		parts = append(parts, cna.Title)
	}
	for _, description := range cna.Descriptions {
		if description.Lang == "" || strings.EqualFold(description.Lang, "en") {
			if value := strings.TrimSpace(description.Value); value != "" {
				parts = append(parts, value)
			}
		}
	}
	for _, problem := range cna.ProblemTypes {
		for _, description := range problem.Descriptions {
			if cwe := normalizeCWE(description.CWEID); cwe != "" {
				addEntity(out, Entity{Kind: "cwe", Key: cwe, Label: description.Description})
				out.Links = append(out.Links, EntityLink{FromKind: "cve", FromKey: id, Relation: "has_weakness", ToKind: "cwe", ToKey: cwe})
				parts = append(parts, "Weakness: "+cwe+" "+description.Description)
			}
		}
	}
	for _, affected := range cna.Affected {
		vendor, product := strings.TrimSpace(affected.Vendor), strings.TrimSpace(affected.Product)
		if product == "" {
			continue
		}
		productKey := strings.ToLower(vendor + ":" + product)
		addEntity(out, Entity{Kind: "product", Key: productKey, Label: strings.TrimSpace(vendor + " " + product)})
		out.Links = append(out.Links, EntityLink{FromKind: "cve", FromKey: id, Relation: "affects", ToKind: "product", ToKey: productKey})
		for _, version := range affected.Versions {
			if version.Version != "" {
				parts = append(parts, fmt.Sprintf("Affects %s %s version %s (%s)", vendor, product, version.Version, version.Status))
				if strings.EqualFold(strings.TrimSpace(version.Status), "affected") {
					meta, _ := json.Marshal(map[string]string{"vendor": vendor, "product": product, "version": version.Version, "status": version.Status})
					for _, alias := range productVersionAliases(vendor, product, version.Version) {
						addEntity(out, Entity{Kind: "product_version", Key: alias, Label: strings.TrimSpace(vendor + " " + product + " " + version.Version), Data: meta})
					}
				}
			}
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func cveCurveFeatures(cna cnaContainer) (CurveFeatures, bool) {
	var cwe uint16
	for _, problem := range cna.ProblemTypes {
		for _, entry := range problem.Descriptions {
			id := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(entry.CWEID)), "CWE-")
			if id == "" {
				continue
			}
			var value uint64
			for _, r := range id {
				if r < '0' || r > '9' {
					value = 0
					break
				}
				value = value*10 + uint64(r-'0')
			}
			if value > 0 && value <= 65535 {
				cwe = uint16(value)
				break
			}
		}
		if cwe != 0 {
			break
		}
	}
	if cwe == 0 || len(cna.Metrics) == 0 {
		return CurveFeatures{}, false
	}
	vector := cna.Metrics[0].CVSSV31.Vector
	if vector == "" {
		vector = cna.Metrics[0].CVSSV30.Vector
	}
	if vector == "" {
		return CurveFeatures{}, false
	}
	features := CurveFeatures{CWEClass: cwe, AttackVector: 4}
	for _, field := range strings.Split(vector, "/") {
		if strings.HasPrefix(field, "AV:") {
			switch strings.TrimPrefix(field, "AV:") {
			case "N":
				features.AttackVector = 0
			case "A":
				features.AttackVector = 1
			case "L":
				features.AttackVector = 2
			case "P":
				features.AttackVector = 3
			}
		}
		if strings.HasPrefix(field, "PR:") {
			features.AuthRequired = strings.TrimPrefix(field, "PR:") != "N"
		}
	}
	return features, true
}

func deriveOSV(rawID string, aliases []string, summary, details string, affected []osvAffected, out *DerivedDocument) (string, error) {
	id := strings.TrimSpace(rawID)
	if id == "" || (strings.TrimSpace(summary) == "" && strings.TrimSpace(details) == "") {
		return "", ParseRefusal{Reason: "OSV record has no id or searchable description"}
	}
	out.Title = id
	if summary != "" {
		out.Title += ": " + strings.TrimSpace(summary)
	}
	addEntity(out, Entity{Kind: "osv", Key: id, Label: summary})
	parts := []string{strings.TrimSpace(summary), strings.TrimSpace(details)}
	for _, alias := range aliases {
		if cve := normalizeCVE(alias); cve != "" {
			addEntity(out, Entity{Kind: "cve", Key: cve, Label: cve})
			out.Links = append(out.Links, EntityLink{FromKind: "osv", FromKey: id, Relation: "alias_of", ToKind: "cve", ToKey: cve})
			parts = append(parts, "Alias: "+cve)
		} else if strings.HasPrefix(strings.ToUpper(alias), "GHSA-") {
			key := strings.ToUpper(strings.TrimSpace(alias))
			addEntity(out, Entity{Kind: "ghsa", Key: key, Label: key})
			out.Links = append(out.Links, EntityLink{FromKind: "osv", FromKey: id, Relation: "alias_of", ToKind: "ghsa", ToKey: key})
		}
	}
	for _, item := range affected {
		if item.Package.Name == "" || item.Package.Ecosystem == "" {
			continue
		}
		purl := strings.TrimSpace(item.Package.PURL)
		if purl == "" {
			purl = "pkg:" + strings.ToLower(item.Package.Ecosystem) + "/" + item.Package.Name
		}
		addEntity(out, Entity{Kind: "package", Key: purl, Label: item.Package.Ecosystem + ":" + item.Package.Name})
		out.Links = append(out.Links, EntityLink{FromKind: "osv", FromKey: id, Relation: "affects", ToKind: "package", ToKey: purl})
		parts = append(parts, "Package: "+item.Package.Ecosystem+"/"+item.Package.Name)
		if len(item.Versions) > 0 {
			parts = append(parts, "Affected versions: "+strings.Join(item.Versions, ", "))
			for _, version := range item.Versions {
				meta, _ := json.Marshal(map[string]string{"ecosystem": item.Package.Ecosystem, "package": item.Package.Name, "version": version})
				for _, alias := range productVersionAliases(item.Package.Ecosystem, item.Package.Name, version) {
					addEntity(out, Entity{Kind: "product_version", Key: alias, Label: item.Package.Ecosystem + ":" + item.Package.Name + " " + version, Data: meta})
				}
			}
		}
		for _, versionRange := range item.Ranges {
			for _, event := range versionRange.Events {
				for kind, value := range event {
					parts = append(parts, fmt.Sprintf("%s version %s: %s", versionRange.Type, kind, value))
				}
			}
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func productVersionAliases(vendor, product, version string) []string {
	version = strings.ToLower(strings.TrimSpace(version))
	if version == "" || len(version) > 96 {
		return nil
	}
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(value))
		var b strings.Builder
		lastDash := false
		for _, r := range value {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
				lastDash = false
			} else if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		return strings.Trim(b.String(), "-")
	}
	items := []string{normalize(product)}
	combined := normalize(strings.TrimSpace(vendor + " " + product))
	if combined != "" {
		items = append(items, combined)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		key := item + "@" + version
		if item != "" && len(key) <= 256 && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func deriveMISP(event mispEvent, out *DerivedDocument) (string, error) {
	if strings.TrimSpace(event.Info) == "" && len(event.Attributes) == 0 {
		return "", ParseRefusal{Reason: "MISP event has no searchable content"}
	}
	out.Title = strings.TrimSpace(event.Info)
	parts := []string{out.Title}
	if event.Date != "" {
		parts = append(parts, "Date: "+event.Date)
	}
	for _, attribute := range event.Attributes {
		value := strings.TrimSpace(attribute.Value)
		if value == "" {
			continue
		}
		line := strings.TrimSpace(attribute.Category + " " + attribute.Type + " " + value)
		if attribute.Comment != "" {
			line += " (" + strings.TrimSpace(attribute.Comment) + ")"
		}
		parts = append(parts, line)
	}
	return strings.Join(parts, "\n"), nil
}

func addTextMentions(text string, out *DerivedDocument) error {
	var cves, cwes, ghsas []string
	cveSet, cweSet, ghsaSet := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, raw := range cveMention.FindAllString(text, -1) {
		if key := normalizeCVE(raw); key != "" {
			addEntity(out, Entity{Kind: "cve", Key: key, Label: key})
			cves = appendUniqueSet(cves, cveSet, key)
		}
	}
	for _, raw := range cweMention.FindAllString(text, -1) {
		if key := normalizeCWE(raw); key != "" {
			addEntity(out, Entity{Kind: "cwe", Key: key, Label: key})
			cwes = appendUniqueSet(cwes, cweSet, key)
		}
	}
	for _, raw := range ghsaMention.FindAllString(text, -1) {
		key := strings.ToUpper(raw)
		addEntity(out, Entity{Kind: "ghsa", Key: key, Label: key})
		ghsas = appendUniqueSet(ghsas, ghsaSet, key)
	}
	pairCount := int64(len(cves))*int64(len(cwes)) + int64(len(cves))*int64(len(ghsas))
	rootCount := int64(0)
	if len(out.Entities) > 0 {
		root := out.Entities[0]
		if root.Kind != "cve" && root.Kind != "cwe" && root.Kind != "ghsa" {
			rootCount = int64(len(cves) + len(cwes) + len(ghsas))
		}
	}
	if pairCount+rootCount+int64(len(out.Links)) > maxMentionLinks {
		return ParseRefusal{Reason: fmt.Sprintf("record relationships exceed the %d-link limit", maxMentionLinks)}
	}
	for _, cve := range cves {
		for _, cwe := range cwes {
			appendMentionLink(out, EntityLink{FromKind: "cve", FromKey: cve, Relation: "mentions", ToKind: "cwe", ToKey: cwe})
		}
		for _, ghsa := range ghsas {
			appendMentionLink(out, EntityLink{FromKind: "cve", FromKey: cve, Relation: "mentions", ToKind: "ghsa", ToKey: ghsa})
		}
	}
	if len(out.Entities) > 0 {
		root := out.Entities[0]
		if root.Kind != "cve" && root.Kind != "cwe" && root.Kind != "ghsa" {
			for _, cve := range cves {
				appendMentionLink(out, EntityLink{FromKind: root.Kind, FromKey: root.Key, Relation: "mentions", ToKind: "cve", ToKey: cve})
			}
			for _, cwe := range cwes {
				appendMentionLink(out, EntityLink{FromKind: root.Kind, FromKey: root.Key, Relation: "mentions", ToKind: "cwe", ToKey: cwe})
			}
			for _, ghsa := range ghsas {
				appendMentionLink(out, EntityLink{FromKind: root.Kind, FromKey: root.Key, Relation: "mentions", ToKind: "ghsa", ToKey: ghsa})
			}
		}
	}
	if out.Title == "" {
		if parsed, err := url.Parse(out.Content); err == nil && parsed.IsAbs() {
			out.Title = parsed.Host
		}
	}
	return nil
}

func appendUniqueSet(values []string, seen map[string]struct{}, value string) []string {
	if _, exists := seen[value]; exists {
		return values
	}
	seen[value] = struct{}{}
	return append(values, value)
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func appendMentionLink(out *DerivedDocument, link EntityLink) {
	if out.linkSet == nil {
		out.linkSet = make(map[string]struct{}, len(out.Links)+1)
		for _, existing := range out.Links {
			out.linkSet[mentionLinkKey(existing)] = struct{}{}
		}
	}
	key := mentionLinkKey(link)
	if _, exists := out.linkSet[key]; exists {
		return
	}
	out.linkSet[key] = struct{}{}
	out.Links = append(out.Links, link)
}

func mentionLinkKey(link EntityLink) string {
	return link.FromKind + "\x00" + link.FromKey + "\x00" + link.Relation + "\x00" + link.ToKind + "\x00" + link.ToKey
}

func addEntity(out *DerivedDocument, entity Entity) {
	if out.entitySet == nil {
		out.entitySet = make(map[string]struct{}, len(out.Entities)+1)
		for _, old := range out.Entities {
			out.entitySet[old.Kind+"\x00"+old.Key] = struct{}{}
		}
	}
	key := entity.Kind + "\x00" + entity.Key
	if _, exists := out.entitySet[key]; exists {
		return
	}
	out.entitySet[key] = struct{}{}
	if len(entity.Data) == 0 {
		entity.Data = json.RawMessage(`{}`)
	}
	out.Entities = append(out.Entities, entity)
}

func normalizeCVE(value string) string {
	match := cveMention.FindStringSubmatch(strings.TrimSpace(value))
	if len(match) != 1 {
		return ""
	}
	return strings.ToUpper(match[0])
}

func normalizeCWE(value string) string {
	match := cweMention.FindStringSubmatch(strings.TrimSpace(value))
	if len(match) != 1 {
		return ""
	}
	parts := strings.Split(match[0], "-")
	var number int
	if _, err := fmt.Sscanf(parts[1], "%d", &number); err != nil || number <= 0 {
		return ""
	}
	return fmt.Sprintf("CWE-%d", number)
}

func splitChunks(text string) []Chunk {
	var out []Chunk
	for len(text) > 0 {
		text = strings.TrimLeft(text, " \t\r\n")
		if text == "" {
			break
		}
		end := len(text)
		if end > maxChunkBytes {
			end = maxChunkBytes
			if boundary := bytes.LastIndexByte([]byte(text[:end]), '\n'); boundary > maxChunkBytes/2 {
				end = boundary
			}
			for end > 0 && !utf8.RuneStart(text[end]) {
				end--
			}
		}
		part := strings.TrimSpace(text[:end])
		if part != "" {
			out = append(out, Chunk{Ordinal: len(out), Text: part})
		}
		text = text[end:]
	}
	return out
}
