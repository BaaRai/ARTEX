package detect

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// SigmaError is the reason a Sigma text failed the check: a stable code and a path, never the text itself.
type SigmaError struct {
	Code string
	Path string
}

func (e *SigmaError) Error() string {
	if e.Path == "" {
		return "sigma check: " + e.Code
	}
	return "sigma check: " + e.Code + " at " + e.Path
}

var (
	sigmaFieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)
	sigmaModifiers = map[string]bool{"contains": true, "startswith": true, "endswith": true, "all": true, "re": true, "cidr": true,
		"gt": true, "gte": true, "lt": true, "lte": true, "exists": true, "windash": true, "base64": true, "base64offset": true}
)

const sigmaMaxDepth = 8

// CheckSigma is the single check of a rule's text. The exact bytes that pass are what a later compiler reads:
// one YAML document of at most 4 KiB, nesting of at most 8 levels, no anchors, aliases, custom tags or merge keys,
// no duplicate key at any level, the keys title, logsource and detection (with a condition), a logsource equal to
// want, field names of a fixed pattern, modifiers from an allow list, and only plain scalars or lists of them as
// values.
func CheckSigma(text string, want map[string]string) error {
	if len(text) == 0 || len(text) > MaxSigmaBytes {
		return &SigmaError{Code: "size"}
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return &SigmaError{Code: "yaml"}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return &SigmaError{Code: "multiple_documents"}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return &SigmaError{Code: "yaml"}
	}
	if err := walkYAML(doc.Content[0], 1, ""); err != nil {
		return err
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return &SigmaError{Code: "not_a_mapping"}
	}
	top := map[string]*yaml.Node{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		top[root.Content[i].Value] = root.Content[i+1]
	}
	if t := top["title"]; t == nil || t.Kind != yaml.ScalarNode || strings.TrimSpace(t.Value) == "" {
		return &SigmaError{Code: "title_missing"}
	}
	ls := top["logsource"]
	if ls == nil || ls.Kind != yaml.MappingNode {
		return &SigmaError{Code: "logsource_missing"}
	}
	got := map[string]string{}
	for i := 0; i+1 < len(ls.Content); i += 2 {
		v := ls.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			return &SigmaError{Code: "logsource_mismatch"}
		}
		got[ls.Content[i].Value] = v.Value
	}
	if len(got) != len(want) || len(want) == 0 {
		return &SigmaError{Code: "logsource_mismatch"}
	}
	for k, v := range want {
		if got[k] != v {
			return &SigmaError{Code: "logsource_mismatch"}
		}
	}
	det := top["detection"]
	if det == nil || det.Kind != yaml.MappingNode {
		return &SigmaError{Code: "detection_missing"}
	}
	cond := false
	for i := 0; i+1 < len(det.Content); i += 2 {
		name, val := det.Content[i].Value, det.Content[i+1]
		path := "detection." + name
		if name == "condition" {
			cond = true
			if !plainScalarOrList(val) {
				return &SigmaError{Code: "bad_value", Path: path}
			}
			continue
		}
		if name == "timeframe" {
			if val.Kind != yaml.ScalarNode {
				return &SigmaError{Code: "bad_value", Path: path}
			}
			continue
		}
		if err := checkSelection(val, path); err != nil {
			return err
		}
	}
	if !cond {
		return &SigmaError{Code: "condition_missing"}
	}
	return nil
}

func plainScalar(n *yaml.Node) bool {
	if n.Kind != yaml.ScalarNode {
		return false
	}
	switch n.Tag {
	case "!!str", "!!int", "!!float", "!!bool":
		return true
	}
	return false
}

func plainScalarOrList(n *yaml.Node) bool {
	if plainScalar(n) {
		return true
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return false
	}
	for _, c := range n.Content {
		if !plainScalar(c) {
			return false
		}
	}
	return true
}

// checkSelection accepts a mapping of field to value(s), a list of such mappings, or a list of plain keywords.
func checkSelection(n *yaml.Node, path string) error {
	switch n.Kind {
	case yaml.MappingNode:
		return checkFieldMap(n, path)
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return &SigmaError{Code: "bad_value", Path: path}
		}
		for _, c := range n.Content {
			switch {
			case c.Kind == yaml.MappingNode:
				if err := checkFieldMap(c, path); err != nil {
					return err
				}
			case plainScalar(c):
			default:
				return &SigmaError{Code: "bad_value", Path: path}
			}
		}
		return nil
	}
	return &SigmaError{Code: "bad_value", Path: path}
}

func checkFieldMap(n *yaml.Node, path string) error {
	if len(n.Content) == 0 {
		return &SigmaError{Code: "bad_value", Path: path}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1]
		parts := strings.Split(key, "|")
		if !sigmaFieldName.MatchString(parts[0]) {
			return &SigmaError{Code: "bad_field_name", Path: path}
		}
		for _, m := range parts[1:] {
			if !sigmaModifiers[m] {
				return &SigmaError{Code: "bad_modifier", Path: path + "." + parts[0]}
			}
		}
		if !plainScalarOrList(val) {
			return &SigmaError{Code: "bad_value", Path: path + "." + parts[0]}
		}
	}
	return nil
}

// walkYAML rejects aliases, anchors, custom tags, merge keys, duplicate keys and deep nesting at any level.
func walkYAML(n *yaml.Node, depth int, path string) error {
	if depth > sigmaMaxDepth {
		return &SigmaError{Code: "too_deep", Path: path}
	}
	if n.Kind == yaml.AliasNode {
		return &SigmaError{Code: "alias", Path: path}
	}
	if n.Anchor != "" {
		return &SigmaError{Code: "anchor", Path: path}
	}
	if strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") {
		return &SigmaError{Code: "custom_tag", Path: path}
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return &SigmaError{Code: "bad_key", Path: path}
			}
			if k.Value == "<<" || k.Tag == "!!merge" {
				return &SigmaError{Code: "merge_key", Path: path}
			}
			if seen[k.Value] {
				return &SigmaError{Code: "duplicate_key", Path: path}
			}
			seen[k.Value] = true
			if err := walkYAML(n.Content[i+1], depth+1, path+"."+k.Value); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := walkYAML(c, depth+1, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}
