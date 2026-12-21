package db

import (
	"strings"
	"testing"
)

// A UTF-8 continuation byte 0x85 or 0xA0 is not whitespace: "公" is E5 85 AC
// and "à" is C3 A0. Testing single bytes with unicode.IsSpace read them as NEL
// and NBSP and split the character.
func TestParseDSLKeepsMultibyteValuesIntact(t *testing.T) {
	cases := []struct {
		query string
		field string
		value string
	}{
		{"page_title=公司", "page_title", "公司"},
		{"title=voilà", "title", "voilà"},
		{"Åland", "", "Åland"},
		{"page_title=Рим", "page_title", "Рим"},
	}
	for _, tc := range cases {
		node, err := ParseDSL(tc.query)
		if err != nil {
			t.Errorf("ParseDSL(%q) = %v, want no error", tc.query, err)
			continue
		}
		if node.kind != "leaf" || node.expr == nil {
			t.Errorf("ParseDSL(%q) produced %s node with %d children, want a single leaf", tc.query, node.kind, len(node.children))
			continue
		}
		if node.expr.Field != tc.field || node.expr.Value != tc.value {
			t.Errorf("ParseDSL(%q) = field %q value %q, want field %q value %q",
				tc.query, node.expr.Field, node.expr.Value, tc.field, tc.value)
			continue
		}
		_, args, err := buildDSLWhere(node)
		if err != nil {
			t.Errorf("buildDSLWhere(%q) = %v, want no error", tc.query, err)
			continue
		}
		if len(args) != 1 || !strings.Contains(args[0].(string), tc.value) {
			t.Errorf("buildDSLWhere(%q) args = %q, want one arg containing %q", tc.query, args, tc.value)
		}
	}
}
