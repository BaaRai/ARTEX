package server

import "testing"

// The uploaded skill is installed under the name the skill parser reads from the
// frontmatter, which is YAML: comments and nested mappings are not part of it.
func TestSkillNameFromFrontmatterYAML(t *testing.T) {
	cases := map[string]string{
		"trailing comment":   "---\nname: web-recon # internal\ndescription: x\n---\n",
		"nested name before": "---\nmetadata:\n  name: Jane Doe\nname: web-recon\ndescription: x\n---\n",
	}
	for label, md := range cases {
		if got := skillNameFromFrontmatter([]byte(md)); got != "web-recon" {
			t.Errorf("%s: name = %q, want web-recon", label, got)
		}
	}
}
