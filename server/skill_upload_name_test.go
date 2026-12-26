package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The uploaded skill is installed under the name the skill parser reads from the
// frontmatter, which is YAML: comments and nested mappings are not part of it.
func TestSkillNameFromFrontmatterYAML(t *testing.T) {
	cases := map[string]string{
		"trailing comment":   "---\nname: web-recon # internal\ndescription: x\n---\n",
		"nested name before": "---\nmetadata:\n  name: Jane Doe\nname: web-recon\ndescription: x\n---\n",
	}
	for label, md := range cases {
		if got, err := skillNameFromFrontmatter([]byte(md)); err != nil || got != "web-recon" {
			t.Errorf("%s: name = %q, want web-recon", label, got)
		}
	}
}

// A frontmatter that is not valid YAML still gives its name line, and one with
// no name leaves the caller to fall back to the folder or zip name.
func TestSkillNameFromFrontmatterFallback(t *testing.T) {
	cases := []struct{ md, want string }{
		{"---\nname: web-recon\ndescription: scope: all hosts\n---\n", "web-recon"},
		{"---\r\nname: 'web-recon'\r\ndescription: x\r\n---\r\n", "web-recon"},
		{"---\nmetadata:\n  name: Jane Doe\n---\n", ""},
		{" ---\nname: web-recon\n---\n", "web-recon"},
		{"---\nname: web-recon\nmcps: {a: b}\n---\n", "web-recon"}, // the loader ignores it
		{"# no frontmatter\n", ""},
		{"# Rules\n---\ndescription: [normal]\n---\n", ""},             // not frontmatter for the loader
		{"---\nname: |-\n  web-recon\n  ---\n---\n", "web-recon\n---"}, // refused later too
		{"---\nname: ' web-recon '\n---\n", " web-recon "},             // refused later, as the loader keeps the spaces
	}
	for _, c := range cases {
		if got, err := skillNameFromFrontmatter([]byte(c.md)); err != nil || got != c.want {
			t.Errorf("skillNameFromFrontmatter(%q) = %q, want %q", c.md, got, c.want)
		}
	}
}

// The YAML parser takes minutes on a frontmatter with this many keys.
func TestSkillNameFromHugeFrontmatterIsFast(t *testing.T) {
	var b strings.Builder
	b.WriteString("---\nname: web-recon\n")
	for i := range 200_000 {
		fmt.Fprintf(&b, "k%d: 1\n", i)
	}
	b.WriteString("---\n")
	start := time.Now()
	if got, err := skillNameFromFrontmatter([]byte(b.String())); err != nil || got != "web-recon" {
		t.Errorf("name = %q, want web-recon", got)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// The skill loader drops the whole frontmatter when a text field is not text, so
// the upload must not report success.
func TestSkillNameFromFrontmatterRefusesWrongTypes(t *testing.T) {
	for _, md := range []string{
		"---\nname: web-recon # note\ndescription: [normal]\n---\n",
		"---\nname: web-recon\nlicense: {a: b}\n---\n",
		"---\nname: [web-recon]\n---\n",
	} {
		if got, err := skillNameFromFrontmatter([]byte(md)); err == nil {
			t.Errorf("skillNameFromFrontmatter(%q) = %q, want an error", md, got)
		}
	}
}
