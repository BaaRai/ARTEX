// Command artex-roster seeds the worker roster into an existing ARTEX database.
//
// It is idempotent: an agent that already exists is never modified, a prompt is
// added only when the agent has none, and tool bindings are additive. Running it
// twice is a no-op, and an operator's edits survive.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

func main() {
	rosterPath := flag.String("roster", "scripts/roster.json", "path to the roster JSON")
	dryRun := flag.Bool("dry-run", false, "validate the roster and print the plan, change nothing")
	skillsDir := flag.String("skills-dir", "", "skills directory (default: ARTEX_SKILL_DIR, config, then ./skills)")
	flag.Parse()

	spec, err := loadRoster(*rosterPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster:", err)
		os.Exit(1)
	}
	if err := validate(spec); err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster:", err)
		os.Exit(1)
	}
	if *skillsDir == "" {
		*skillsDir = resolveSkillsDir()
	}
	// A skill the roster names but the disk does not have would bind nothing and
	// leave the agent without the doctrine it is supposed to cite.
	if err := validateSkills(spec, *skillsDir); err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster:", err)
		os.Exit(1)
	}

	if *dryRun {
		fmt.Printf("roster: %d agents, all valid (skills dir %s)\n", len(spec), *skillsDir)
		for _, a := range spec {
			fmt.Printf("  %-20s turns=%-3d tools=%-2d skills=%d\n", a.Key, a.MaxTurns, len(a.Tools), len(a.Skills))
		}
		return
	}

	dsn, source, err := db.DSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster: resolve DSN:", err)
		os.Exit(1)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster: connect:", err)
		os.Exit(1)
	}
	defer pg.Close()

	res, err := pg.SeedRoster(context.Background(), spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-roster:", err)
		os.Exit(1)
	}

	fmt.Printf("dsn source: %s\n", source)
	fmt.Printf("created:    %d %s\n", len(res.Created), strings.Join(res.Created, " "))
	fmt.Printf("skipped:    %d %s\n", len(res.Skipped), strings.Join(res.Skipped, " "))
	fmt.Printf("prompts:    %d added\n", res.PromptsAdded)
	fmt.Printf("bindings:   %d tool bindings applied\n", res.BindingsAdded)
	fmt.Printf("skills:     %d skill bindings added\n", res.SkillsBound)
	if len(res.UnknownTools) > 0 {
		fmt.Printf("warning:    %d tool keys do not exist in the tools table: %s\n", len(res.UnknownTools), strings.Join(res.UnknownTools, " "))
	}
}

func loadRoster(path string) ([]db.RosterAgent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spec []db.RosterAgent
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(spec) == 0 {
		return nil, fmt.Errorf("%s: roster is empty", path)
	}
	return spec, nil
}

// validate mirrors the database constraints so a bad roster fails before it
// touches the database, not halfway through.
func validate(spec []db.RosterAgent) error {
	seen := map[string]bool{}
	for _, a := range spec {
		if !validKey(a.Key) {
			return fmt.Errorf("key %q must match ^[a-z][a-z0-9_]*$ (the agents table enforces this)", a.Key)
		}
		if seen[a.Key] {
			return fmt.Errorf("duplicate key %q", a.Key)
		}
		seen[a.Key] = true
		if strings.TrimSpace(a.Name) == "" {
			return fmt.Errorf("%s: name is empty", a.Key)
		}
		if strings.TrimSpace(a.Prompt) == "" {
			return fmt.Errorf("%s: prompt is empty", a.Key)
		}
		if len(a.Tools) == 0 {
			return fmt.Errorf("%s: no tools; an agent with no binding sees no tools at all", a.Key)
		}
	}
	return nil
}

// resolveSkillsDir picks the skills directory. An explicit ARTEX_SKILL_DIR is
// honoured even when it is wrong, so the operator's mistake fails loudly. The
// remaining candidates are tried in order and the first that actually holds a
// skill pack wins: under `go run` the configured directory resolves to a
// temporary build directory that exists but is empty.
func resolveSkillsDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		return v
	}
	candidates := []string{"skills"}
	if d, err := config.SkillDir(); err == nil {
		candidates = append(candidates, d)
	}
	for _, c := range candidates {
		if hasSkillPack(c) {
			return c
		}
	}
	return candidates[len(candidates)-1]
}

// hasSkillPack reports whether dir holds at least one <name>/SKILL.md.
func hasSkillPack(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, e.Name(), "SKILL.md")); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

// validateSkills refuses a roster that names a skill the skills directory does
// not contain: the binding would succeed while the agent silently lacks it.
func validateSkills(spec []db.RosterAgent, dir string) error {
	seen := map[string]bool{}
	var missing []string
	for _, a := range spec {
		for _, s := range a.Skills {
			if seen[s] {
				continue
			}
			seen[s] = true
			fi, err := os.Stat(filepath.Join(dir, s, "SKILL.md"))
			if err != nil || fi.IsDir() {
				missing = append(missing, s)
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("skills not found under %s: %s", dir, strings.Join(missing, ", "))
	}
	return nil
}

func validKey(k string) bool {
	if k == "" || k[0] < 'a' || k[0] > 'z' {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
