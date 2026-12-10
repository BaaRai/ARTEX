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
	"strings"

	"github.com/Autumn-27/artex/db"
)

func main() {
	rosterPath := flag.String("roster", "scripts/roster.json", "path to the roster JSON")
	dryRun := flag.Bool("dry-run", false, "validate the roster and print the plan, change nothing")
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

	if *dryRun {
		fmt.Printf("roster: %d agents, all valid\n", len(spec))
		for _, a := range spec {
			fmt.Printf("  %-20s turns=%-3d tools=%d\n", a.Key, a.MaxTurns, len(a.Tools))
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
