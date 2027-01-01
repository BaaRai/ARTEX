package server

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// formerOpenings is what databases seeded by v0.4.0 to v0.7.3 hold.
var formerOpenings = map[string]string{
	"goals":     "You are a penetration-testing goal decomposer. Your job is to identify the **final results to achieve** from the user's input, not to plan attack steps.",
	"planner":   `You are the "planner" of a network-security platform's authorized penetration testing system, woken up frequently (on every graph change).`,
	"worker":    `You are an "executor" (work agent) of a network-security platform's authorized penetration testing system.`,
	"mainagent": `You are the "main agent" of an authorized penetration-testing system, the interface to the human operator.`,
	"auto":      "You are **Auto**, the operations and dispatch orchestrator of this penetration testing platform.",
	"pentest":   `You are the "solo pentest agent" of an authorized penetration testing system.`,
	"reporter":  "You are the report writer in an authorized penetration testing system.",
	"retester":  `You are the "vulnerability retest" Agent of an authorized penetration testing system, verifying the current state of a registered finding in a dedicated session.`,
}

// openingEnd is where the opening of a current default prompt ends.
var openingEnd = map[string]string{
	"goals": "not to plan test steps.", "planner": "(on every graph change).", "mainagent": "the human operator.",
	"retester": "in a dedicated session.",
}

// storedPrompts starts a server on the test database, so that every default agent
// exists, and removes the prompt versions that the test adds.
func storedPrompts(t *testing.T) (m *Manager, start func(), agents map[string]*db.Agent) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	start = func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
		s.archiveWG.Wait()
		<-s.side.done
	}
	start()
	agents = map[string]*db.Agent{}
	for key := range formerOpenings {
		a, err := m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("agent %s: %v", key, err)
		}
		var id, version int64
		if err := m.pg.QueryRow(`SELECT p.id, (SELECT max(version) FROM agent_prompts WHERE agent_id=a.id) FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, a.ID).Scan(&id, &version); err != nil {
			t.Fatalf("prompt of %s: %v", key, err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, id, a.ID)
			_, _ = m.pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1 AND version>$2`, a.ID, version)
		})
		agents[key] = a
	}
	return m, start, agents
}

func TestStoredPromptOpeningsAreRefreshed(t *testing.T) {
	m, start, agents := storedPrompts(t)
	defaults := agent.BuiltinPromptSeeds()
	defaults["reporter"], defaults["retester"] = agent.ReporterDefaultPrompt, agent.RetesterDefaultPrompt
	split := func(key string) (opening, rest string) {
		end := openingEnd[key]
		if end == "" {
			end = "platform."
		}
		before, after, ok := strings.Cut(defaults[key], end)
		if !ok {
			t.Fatalf("%s: no %q in the default prompt", key, end)
		}
		return before + end, after
	}
	variables := regexp.MustCompile(`\{\{[^}]*\}\}`)
	const edited = "\n\nGoal: {{.Goal}}\nNow: {{.Now}}\nFiles: {{.DataDir}}\nHouse rule: answer in French."

	for name, tc := range map[string]struct{ stored, want func(key string) string }{
		"default": {
			stored: func(key string) string { _, rest := split(key); return formerOpenings[key] + rest },
			want:   func(key string) string { return defaults[key] },
		},
		"edited after the opening": {
			stored: func(key string) string { return formerOpenings[key] + edited },
			want:   func(key string) string { opening, _ := split(key); return opening + edited },
		},
		"edited opening": {
			stored: func(key string) string { return "You are our own " + key + "." + edited },
			want:   func(key string) string { return "You are our own " + key + "." + edited },
		},
		"former opening quoted later": {
			stored: func(key string) string { return "Answer in French. " + formerOpenings[key] + edited },
			want:   func(key string) string { return "Answer in French. " + formerOpenings[key] + edited },
		},
	} {
		t.Run(name, func(t *testing.T) {
			saved := map[string]int{}
			for key, a := range agents {
				version, err := m.pg.SavePrompt(a.ID, tc.stored(key), "test", "test")
				if err != nil {
					t.Fatal(err)
				}
				saved[key] = version
			}
			for run := 1; run <= 2; run++ {
				start()
				for key, a := range agents {
					stored, want := tc.stored(key), tc.want(key)
					got, err := m.pg.CurrentPrompt(a.ID)
					if err != nil || got != want {
						t.Fatalf("start %d, %s: prompt = %.300q, want %.300q (%v)", run, key, got, want, err)
					}
					if !slices.Equal(variables.FindAllString(got, -1), variables.FindAllString(stored, -1)) {
						t.Errorf("start %d, %s: template variables changed", run, key)
					}
					versions, err := m.pg.ListPromptVersions(a.ID)
					if err != nil {
						t.Fatal(err)
					}
					added := 0
					if want != stored {
						added = 1
					}
					if n := versions[0].Version - saved[key]; n != added {
						t.Errorf("start %d, %s: %d new versions, want %d", run, key, n, added)
					}
					if versions[added].Template != stored {
						t.Errorf("start %d, %s: the history lost the earlier text", run, key)
					}
				}
			}
		})
	}
}
