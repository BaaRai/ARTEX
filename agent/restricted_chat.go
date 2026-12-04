package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
)

// A restricted tool profile (issue 89) is a code-owned tool list for one conversation agent key. A conversation
// agent normally gets the SDK's base tools (a shell and the file tools), WebFetch, the agent's skills, MCP tools,
// host tools and whatever the tools table binds to it. An agent that must never touch the target (the detector)
// cannot be built on that: an allow list over bound tools does not remove Bash or WebFetch.
//
// A profile is registered by the server at start and is selected by the agent key, never by the agent row, a
// binding or a visibility setting. ChatAgent.Chat takes one early branch for a key that has a profile and builds
// its own options (chatRestricted); AugmentTools is not called, so no skill, MCP, host, custom or deferred tool and
// no Tool RAG observation reaches the session. Every turn goes through Chat, so a binding changed during a run
// cannot add a tool. newSession then checks the final options against the allow list (SessionInfo.ToolAllow), the
// one place every session is built.

// RestrictedProfile is the code-owned profile of one agent key.
type RestrictedProfile struct {
	// Tools returns the profile's tools. It is called on every turn. The names must equal Allow exactly.
	Tools func() []actool.CoreTool
	// Allow is the exact set of tool names the model may be given.
	Allow []string
	// DefaultPrompt is the prompt body used when the agent row's prompt is missing or does not render.
	DefaultPrompt string
}

var restrictedProfiles = struct {
	sync.RWMutex
	m map[string]RestrictedProfile
}{m: map[string]RestrictedProfile{}}

// SetRestrictedToolProfile registers (or, with a nil profile, removes) the profile of an agent key.
func SetRestrictedToolProfile(agentKey string, p *RestrictedProfile) {
	restrictedProfiles.Lock()
	defer restrictedProfiles.Unlock()
	if p == nil {
		delete(restrictedProfiles.m, agentKey)
		return
	}
	restrictedProfiles.m[agentKey] = *p
}

// HasRestrictedToolProfile reports whether the key runs under a restricted profile.
func HasRestrictedToolProfile(agentKey string) bool {
	_, ok := restrictedProfile(agentKey)
	return ok
}

func restrictedProfile(agentKey string) (RestrictedProfile, bool) {
	restrictedProfiles.RLock()
	defer restrictedProfiles.RUnlock()
	p, ok := restrictedProfiles.m[agentKey]
	return p, ok
}

// restrictedSystem renders the prompt of a restricted agent: the editable body, then the code-owned
// untrusted-content tail. There is no working-directory note: the agent has no file tool.
func restrictedSystem(agentKey string, p RestrictedProfile) string {
	body := renderSystem(agentKey, p.DefaultPrompt, chatVars{DataDir: "", Now: nowStr()})
	return addStaticTail(body, untrustedContentTail(body))
}

// restrictedTools builds the tool list of one turn: the profile's tools, each panic-guarded, never nil, and exactly
// the allow set. Anything else aborts the turn.
func restrictedTools(agentKey string, p RestrictedProfile) ([]actool.CoreTool, error) {
	if p.Tools == nil || len(p.Allow) == 0 {
		return nil, fmt.Errorf("restricted tool profile of %q has no tools", agentKey)
	}
	tools := []actool.CoreTool{}
	for _, t := range p.Tools() {
		tools = append(tools, guardPanic(t))
	}
	if err := checkToolNames(toolNames(tools), p.Allow); err != nil {
		return nil, fmt.Errorf("restricted tool profile of %q: %w", agentKey, err)
	}
	return tools, nil
}

func toolNames(tools []actool.CoreTool) []string {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name())
	}
	return names
}

// checkToolNames requires the names to be exactly the allow set, without duplicates.
func checkToolNames(got, allow []string) error {
	g := append([]string(nil), got...)
	a := append([]string(nil), allow...)
	sort.Strings(g)
	sort.Strings(a)
	if !slices.Equal(g, a) {
		return fmt.Errorf("tool list [%s] is not the allow list [%s]", strings.Join(g, ","), strings.Join(a, ","))
	}
	for i := 1; i < len(a); i++ {
		if a[i] == a[i-1] {
			return fmt.Errorf("allow list names %s twice", a[i])
		}
	}
	return nil
}

// checkRestrictedOptions is the guard's check of a restricted session: the tool list is the allow list and no
// option that makes the SDK add a tool is set. The SDK adds tools from options, not only from Options.Tools, so
// the names alone prove nothing.
func checkRestrictedOptions(opts agentcore.Options, allow []string) error {
	if opts.Tools == nil {
		return errNilToolList
	}
	if err := checkToolNames(toolNames(opts.Tools), allow); err != nil {
		return err
	}
	var bad []string
	add := func(on bool, name string) {
		if on {
			bad = append(bad, name)
		}
	}
	add(opts.EnableWebFetch, "EnableWebFetch")
	add(opts.EnableWebSearch, "EnableWebSearch")
	add(opts.Skills != nil, "Skills")
	add(opts.Todos != nil, "Todos")
	add(opts.AskUser != nil, "AskUser")
	add(opts.Plan != nil, "Plan")
	add(opts.Memory != nil, "Memory")
	add(len(opts.DeferredTools) > 0, "DeferredTools")
	add(opts.UnlockSet != nil, "UnlockSet")
	add(!opts.DisableBackgroundTasks, "background tools (DisableBackgroundTasks is false)")
	if len(bad) > 0 {
		return errors.New("a restricted session must not carry: " + strings.Join(bad, ", "))
	}
	return nil
}

// chatRestricted runs ONE turn of a conversation with an agent that has a restricted tool profile. It mirrors the
// ordinary Chat (transcript, compaction, hooks, the usage-metering provider wrapper) with none of the tool sources.
func (c *ChatAgent) chatRestricted(ctx context.Context, p RestrictedProfile, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, emit func(db.Activity)) (string, error) {
	tools, err := restrictedTools(agentKey, p)
	if err != nil {
		return "", err
	}
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID})
	opts := agentcore.Options{
		Provider:               c.prov,
		SystemPrompt:           []string{restrictedSystem(agentKey, p)},
		Tools:                  tools, // never nil: a nil list would become the SDK's default tools
		PermissionMode:         permission.ModeBypass,
		DisableBackgroundTasks: true, // no TaskOutput, TaskStop, TaskList, Monitor (a shell)
		MaxTurns:               maxTurns,
		MaxDuration:            maxDuration,
		Compaction:             compactionConfig(c.window),
		Settlement:             wrapupSettlement(agentKey, nil),
		NonStreaming:           c.nonStreaming(),
		MaxTokens:              c.maxTokens(),
		SessionID:              sessionID,
		// Left unset on purpose: EnableWebFetch, EnableWebSearch (whatever the agent row says), Todos, AskUser, Plan,
		// Memory, Skills, DeferredTools, UnlockSet, BashEnv, the proxy fields and ToolOutputDir. Noa compaction is
		// not enabled either.
	}
	if c.guard != nil {
		opts.Hooks = c.guard.Hooks()
	}
	if c.tx != nil {
		opts.Transcript = c.tx
	}
	ctx, err = attachSideCapture(ctx, &opts)
	if err != nil {
		return "", err
	}
	emitAs := func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	}
	s, closeSession, err := newSession(ctx, opts, SessionInfo{Kind: "chat", ID: sessionID, Emit: emitAs, ToolAllow: p.Allow})
	if err != nil {
		return "", err
	}
	defer closeSession()
	if c.tx != nil {
		if err := resumeSession(s, opts.SessionID, opts.Transcript); err != nil {
			return "", err
		}
	}
	text, _, err := captureRunSession(ctx, s, message, emitAs)
	return text, err
}
