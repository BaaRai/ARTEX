package agent

import (
	"context"
	"log"
	"os"
	"path/filepath"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa is the "model-driven context compression" mechanism introduced in norma v0.4.0,
// exposed as an experimental platform feature toggled by the user in system settings.
// It is mutually exclusive with the built-in compaction: noaadapter.Enable is the only
// entry point, and one call attaches the context take-over (Compactor), the Compress
// tool, and three resident prompt segments; not calling Enable means off (the built-in
// compaction works as usual). The toggle is resolved per run by the noaEnabledFn each
// agent injects, so switching only affects runs started afterwards — no need to rebuild
// the agent.

// noaSessionDir is the archive directory of one session under the data directory: where enableNoa
// makes it and noa writes its archives.
func noaSessionDir(dataDir, session string) string {
	return filepath.Join(dataDir, "noa", session)
}

type noaDirKey struct{}

// withNoaDir carries a session's noa directory to captureRun, which builds the session for the
// planner and the goal decomposer.
func withNoaDir(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, noaDirKey{}, dir)
}

func noaDirFrom(ctx context.Context) string {
	d, _ := ctx.Value(noaDirKey{}).(string)
	return d
}

// enableNoa wires noa into opts when the resolver reports enabled. archiveRoot is the
// persistent base directory for compression originals (the global workDir; all agents
// uniformly land under <workDir>/noa, not scattered across task/intent directories),
// and sessionID names the archive subdirectory under it (globally unique, so no
// conflict within the same base directory).
//
// noa is experimental: an integration failure must not interrupt real tasks. On error
// it reports via onWarn and falls back to the built-in compaction. On success it clears
// opts.Compaction, avoiding agentcore's "two context managers set at once" warning.
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	// Norma creates its archive lazily; reject an unusable location before it
	// replaces the built-in compactor and starts issuing compression calls.
	// 0755: tools read the archive the SDK points the model at; the directory is root's, so a tool
	// cannot plant or replace anything in it.
	if err := os.MkdirAll(noaSessionDir(archiveRoot, sessionID), 0o755); err != nil {
		if onWarn != nil {
			onWarn("failed to prepare noa archive, falling back to built-in compaction: " + err.Error())
		}
		return
	}
	window := defaultWindowK * 1000
	if opts.Compaction != nil && opts.Compaction.ContextWindow > 0 {
		window = opts.Compaction.ContextWindow
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir:    filepath.Join(archiveRoot, "noa"),
		SessionID:         sessionID,
		ModelContextLimit: window,
		OnWarn:            onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("failed to enable noa compression, falling back to built-in compaction: " + err.Error())
		}
		return
	}
	// Compactor overrides Compaction, but agentcore warns on every run when both are
	// set; clear it explicitly.
	opts.Compaction = nil
	opts.Provider = &noaBudgetProvider{Provider: opts.Provider, window: window}
}
