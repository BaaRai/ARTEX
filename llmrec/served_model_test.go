package llmrec

import (
	"bytes"
	"context"
	"io"
	"iter"
	"log/slog"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

// Onda 7 T3 — served-model trust: the normalized Norma stream cannot see the
// wire model, so the transport layer BELOW the recorder (the onda-1 ladder
// among them) announces which model actually answered via a ctx-carried flag,
// exactly like RefusalTerminalFlag does. The persisted usage row must carry
// the SERVED model next to the requested one; unstamped calls default to
// requested (never NULL on fresh rows), and a mismatch gets one structured
// log line. Data-only this wave: consumers land in onda 8.

// servedModelProvider mimics the ladder: it stamps the served model on the
// ctx flag before yielding, and streams one metered message when asked.
type servedModelProvider struct {
	completeProvider
	served string
}

func (p servedModelProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if p.served != "" {
		if f := ServedModelFrom(ctx); f != nil {
			f.Set(p.served)
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart},
			{Type: llm.SETextDelta, Text: "answer"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 1}},
			{Type: llm.SEMessageStop},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func TestServedModelFlagPairing(t *testing.T) {
	if ServedModelFrom(context.Background()) != nil {
		t.Fatal("bare ctx must carry no served-model flag")
	}
	ctx, f := WithServedModelFlag(context.Background())
	if f == nil || ServedModelFrom(ctx) != f {
		t.Fatal("pairing broken")
	}
	if f.Get() != "" {
		t.Fatalf("fresh flag Get()=%q; want empty (unstamped)", f.Get())
	}
	f.Set("rung-model")
	if f.Get() != "rung-model" {
		t.Fatalf("Get()=%q after Set; want rung-model", f.Get())
	}
}

// persistServedModelRow drives one streamed call through a real ledger and
// returns (model, served_model) of the single written row.
func persistServedModelRow(t *testing.T, served string) (string, string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	profile := "served-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := Wrap(servedModelProvider{served: served}, pg, "fixture", profile, "", "", func() bool { return false })
	drainRecorderStream(t, t.Context(), r)

	var model, servedCol string
	err = pg.QueryRow(`SELECT model, COALESCE(served_model,'') FROM llm_usage WHERE profile_name=$1`, profile).Scan(&model, &servedCol)
	if err != nil {
		t.Fatalf("read usage row: %v (log: %s)", err, logBuf.String())
	}
	if n := countRows(pg, profile); n != 1 {
		t.Fatalf("ledger rows=%d; want 1", n)
	}
	_ = io.Discard
	return model, servedCol + "\x00" + logBuf.String()
}

func countRows(pg *db.DB, profile string) int {
	var n int
	_ = pg.QueryRow(`SELECT count(*) FROM llm_usage WHERE profile_name=$1`, profile).Scan(&n)
	return n
}

func TestStreamPersistedServedModelStampedWins(t *testing.T) {
	model, blob := persistServedModelRow(t, "rung-model")
	served, logs, _ := strings.Cut(blob, "\x00")
	if model != "fixture" {
		t.Errorf("model column=%q; want the REQUESTED model fixture", model)
	}
	if served != "rung-model" {
		t.Errorf("served_model=%q; want rung-model (stamped wins over requested)", served)
	}
	if !strings.Contains(logs, "served-model mismatch") {
		t.Errorf("missing mismatch log line; got: %s", logs)
	}
}

func TestStreamPersistedServedModelDefaultsToRequested(t *testing.T) {
	model, blob := persistServedModelRow(t, "")
	served, logs, _ := strings.Cut(blob, "\x00")
	if model != "fixture" || served != "fixture" {
		t.Errorf("model=%q served_model=%q; want both fixture (unstamped defaults to requested, never NULL on fresh rows)", model, served)
	}
	if strings.Contains(logs, "served-model mismatch") {
		t.Errorf("no mismatch expected when nothing was stamped; got: %s", logs)
	}
}

// TestServedModelMismatchLogsOncePerPair — onda 21: o sticky pin (opus→sonnet)
// reproduz o MESMO par (requested, served) em N turns, então o mismatch logava
// uma linha por call (251x nos logs). O dedup mantém o sinal floor-confidence
// sem o ruído: o par (requested, served) loga só a 1ª vez; depois, silencioso.
func TestServedModelMismatchLogsOncePerPair(t *testing.T) {
	// O mismatch loga ANTES do pg check, então roda sem PostgreSQL (pg=nil).
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := Wrap(servedModelProvider{served: "rung-model"}, nil, "fixture", "mismatch-dedup", "", "", func() bool { return false })
	// O sticky pin reproduz o mesmo par (requested=fixture, served=rung-model) em
	// N turns — o dedup loga só a 1ª vez.
	for i := 0; i < 3; i++ {
		drainRecorderStream(t, t.Context(), r)
	}
	if n := strings.Count(logBuf.String(), "served-model mismatch"); n != 1 {
		t.Errorf("mismatch logs=%d; want 1 (dedup por par requested/served)", n)
	}
}
