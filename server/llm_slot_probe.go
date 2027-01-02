package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// modelServerProps is the subset of a llama.cpp GET /props response ARTEX reads
// to learn how many generation slots the model server was started with
// (llama-server --parallel). Other OpenAI-compatible servers that lack the
// endpoint simply yield nothing and the probe stays silent.
type modelServerProps struct {
	TotalSlots int `json:"total_slots"`
}

const slotProbeTimeout = 3 * time.Second

// slotUndersubscribeWarning returns a one-line operator warning when the
// per-profile in-flight cap exceeds the model server's generation-slot count —
// the configuration that makes ARTEX queue concurrent calls on a slow local
// server until agents miss their deadlines. Returns "" when nothing is known
// (unset cap or unknown slot count) or the cap already fits the slots.
func slotUndersubscribeWarning(maxInFlight, totalSlots int) string {
	if maxInFlight <= 0 || totalSlots <= 0 || maxInFlight <= totalSlots {
		return ""
	}
	return fmt.Sprintf(
		"model server exposes %d generation slot(s) but ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE=%d: excess concurrent calls queue on the server and agents can stall on their deadlines — raise the server's parallel slots (e.g. llama-server --parallel %d) or lower the in-flight cap to %d",
		totalSlots, maxInFlight, maxInFlight, totalSlots,
	)
}

// propsURLFor derives the llama.cpp /props URL from an OpenAI-compatible base
// URL (".../v1" or a full ".../v1/chat/completions"); /props is served at the
// server root, not under /v1. Returns "" when no host can be derived.
func propsURLFor(baseURL string) string {
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	b = strings.TrimSuffix(b, "/chat/completions")
	b = strings.TrimRight(b, "/")
	b = strings.TrimSuffix(b, "/v1")
	b = strings.TrimRight(b, "/")
	if b == "" {
		return ""
	}
	return b + "/props"
}

// warnModelSlotsAsync probes the configured model server's slot count in the
// background and logs slotUndersubscribeWarning on a mismatch. Purely
// diagnostic and best-effort: any error, a non-llama server, or a server with
// no /props endpoint is silent. Only OpenAI-compatible / local Ollama profiles
// are probed — hosted Anthropic/OpenAI/Bedrock have no such notion.
func (s *Server) warnModelSlotsAsync(cfg agent.Config) {
	maxInFlight := s.llmLimits.Max()
	if maxInFlight <= 0 {
		return // no per-profile cap configured; nothing to compare against
	}
	switch cfg.Format {
	case agent.FormatOllama, llm.FormatOpenAI:
	default:
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), slotProbeTimeout)
		defer cancel()
		slots, ok := s.probeModelSlots(ctx, cfg)
		if !ok {
			return
		}
		if w := slotUndersubscribeWarning(maxInFlight, slots); w != "" {
			slog.Warn("[llm] " + w)
		}
	}()
}

// probeModelSlots GETs the model server's /props and returns its total_slots.
// The URL is validated by the model URL guard (the same SSRF protection the
// model-list and connection-test paths use) and dialed through the guarded
// transport, so it can reach an allow-listed private endpoint and nothing else.
func (s *Server) probeModelSlots(ctx context.Context, cfg agent.Config) (int, bool) {
	target := propsURLFor(cfg.BaseURL)
	if target == "" && isDefaultOllama(cfg) {
		target = propsURLFor(agent.DefaultOllamaBaseURL)
	}
	if target == "" {
		return 0, false
	}
	guard := newModelURLGuard(s)
	if isDefaultOllama(cfg) {
		guard.allowDefaultOllama()
	} else if _, err := guard.validateURL(ctx, target, "endpoint"); err != nil {
		return 0, false
	}
	client := &http.Client{Transport: s.modelTransport(guard, nil), Timeout: slotProbeTimeout}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, false
	}
	var props modelServerProps
	if err := json.Unmarshal(body, &props); err != nil || props.TotalSlots <= 0 {
		return 0, false
	}
	return props.TotalSlots, true
}
