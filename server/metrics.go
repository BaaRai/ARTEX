package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// getMetrics serves process metrics in the Prometheus text exposition format.
// There is no Prometheus client dependency: the format is a few lines per
// family, and the sources are already in the process.
func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.metricsTextContext(r.Context())))
}

// promLabel escapes a Prometheus label value.
func promLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// metricsText renders the metrics. Every source is best-effort: a read failure
// omits that family rather than reporting a false zero.
func (s *Server) metricsText() string { return s.metricsTextContext(context.Background()) }

// metricsTextContext is metricsText with the caller's context bounding the
// database reads, so a disconnected scraper does not leave aggregates running.
func (s *Server) metricsTextContext(ctx context.Context) string {
	var b strings.Builder
	family := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	sample := func(name, labels string, value any) {
		if labels != "" {
			fmt.Fprintf(&b, "%s{%s} %v\n", name, labels, value)
			return
		}
		fmt.Fprintf(&b, "%s %v\n", name, value)
	}

	capture := 0
	if s.m != nil && s.m.TrafficEnabled() {
		capture = 1
	}
	family("artex_traffic_capture_enabled", "gauge", "Traffic capture switch (1 = on).")
	sample("artex_traffic_capture_enabled", "", capture)
	if s.m != nil {
		if tr := s.m.Traffic(); tr != nil {
			if n, err := tr.ExchangeCount(ctx); err == nil {
				family("artex_traffic_exchanges", "gauge", "Recorded traffic exchanges.")
				sample("artex_traffic_exchanges", "", n)
			}
		}
	}

	if s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCPContext(ctx); err == nil {
			family("artex_mcp_server_state", "gauge", "MCP server health (1 = last connect ok, 0 = down or never connected).")
			for _, m := range servers {
				if !m.Enabled {
					continue
				}
				v := 0
				if m.LastConnectOK != nil && *m.LastConnectOK {
					v = 1
				}
				sample("artex_mcp_server_state", fmt.Sprintf(`name="%s"`, promLabel(m.Name)), v)
			}
			family("artex_mcp_server_connect_ms", "gauge", "Latency of the last MCP connect attempt in milliseconds.")
			for _, m := range servers {
				if m.Enabled && m.LastConnectMs != nil {
					sample("artex_mcp_server_connect_ms", fmt.Sprintf(`name="%s"`, promLabel(m.Name)), *m.LastConnectMs)
				}
			}
		}
		if lm, err := s.m.pg.LLMCallMetricsContext(ctx); err == nil {
			family("artex_llm_calls_total", "counter", "Recorded LLM calls.")
			sample("artex_llm_calls_total", "", lm.Calls)
			family("artex_llm_errors_total", "counter", "Recorded LLM calls that ended in an error.")
			sample("artex_llm_errors_total", "", lm.Errors)
			family("artex_llm_latency_ms", "gauge", "LLM call latency percentiles in milliseconds.")
			sample("artex_llm_latency_ms", `quantile="0.5"`, lm.P50Ms)
			sample("artex_llm_latency_ms", `quantile="0.95"`, lm.P95Ms)
		}
	}

	// Egress refusals per active task, from each task's proxy audit tail.
	if s.m != nil {
		family("artex_egress_denials", "gauge", "Hosts whose last egress proxy decision was a refusal, per active task.")
		for _, t := range s.m.List() {
			tid, err := strconv.ParseInt(t.ID, 10, 64)
			if err != nil {
				continue
			}
			n := len(s.taskEgressDenials(tid))
			if n > 0 {
				sample("artex_egress_denials", fmt.Sprintf(`task="%s"`, promLabel(t.ID)), n)
			}
		}
	}

	queue, subs := logSink.drops()
	family("artex_log_lines_dropped_total", "counter", "Log lines lost to a full persistence queue or a slow subscriber.")
	sample("artex_log_lines_dropped_total", `reason="persistence_queue"`, queue)
	sample("artex_log_lines_dropped_total", `reason="subscribers"`, subs)
	return b.String()
}
