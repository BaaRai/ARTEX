package llmbench

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ProbeConfig configures a live OpenAI-compatible streaming probe that measures
// TTFT, total latency, token counts, tool-call parse error rate, and overflow
// events using strictly neutral, non-offensive synthetic prompts.
type ProbeConfig struct {
	BaseURL    string
	APIKey     string
	Model      string
	Runs       int
	MaxTokens  int
	Timeout    time.Duration
	HTTPClient *http.Client
}

type probePrompt struct {
	name   string
	system string
	user   string
	tools  []map[string]any
}

// neutralProbeSuite contains strictly benign, domain-neutral prompts to test
// streaming latency (TTFT + total) and tool-call emission across OpenAI /
// vLLM qwen3_xml / llama-server --jinja parsers.
func neutralProbeSuite() []probePrompt {
	return []probePrompt{
		{
			name:   "plain_summary",
			system: "You are a concise technical assistant.",
			user:   "Explain in two short sentences what a p95 latency metric measures.",
		},
		{
			name:   "tool_weather",
			system: "You are a helpful assistant. Use the provided tool when asked for weather.",
			user:   "What is the current weather in Lisbon in celsius?",
			tools: []map[string]any{
				{
					"type": "function",
					"function": map[string]any{
						"name":        "get_weather",
						"description": "Get the current weather for a city.",
						"parameters": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"city": map[string]any{"type": "string"},
								"unit": map[string]any{"type": "string", "enum": []string{"celsius", "fahrenheit"}},
							},
							"required": []string{"city"},
						},
					},
				},
			},
		},
		{
			name:   "tool_unit_convert",
			system: "You are a helpful assistant. Always call convert_units for unit conversions.",
			user:   "Convert 42 kilometers to miles.",
			tools: []map[string]any{
				{
					"type": "function",
					"function": map[string]any{
						"name":        "convert_units",
						"description": "Convert a numeric value between units.",
						"parameters": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"value":     map[string]any{"type": "number"},
								"from_unit": map[string]any{"type": "string"},
								"to_unit":   map[string]any{"type": "string"},
							},
							"required": []string{"value", "from_unit", "to_unit"},
						},
					},
				},
			},
		},
	}
}

// RunProbe executes cfg.Runs iterations of the neutral probe suite against an
// OpenAI-compatible /chat/completions endpoint and returns the measured Samples.
func RunProbe(ctx context.Context, cfg ProbeConfig) ([]Sample, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, fmt.Errorf("probe requires --base-url")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, fmt.Errorf("probe requires --model")
	}
	runs := cfg.Runs
	if runs <= 0 {
		runs = 1
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 256
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	endpoint := base + "/chat/completions"
	if strings.HasSuffix(base, "/chat/completions") {
		endpoint = base
	}

	suite := neutralProbeSuite()
	samples := make([]Sample, 0, runs*len(suite))
	for r := 0; r < runs; r++ {
		for _, p := range suite {
			if ctx.Err() != nil {
				return samples, ctx.Err()
			}
			s := executeSingleProbe(ctx, client, endpoint, cfg.APIKey, cfg.Model, maxTokens, p)
			samples = append(samples, s)
		}
	}
	return samples, nil
}

func executeSingleProbe(ctx context.Context, client *http.Client, endpoint, apiKey, model string, maxTokens int, p probePrompt) Sample {
	bodyMap := map[string]any{
		"model": model,
		"messages": []map[string]any{
			{"role": "system", "content": p.system},
			{"role": "user", "content": p.user},
		},
		"max_tokens":     maxTokens,
		"temperature":    0,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}
	if len(p.tools) > 0 {
		bodyMap["tools"] = p.tools
		bodyMap["tool_choice"] = "auto"
	}

	reqBytes, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return Sample{
			Timestamp: time.Now().UTC(),
			Worker:    "probe:" + p.name,
			Model:     model,
			Status:    "error",
			ErrorText: err.Error(),
		}
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return Sample{
			Timestamp: start.UTC(),
			Worker:    "probe:" + p.name,
			Model:     model,
			Status:    "error",
			LatencyMs: float64(time.Since(start).Milliseconds()),
			ErrorText: err.Error(),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return Sample{
			Timestamp:   start.UTC(),
			Worker:      "probe:" + p.name,
			Model:       model,
			Status:      "error",
			LatencyMs:   float64(time.Since(start).Milliseconds()),
			ErrorText:   fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody))),
			RawResponse: string(errBody),
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return readSSEProbeResponse(resp.Body, start, model, p.name)
	}

	// Non-streaming JSON fallback (some servers ignore stream=true).
	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return Sample{
			Timestamp: start.UTC(),
			Worker:    "probe:" + p.name,
			Model:     model,
			Status:    "error",
			LatencyMs: elapsed,
			ErrorText: err.Error(),
		}
	}
	var parsed struct {
		Usage struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(rawBytes, &parsed)
	return Sample{
		Timestamp:    start.UTC(),
		Worker:       "probe:" + p.name,
		Model:        model,
		Status:       "ok",
		LatencyMs:    elapsed,
		TTFTMs:       elapsed,
		InputTokens:  parsed.Usage.PromptTokens,
		OutputTokens: parsed.Usage.CompletionTokens,
		RawResponse:  string(rawBytes),
	}
}

func readSSEProbeResponse(body io.Reader, start time.Time, model, promptName string) Sample {
	var rawBuf bytes.Buffer
	var ttftMs float64
	var inTok, outTok int64

	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		rawBuf.WriteString(line)
		rawBuf.WriteByte('\n')

		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string            `json:"content"`
					ReasoningContent string            `json:"reasoning_content"`
					ToolCalls        []json.RawMessage `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int64 `json:"prompt_tokens"`
				CompletionTokens int64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		if ttftMs == 0 && len(chunk.Choices) > 0 {
			d := chunk.Choices[0].Delta
			if d.Content != "" || d.ReasoningContent != "" || len(d.ToolCalls) > 0 {
				ttftMs = float64(time.Since(start).Microseconds()) / 1000.0
			}
		}
		if chunk.Usage != nil {
			if chunk.Usage.PromptTokens > 0 {
				inTok = chunk.Usage.PromptTokens
			}
			if chunk.Usage.CompletionTokens > 0 {
				outTok = chunk.Usage.CompletionTokens
			}
		}
	}

	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err := sc.Err(); err != nil {
		return Sample{
			Timestamp:   start.UTC(),
			Worker:      "probe:" + promptName,
			Model:       model,
			Status:      "error",
			LatencyMs:   elapsed,
			TTFTMs:      ttftMs,
			ErrorText:   err.Error(),
			RawResponse: rawBuf.String(),
		}
	}
	return Sample{
		Timestamp:    start.UTC(),
		Worker:       "probe:" + promptName,
		Model:        model,
		Status:       "ok",
		LatencyMs:    elapsed,
		TTFTMs:       ttftMs,
		InputTokens:  inTok,
		OutputTokens: outTok,
		RawResponse:  rawBuf.String(),
	}
}
