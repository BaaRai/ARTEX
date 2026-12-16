package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func readOpenAIContentResponse(t *testing.T, req *http.Request, resp *http.Response) string {
	t.Helper()
	tr := openAIContentCompatTransport{base: openAIContentRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return resp, nil
	})}
	gotResp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if gotResp == nil || gotResp.Body == nil {
		t.Fatal("RoundTrip returned no body")
	}
	defer gotResp.Body.Close()
	body, err := io.ReadAll(gotResp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return string(body)
}

func openAIContentTestRequest(t *testing.T, accept string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://provider.test/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return req
}

func TestOpenAIContentCompatNonStreamingIgnoresSSEResponseType(t *testing.T) {
	const body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"hello\"}]}}]}\n\n"
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	req := openAIContentTestRequest(t, "application/json")
	got := readOpenAIContentResponse(t, req, resp)
	if got != body {
		t.Fatalf("non-streaming response was rewritten: got %q want %q", got, body)
	}
}

func TestOpenAIContentCompatNonOKStatusIsNotNormalized(t *testing.T) {
	const body = `{"choices":[{"index":0,"message":{"content":[{"type":"text","text":"hello"}]}}]}`
	resp := &http.Response{
		StatusCode: http.StatusCreated,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	req := openAIContentTestRequest(t, "application/json")
	got := readOpenAIContentResponse(t, req, resp)
	if got != body {
		t.Fatalf("non-200 response was rewritten: got %q want %q", got, body)
	}
}

func TestOpenAIContentCompatMalformedChunksStayUnchanged(t *testing.T) {
	bodies := []string{
		`{"choices":[{"index":0,"message":{"content":[{"type":"text","text":42}]}}]}`,
		`{"choices":[{"index":0,"message":{"content":[{"type":5,"text":"hi"}]}}]}`,
		`{"choices":[{"index":0,"message":{"content":[42]}}]}`,
	}
	for _, body := range bodies {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}
		req := openAIContentTestRequest(t, "application/json")
		if got := readOpenAIContentResponse(t, req, resp); got != body {
			t.Fatalf("malformed chunk response was rewritten: got %q want %q", got, body)
		}
	}
}

func TestOpenAIContentCompatSplitSSEDataLines(t *testing.T) {
	const body = "event: message\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":\n" +
		"data: {\"content\":[{\"type\":\"text\",\"text\":\"hello\"}]},\"finish_reason\":\"stop\"}]}\n" +
		"\n" +
		"data: [DONE]\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	req := openAIContentTestRequest(t, "text/event-stream")
	got := readOpenAIContentResponse(t, req, resp)
	if !strings.Contains(got, "event: message\n") || !strings.HasSuffix(got, "data: [DONE]\n\n") {
		t.Fatalf("event framing changed unexpectedly: %q", got)
	}
	var dataLines []string
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "data: {") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
	if len(dataLines) != 1 {
		t.Fatalf("got %d data lines, want one normalized data line: %q", len(dataLines), got)
	}
	var parsed struct {
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
			} `json:"delta"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(dataLines[0]), &parsed); err != nil {
		t.Fatalf("normalized data line is invalid JSON: %v (%q)", err, dataLines[0])
	}
	if len(parsed.Choices) != 1 || parsed.Choices[0].Delta.Content != "hello" || parsed.Choices[0].FinishReason != "stop" {
		t.Fatalf("unexpected normalized delta: %+v (%q)", parsed, dataLines[0])
	}
}
