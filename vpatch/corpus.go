package vpatch

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	// MaxCorpusBytes caps an uploaded HAR corpus payload.
	MaxCorpusBytes = 16 << 20
	// DefaultMaxCorpusEntries bounds exchanges evaluated per shadow pass.
	DefaultMaxCorpusEntries = 500
)

// Corpus holds legitimate HTTP requests used for shadow-mode 0% FP validation.
type Corpus struct {
	Exchanges     []Exchange `json:"exchanges"`
	OperatorCount int        `json:"operator_count"`
	CapturedCount int        `json:"captured_count"`
	Warning       string     `json:"warning,omitempty"`
}

// BuildCorpus merges operator-supplied legitimate requests and ARTEX-captured
// baseline requests, always populating Warning when no operator corpus exists.
func BuildCorpus(operatorExchanges, capturedBaseline []Exchange) Corpus {
	c := Corpus{
		Exchanges:     make([]Exchange, 0, len(operatorExchanges)+len(capturedBaseline)),
		OperatorCount: len(operatorExchanges),
		CapturedCount: len(capturedBaseline),
	}
	for _, ex := range operatorExchanges {
		ex.Source = "operator_har"
		c.Exchanges = append(c.Exchanges, ex)
	}
	for _, ex := range capturedBaseline {
		ex.Source = "captured_baseline"
		c.Exchanges = append(c.Exchanges, ex)
	}
	switch {
	case c.OperatorCount == 0 && c.CapturedCount == 0:
		c.Warning = "no baseline corpus supplied or captured; 0% false-positive validation could not be verified"
	case c.OperatorCount == 0:
		c.Warning = fmt.Sprintf("no operator HAR corpus supplied; shadow validation ran only against %d ARTEX-captured baseline exchange(s)", c.CapturedCount)
	}
	return c
}

type harDoc struct {
	Log *struct {
		Entries []struct {
			Request struct {
				Method  string `json:"method"`
				URL     string `json:"url"`
				Headers []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				PostData *struct {
					Text string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

// ParseHARCorpus parses a HAR 1.2 document into Exchanges for shadow replay.
// If targetHost is non-empty, only entries matching that hostname are retained.
func ParseHARCorpus(raw []byte, targetHost string, maxEntries int) ([]Exchange, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty HAR document")
	}
	if len(raw) > MaxCorpusBytes {
		return nil, fmt.Errorf("HAR corpus exceeds maximum size (%d bytes)", MaxCorpusBytes)
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCorpusEntries
	}
	var doc harDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	if doc.Log == nil {
		return nil, fmt.Errorf("invalid HAR: missing log object")
	}
	wantHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetHost), "."))
	out := make([]Exchange, 0, min(len(doc.Log.Entries), maxEntries))
	for idx, entry := range doc.Log.Entries {
		if len(out) >= maxEntries {
			break
		}
		rawURL := strings.TrimSpace(entry.Request.URL)
		if rawURL == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if wantHost != "" {
			gotHost := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if gotHost != wantHost {
				continue
			}
		}
		hdrs := make(map[string][]string, len(entry.Request.Headers))
		for _, h := range entry.Request.Headers {
			name := strings.TrimSpace(h.Name)
			if name == "" || strings.HasPrefix(name, ":") {
				continue
			}
			hdrs[name] = append(hdrs[name], h.Value)
		}
		var body []byte
		if entry.Request.PostData != nil && entry.Request.PostData.Text != "" {
			body = []byte(entry.Request.PostData.Text)
		}
		out = append(out, Exchange{
			ID:      fmt.Sprintf("har-%d", idx+1),
			Method:  strings.ToUpper(strings.TrimSpace(entry.Request.Method)),
			URL:     rawURL,
			Headers: hdrs,
			Body:    body,
			Source:  "operator_har",
		})
	}
	return out, nil
}
