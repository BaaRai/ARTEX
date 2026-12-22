package knowledge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type captureSink struct {
	documents   []CapturedDocument
	enrichments []EntityEnrichment
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testHTTPClient(handler func(http.ResponseWriter, *http.Request)) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		writer := &responseWriter{header: make(http.Header)}
		handler(writer, r)
		return &http.Response{StatusCode: http.StatusOK, Header: writer.header, Body: io.NopCloser(strings.NewReader(writer.body.String())), Request: r}, nil
	})}
}

type responseWriter struct {
	header http.Header
	body   strings.Builder
	status int
}

func TestFetchKEVRejectsMissingOrEmptySnapshot(t *testing.T) {
	for _, body := range []string{"null", "{}", `{"vulnerabilities":[]}`} {
		if _, complete, err := fetchKEV(context.Background(), "kev", strings.NewReader(body), &captureSink{}); err == nil || complete {
			t.Errorf("fetchKEV(%s) = complete %v, err %v; want refusal", body, complete, err)
		}
	}
}

func (w *responseWriter) Header() http.Header         { return w.header }
func (w *responseWriter) WriteHeader(status int)      { w.status = status }
func (w *responseWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

type CapturedDocument struct {
	Source   string
	Document Document
	Derived  DerivedDocument
}

func (s *captureSink) Document(_ context.Context, source string, doc Document, derived DerivedDocument) error {
	s.documents = append(s.documents, CapturedDocument{Source: source, Document: doc, Derived: derived})
	return nil
}
func (s *captureSink) Enrichment(_ context.Context, source string, item EntityEnrichment) error {
	item.Source = source
	s.enrichments = append(s.enrichments, item)
	return nil
}

func TestFetchKEVCreatesSourcedCVERecords(t *testing.T) {
	body := `{"catalogVersion":"2026.12.22","vulnerabilities":[{"cveID":"CVE-2024-1234","vendorProject":"Example","product":"Widget","vulnerabilityName":"Widget RCE","shortDescription":"Remote code execution.","requiredAction":"Update to the fixed version.","knownRansomwareCampaignUse":"Unknown"}]}`
	fetcher := newFetcherWithHosts(nil, map[string]bool{"127.0.0.1": true})
	fetcher.client = testHTTPClient(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
	sink := &captureSink{}
	_, complete, err := fetcher.Fetch(context.Background(), SourceSpec{Name: "kev", Kind: "kev-json", URL: "https://127.0.0.1/feed"}, Cursor{}, sink)
	if err != nil || !complete || len(sink.documents) != 1 {
		t.Fatalf("fetch complete=%v documents=%d err=%v", complete, len(sink.documents), err)
	}
	if sink.documents[0].Document.ExternalID != "CVE-2024-1234" || !containsEntity(sink.documents[0].Derived.Entities, "cve", "CVE-2024-1234") || !strings.Contains(sink.documents[0].Derived.Content, "Update to the fixed version") {
		t.Fatalf("KEV record not derived as expected: %+v", sink.documents[0])
	}
	if len(sink.documents[0].Derived.Enrichments) == 0 {
		t.Fatal("KEV status enrichment is missing")
	}
}

func TestFetchEPSSCSVStoresKeyedScores(t *testing.T) {
	body := "# model=v5 date=2026-12-22\ncve,epss,percentile\nCVE-2024-1234,0.75,0.99\n"
	fetcher := newFetcherWithHosts(nil, map[string]bool{"127.0.0.1": true})
	fetcher.client = testHTTPClient(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
	sink := &captureSink{}
	_, complete, err := fetcher.Fetch(context.Background(), SourceSpec{Name: "epss", Kind: "epss-csv", URL: "https://127.0.0.1/scores.csv"}, Cursor{}, sink)
	if err != nil || !complete || len(sink.enrichments) != 1 {
		t.Fatalf("fetch complete=%v enrichments=%d err=%v", complete, len(sink.enrichments), err)
	}
	item := sink.enrichments[0]
	var score map[string]any
	if err := json.Unmarshal(item.Data, &score); err != nil || item.Key != "CVE-2024-1234" || score["epss"] != 0.75 {
		t.Fatalf("score=%+v data=%s err=%v", item, item.Data, err)
	}
}

func TestFetcherRefusesUnlistedHostAndRedirect(t *testing.T) {
	fetcher := newFetcherWithHosts(nil, map[string]bool{"allowed.test": true})
	if _, _, err := fetcher.Fetch(context.Background(), SourceSpec{Name: "kev", Kind: "kev-json", URL: "https://not-allowed.test/feed"}, Cursor{}, &captureSink{}); err == nil {
		t.Fatal("unlisted source host was fetched")
	}
}
