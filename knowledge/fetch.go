package knowledge

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	kevMaxBytes  = 32 * 1024 * 1024
	epssMaxBytes = 512 * 1024 * 1024
	maxEPSSRows  = 2_000_000
)

var defaultSourceHosts = map[string]map[string]bool{
	"kev-json": {"www.cisa.gov": true},
	"epss-csv": {"epss.empiricalsecurity.com": true, "storage.googleapis.com": true},
}

type SourceFetcher struct {
	client       *http.Client
	allowedHosts map[string]bool
}

func NewSourceFetcher() *SourceFetcher { return newFetcherWithHosts(nil, nil) }

func newFetcherWithHosts(client *http.Client, hosts map[string]bool) *SourceFetcher {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	var copyHosts map[string]bool
	if hosts != nil {
		copyHosts = make(map[string]bool, len(hosts))
		for host, allowed := range hosts {
			copyHosts[strings.ToLower(host)] = allowed
		}
	}
	return &SourceFetcher{client: client, allowedHosts: copyHosts}
}

func (f *SourceFetcher) Fetch(ctx context.Context, source SourceSpec, cursor Cursor, sink RecordSink) (Cursor, bool, error) {
	if sink == nil || source.Name == "" {
		return cursor, false, errors.New("knowledge source and sink are required")
	}
	allowed := defaultSourceHosts[source.Kind]
	if f.allowedHosts != nil {
		allowed = f.allowedHosts
	}
	parsed, err := url.Parse(source.URL)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || !allowed[strings.ToLower(parsed.Hostname())] {
		return cursor, false, errors.New("knowledge source URL is outside its HTTPS host allowlist")
	}
	client := *f.client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 4 || req.URL.Scheme != "https" || req.URL.User != nil || !allowed[strings.ToLower(req.URL.Hostname())] {
			return errors.New("knowledge source redirect is outside its HTTPS host allowlist")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return cursor, false, err
	}
	req.Header.Set("Accept", "application/json,text/csv,application/gzip")
	resp, err := client.Do(req)
	if err != nil {
		return cursor, false, fmt.Errorf("fetch knowledge source: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return cursor, false, fmt.Errorf("knowledge source returned HTTP %d", resp.StatusCode)
	}
	switch source.Kind {
	case "kev-json":
		return fetchKEV(ctx, source.Name, resp.Body, sink)
	case "epss-csv":
		return fetchEPSS(ctx, source.Name, resp.Body, sink)
	default:
		return cursor, false, fmt.Errorf("unsupported knowledge source kind %q", source.Kind)
	}
}

type kevFeed struct {
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID       string `json:"cveID"`
	Vendor      string `json:"vendorProject"`
	Product     string `json:"product"`
	Name        string `json:"vulnerabilityName"`
	Description string `json:"shortDescription"`
	DateAdded   string `json:"dateAdded"`
	DueDate     string `json:"dueDate"`
	Ransomware  string `json:"knownRansomwareCampaignUse"`
	Action      string `json:"requiredAction"`
	Notes       string `json:"notes"`
}

func fetchKEV(ctx context.Context, source string, body io.Reader, sink RecordSink) (Cursor, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(body, kevMaxBytes+1))
	if err != nil {
		return Cursor{}, false, err
	}
	if len(raw) > kevMaxBytes {
		return Cursor{}, false, errors.New("CISA KEV feed exceeds byte limit")
	}
	var feed kevFeed
	if err := json.Unmarshal(raw, &feed); err != nil || len(feed.Vulnerabilities) == 0 || len(feed.Vulnerabilities) > 100_000 {
		return Cursor{}, false, errors.New("CISA KEV feed is malformed or exceeds record limit")
	}
	for _, entry := range feed.Vulnerabilities {
		if err := ctx.Err(); err != nil {
			return Cursor{}, false, err
		}
		id := normalizeCVE(entry.CVEID)
		if id == "" {
			return Cursor{}, false, errors.New("CISA KEV entry has an invalid CVE id")
		}
		content := strings.TrimSpace(strings.Join([]string{id, entry.Name, entry.Vendor + " " + entry.Product,
			entry.Description, "Added: " + entry.DateAdded, "Required action: " + entry.Action,
			"Ransomware campaign use: " + entry.Ransomware, entry.Notes}, "\n"))
		derived := DerivedDocument{Title: id + ": " + strings.TrimSpace(entry.Name), Content: content,
			Chunks: splitChunks(content), Entities: []Entity{{Kind: "cve", Key: id, Label: entry.Name}},
			Enrichments: []EntityEnrichment{kevEnrichment(entry)}}
		if err := sink.Document(ctx, source, Document{ExternalID: id, Title: derived.Title, URL: "https://www.cve.org/CVERecord?id=" + id, ContentType: "application/json", Raw: marshalRecord(entry)}, derived); err != nil {
			return Cursor{}, false, err
		}
	}
	return Cursor{Token: feed.CatalogVersion + ":" + feed.DateReleased}, true, nil
}

func fetchEPSS(ctx context.Context, source string, body io.Reader, sink RecordSink) (Cursor, bool, error) {
	compressed := &io.LimitedReader{R: body, N: epssMaxBytes + 1}
	buffered := bufio.NewReader(compressed)
	magic, _ := buffered.Peek(2)
	reader := io.Reader(buffered)
	var expanded *io.LimitedReader
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			return Cursor{}, false, errors.New("EPSS gzip stream is malformed")
		}
		defer gz.Close()
		expanded = &io.LimitedReader{R: gz, N: 2*1024*1024*1024 + 1}
		reader = expanded
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	var rows int
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return Cursor{}, false, err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.EqualFold(line, "cve,epss,percentile") {
			continue
		}
		fields, err := csv.NewReader(strings.NewReader(line)).Read()
		if err != nil || len(fields) < 3 {
			return Cursor{}, false, errors.New("EPSS feed contains a malformed row")
		}
		key := normalizeCVE(fields[0])
		score, scoreErr := strconv.ParseFloat(fields[1], 64)
		percentile, percentileErr := strconv.ParseFloat(fields[2], 64)
		if key == "" || scoreErr != nil || percentileErr != nil || math.IsNaN(score) || math.IsNaN(percentile) || score < 0 || score > 1 || percentile < 0 || percentile > 1 {
			return Cursor{}, false, errors.New("EPSS feed contains an invalid score")
		}
		data, err := json.Marshal(map[string]float64{"epss": score, "percentile": percentile})
		if err != nil {
			return Cursor{}, false, err
		}
		item := EntityEnrichment{Kind: "cve", Key: key, ValueKind: "epss", Data: data, ObservedAt: time.Now().UTC().Format(time.RFC3339)}
		if err := sink.Enrichment(ctx, source, item); err != nil {
			return Cursor{}, false, err
		}
		rows++
		if rows > maxEPSSRows {
			return Cursor{}, false, errors.New("EPSS feed exceeds record limit")
		}
	}
	if err := scanner.Err(); err != nil {
		return Cursor{}, false, err
	}
	if compressed.N == 0 {
		return Cursor{}, false, errors.New("EPSS feed exceeds compressed byte limit")
	}
	if expanded != nil && expanded.N == 0 {
		return Cursor{}, false, errors.New("EPSS feed exceeds expanded byte limit")
	}
	if rows == 0 {
		return Cursor{}, false, errors.New("EPSS feed has no score rows")
	}
	return Cursor{Token: time.Now().UTC().Format("2006-01-02")}, true, nil
}

func marshalRecord(value any) []byte {
	raw, _ := json.Marshal(value)
	return bytes.Clone(raw)
}
