package detectvalidate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The two fixed hosts of the query path. Nothing configurable can change them in production; only the test
// constructor takes other base URLs.
const (
	loginBase = "https://login.microsoftonline.com"
	apiBase   = "https://api.loganalytics.io"
	apiScope  = "https://api.loganalytics.io/.default"

	// QueryTimeout is the whole time one query may take, token fetch included.
	QueryTimeout = 60 * time.Second
	maxRespBytes = 4 << 20
)

// Credentials are the service principal of the validation workspace. The secret is never logged, returned or
// marshalled: String and MarshalJSON hide every field.
type Credentials struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	WorkspaceID  string
}

// Complete reports whether all four values are set.
func (c Credentials) Complete() bool {
	return c.TenantID != "" && c.ClientID != "" && c.ClientSecret != "" && c.WorkspaceID != ""
}

func (Credentials) String() string               { return "detectvalidate.Credentials{...}" }
func (Credentials) GoString() string             { return "detectvalidate.Credentials{...}" }
func (Credentials) MarshalJSON() ([]byte, error) { return []byte(`"[hidden]"`), nil }

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// QueryResult is one table of a query response, with cells as the API returned them.
type QueryResult struct {
	Columns []string
	Rows    [][]any
}

// QueryClient runs a KQL query inside a window against the configured workspace. The workspace is part of the
// implementation, not of a call: a caller cannot name another one.
type QueryClient interface {
	Query(ctx context.Context, kql string, window Window) (QueryResult, error)
}

// LogAnalytics is the real QueryClient. The token is cached in memory only.
type LogAnalytics struct {
	creds     Credentials
	hc        *http.Client
	loginBase string
	apiBase   string
	now       func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewLogAnalytics builds the client for the fixed hosts. proxyURL is the operator's egress proxy (empty: direct).
// The process environment's proxy settings are deliberately not used: they may point at the traffic recording
// proxy, and this path must never be recorded as target traffic.
func NewLogAnalytics(c Credentials, proxyURL string) (*LogAnalytics, error) {
	return newLogAnalytics(c, proxyURL, loginBase, apiBase)
}

func newLogAnalytics(c Credentials, proxyURL, login, api string) (*LogAnalytics, error) {
	if !c.Complete() {
		return nil, errors.New("validation workspace not configured")
	}
	for _, id := range []string{c.WorkspaceID, c.TenantID, c.ClientID} {
		if !guidRE.MatchString(id) {
			return nil, errors.New("validation workspace, tenant or client id is not a GUID")
		}
	}
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: QueryTimeout, MaxIdleConns: 2}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
			return nil, errors.New("egress proxy URL is not a valid http, https or socks5 URL")
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &LogAnalytics{creds: c, hc: &http.Client{Transport: tr, Timeout: QueryTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		loginBase: login, apiBase: api, now: time.Now}, nil
}

func (l *LogAnalytics) accessToken(ctx context.Context) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token != "" && l.now().Add(2*time.Minute).Before(l.expires) {
		return l.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {l.creds.ClientID}, "client_secret": {l.creds.ClientSecret}, "scope": {apiScope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.loginBase+"/"+url.PathEscape(l.creds.TenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("sign-in request could not be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, status, err := l.do(req)
	if err != nil {
		return "", fmt.Errorf("sign-in failed: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("sign-in refused (HTTP %d)", status)
	}
	var tr struct {
		AccessToken string      `json:"access_token"`
		ExpiresIn   json.Number `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return "", errors.New("sign-in returned no token")
	}
	secs, _ := tr.ExpiresIn.Int64()
	if secs <= 0 {
		secs = 300
	}
	l.token, l.expires = tr.AccessToken, l.now().Add(time.Duration(secs)*time.Second)
	return l.token, nil
}

// do sends a request and reads a bounded body. Errors carry no URL, header or body text.
func (l *LogAnalytics) do(req *http.Request) ([]byte, int, error) {
	resp, err := l.hc.Do(req)
	if err != nil {
		if ctxErr := req.Context().Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, errors.New("network error")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return nil, 0, errors.New("response could not be read")
	}
	if len(b) > maxRespBytes {
		return nil, 0, errors.New("response too large")
	}
	return b, resp.StatusCode, nil
}

// Query runs kql with the window as the API timespan. The caller has already passed the query through
// ValidateKQL; Query does not trust that and checks again, so no path to the API skips the reject list.
func (l *LogAnalytics) Query(ctx context.Context, kql string, w Window) (QueryResult, error) {
	if err := ValidateKQL(kql); err != nil {
		return QueryResult{}, err
	}
	if !w.valid() {
		return QueryResult{}, errors.New("query window is empty")
	}
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	tok, err := l.accessToken(ctx)
	if err != nil {
		return QueryResult{}, err
	}
	payload, _ := json.Marshal(map[string]string{"query": kql, "timespan": w.Timespan()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.apiBase+"/v1/workspaces/"+url.PathEscape(l.creds.WorkspaceID)+"/query", bytes.NewReader(payload))
	if err != nil {
		return QueryResult{}, errors.New("query request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Prefer", "wait=60")
	body, status, err := l.do(req)
	if err != nil {
		return QueryResult{}, fmt.Errorf("query failed: %w", err)
	}
	if status == http.StatusUnauthorized {
		l.mu.Lock()
		l.token = ""
		l.mu.Unlock()
	}
	if status != http.StatusOK {
		return QueryResult{}, &QueryAPIError{Status: status, Message: apiErrorMessage(body)}
	}
	var out struct {
		Tables []struct {
			Columns []struct {
				Name string `json:"name"`
			} `json:"columns"`
			Rows [][]any `json:"rows"`
		} `json:"tables"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Tables) == 0 {
		return QueryResult{}, errors.New("query response could not be read")
	}
	t := out.Tables[0]
	res := QueryResult{Rows: t.Rows}
	for _, c := range t.Columns {
		res.Columns = append(res.Columns, c.Name)
	}
	if len(res.Rows) > MaxQueryRows {
		res.Rows = res.Rows[:MaxQueryRows]
	}
	return res, nil
}

// QueryAPIError is a refusal by the query API. Message is the API's short error code and message, capped.
type QueryAPIError struct {
	Status  int
	Message string
}

func (e *QueryAPIError) Error() string {
	return fmt.Sprintf("query API refused the query (HTTP %d): %s", e.Status, e.Message)
}

// IsSyntax reports a 400 that the API gave for the query text itself.
func (e *QueryAPIError) IsSyntax() bool { return e.Status == http.StatusBadRequest }

func apiErrorMessage(body []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || (e.Error.Code == "" && e.Error.Message == "") {
		return "no detail"
	}
	m := e.Error.Code + ": " + e.Error.Message
	return RedactCell(strings.Join(strings.Fields(m), " "))
}

// cellString renders a response cell for storage.
func cellString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
