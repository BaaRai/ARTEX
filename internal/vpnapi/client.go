package vpnapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/proxy"
)

const (
	statusTimeout  = 3 * time.Second
	controlTimeout = 10 * time.Second // connect and disconnect
	maxResponse    = 1 << 20
	maxErrorRunes  = 200
)

// Client calls the control API of artex-vpn.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient constructs a control client. Ambient HTTP_PROXY is disabled
// (Proxy: nil) so the token and the VPN profile are never sent to a proxy, and
// redirects are not followed.
func NewClient(controlURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(controlURL), "/"),
		token:   token,
		http: &http.Client{
			Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Connect calls POST /v1/connect.
func (c *Client) Connect(ctx context.Context, r ConnectRequest) error {
	return c.do(ctx, controlTimeout, http.MethodPost, "/v1/connect", r, nil, secretsOf(r)...)
}

// Disconnect calls POST /v1/disconnect.
func (c *Client) Disconnect(ctx context.Context) error {
	return c.do(ctx, controlTimeout, http.MethodPost, "/v1/disconnect", nil, nil)
}

// Status calls GET /v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	if err := c.do(ctx, statusTimeout, http.MethodGet, "/v1/status", nil, &out); err != nil {
		return Status{}, err
	}
	return out, nil
}

// AnswerError is an answer of artex-vpn that is not a success. Any other error of
// a Client means that no usable answer came.
type AnswerError struct {
	Status int
	Text   string // fixed text of artex-vpn, may be empty
	path   string
}

func (e *AnswerError) Error() string {
	if e.Text == "" {
		return fmt.Sprintf("vpn api %s: HTTP %d", e.path, e.Status)
	}
	return fmt.Sprintf("vpn api %s: HTTP %d: %s", e.path, e.Status, e.Text)
}

// transportError keeps the cause for errors.Is under a cleaned message.
type transportError struct {
	msg   string
	cause error
}

func (e *transportError) Error() string { return e.msg }
func (e *transportError) Unwrap() error { return e.cause }

// do sends one request. Its errors hold none of secrets, and never the token.
func (c *Client) do(ctx context.Context, timeout time.Duration, method, path string, in, out any, secrets ...string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("vpn api %s: encode request", path)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil || req.URL.Host == "" {
		// The parse error quotes the URL, which may hold credentials.
		return fmt.Errorf("vpn api %s: invalid control URL", path)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return c.transportFailure(path, err, secrets)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return c.transportFailure(path, err, secrets)
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("vpn api %s: response too large", path)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e) // a body that is not JSON is not shown
		return &AnswerError{Status: resp.StatusCode, Text: c.clean(e.Error, secrets), path: path}
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		// The decode error can quote the payload.
		return fmt.Errorf("vpn api %s: invalid response", path)
	}
	return nil
}

func (c *Client) transportFailure(path string, err error, secrets []string) error {
	// url.Error repeats the control URL, including any user name in it.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return &transportError{msg: "vpn api " + path + ": " + c.clean(err.Error(), secrets), cause: err}
}

// Shorter secrets stay: they would take parts of other words with them.
const (
	minLogin      = 4
	minConfigText = 8
)

// secretsOf returns what an error must not quote of r: the login, and the lines and
// words of the file, which are keys and the address of the server.
func secretsOf(r ConnectRequest) []string {
	var secrets []string
	add := func(text string, least int) {
		if text = printable(text); len(text) >= least {
			secrets = append(secrets, text)
		}
	}
	add(r.Password, minLogin)
	add(r.Username, minLogin)
	add(r.Config, minConfigText)
	for line := range strings.Lines(r.Config) {
		add(strings.TrimSpace(line), minConfigText)
		for _, word := range strings.Fields(line) {
			add(word, minConfigText)
			_, value, _ := strings.Cut(word, "=") // WireGuard: PrivateKey=...
			add(value, minConfigText)
		}
	}
	// One that is part of another must not leave the rest of that.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	return slices.Compact(secrets)
}

// clean makes text from the network fit for an error message: without the token and
// secrets, no control characters, at most maxErrorRunes runes.
func (c *Client) clean(s string, secrets []string) string {
	s = printable(s) // first, as a secret can be split by such a character
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[redacted]")
	}
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, "[redacted]")
	}
	if runes := []rune(s); len(runes) > maxErrorRunes {
		s = string(runes[:maxErrorRunes])
	}
	return s
}

// printable removes the control characters of s.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// SocksURL returns the URL of the artex-vpn SOCKS5 server at addr. It holds the
// token: log it only with Redacted.
func SocksURL(addr, token string) *url.URL {
	return &url.URL{Scheme: "socks5", User: url.UserPassword(SocksUser, token), Host: addr}
}

// Resolver returns a resolver that asks the DNS relay behind the SOCKS5 server
// socks (see SocksURL), whatever server Go would otherwise have used. Lookups
// fail when the relay cannot be reached.
//
// Go's resolver may still answer from the local hosts file before it sends a
// query.
func Resolver(socks *url.URL) *net.Resolver {
	var server, user, password string
	if socks != nil {
		server = socks.Host
		user = socks.User.Username()
		password, _ = socks.User.Password()
	}
	return &net.Resolver{
		PreferGo: true,
		// The requested network and address name a local DNS server: ignore both.
		// The SOCKS connection is not a net.PacketConn, so Go uses TCP framing.
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if server == "" {
				return nil, errors.New("vpn resolver: no SOCKS server")
			}
			// An empty Resolver finds the SOCKS server itself even if the
			// caller makes this resolver the net.DefaultResolver.
			forward := &net.Dialer{Resolver: &net.Resolver{}}
			d, err := proxy.SOCKS5("tcp", server, &proxy.Auth{User: user, Password: password}, forward)
			if err != nil {
				return nil, err
			}
			contextDialer, ok := d.(proxy.ContextDialer)
			if !ok {
				return nil, errors.New("vpn resolver: SOCKS dialer ignores context")
			}
			return contextDialer.DialContext(ctx, "tcp", net.JoinHostPort(DNSHost, "53"))
		},
	}
}
