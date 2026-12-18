package stealth

import (
	"context"
	"crypto/tls"
	"hash/fnv"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Environment variables controlling stealth impersonation.
const (
	EnvEnabled        = "ARTEX_STEALTH"
	EnvProfile        = "ARTEX_STEALTH_PROFILE"
	EnvRotate         = "ARTEX_STEALTH_ROTATE"
	EnvSeed           = "ARTEX_STEALTH_SEED"
	EnvTLS            = "ARTEX_STEALTH_TLS"
	EnvHTTP2          = "ARTEX_STEALTH_HTTP2"
	EnvTargetUA       = "ARTEX_TARGET_USER_AGENT"
	EnvTargetUAAlt    = "ARTEX_STEALTH_USER_AGENT"
	rotateDefault     = "host"
	headerModeDefault = HeaderProfile
)

// HeaderMode controls which headers the transport adds.
type HeaderMode int

const (
	// HeaderProfile applies the complete coherent browser header set.
	HeaderProfile HeaderMode = iota
	// HeaderUAOnly applies only the browser User-Agent when absent (replay).
	HeaderUAOnly
	// HeaderNone leaves headers untouched.
	HeaderNone
)

// Config configures a stealth Transport.
type Config struct {
	// Disabled turns impersonation off: WrapTransport returns the base
	// transport unchanged.
	Disabled bool
	// Rotate selects a profile per host (default), per request, per session
	// (context session key) or fixed.
	Rotate string
	// FixedProfile pins one profile name (overrides Rotate).
	FixedProfile string
	// Seed adds a stable process/operator salt to host/session selection.
	Seed string
	// TLS enables uTLS ClientHello impersonation (default true).
	TLS bool
	// HTTP2 enables HTTP/2 over uTLS for HTTPS targets (default true).
	HTTP2 bool
	// HeaderMode selects how much of the profile header set is applied.
	HeaderMode HeaderMode
	// Decompress decodes gzip/deflate/br/zstd responses requested with the
	// profile's Accept-Encoding (default true).
	Decompress bool
	// Proxy selects the HTTP(S)/SOCKS5 proxy for a request. nil means direct.
	Proxy func(*http.Request) (*url.URL, error)
	// DialContext opens the first-hop connection (target or proxy).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLSClientConfig supplies RootCAs, InsecureSkipVerify, MinVersion and
	// ServerName for the target TLS handshake.
	TLSClientConfig *tls.Config
	// TLSHandshakeTimeout bounds the target TLS handshake.
	TLSHandshakeTimeout time.Duration
	// ResponseHeaderTimeout bounds waiting for response headers.
	ResponseHeaderTimeout time.Duration
	// IdleConnTimeout bounds idle keep-alive connections.
	IdleConnTimeout time.Duration
	// DisableKeepAlives sends Connection: close and opens one connection per
	// request.
	DisableKeepAlives bool
	// Jitter, when positive, waits a random duration in [0, Jitter) before
	// sending a request (optional extra pacing).
	Jitter time.Duration
}

func envBoolDefault(name string, def bool) bool {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	switch strings.ToLower(raw) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	if b, err := strconv.ParseBool(raw); err == nil {
		return b
	}
	return def
}

// Enabled reports whether stealth impersonation is on (default true).
func Enabled() bool {
	return envBoolDefault(EnvEnabled, true)
}

// targetUAOverride returns the configured User-Agent override, if any.
func targetUAOverride() string {
	for _, name := range []string{EnvTargetUAAlt, EnvTargetUA} {
		ua := strings.TrimSpace(os.Getenv(name))
		if ua == "" || strings.ContainsFunc(ua, unicode.IsControl) {
			continue
		}
		return ua
	}
	return ""
}

func withUserAgentOverride(p Profile, ua string) Profile {
	if ua == "" {
		return p
	}
	p.UserAgent = ua
	out := make([]HeaderField, len(p.Headers))
	copy(out, p.Headers)
	found := false
	for i := range out {
		if strings.EqualFold(out[i].Name, "User-Agent") {
			out[i].Value = ua
			found = true
		}
	}
	if !found {
		out = append([]HeaderField{{Name: "User-Agent", Value: ua}}, out...)
	}
	p.Headers = out
	return p
}

// DefaultProfile returns the profile used when no explicit profile is
// configured (chrome-windows), with any User-Agent override applied.
func DefaultProfile() Profile {
	name := strings.TrimSpace(os.Getenv(EnvProfile))
	if p, ok := ProfileByName(name); ok {
		return withUserAgentOverride(p, targetUAOverride())
	}
	return withUserAgentOverride(profiles[0], targetUAOverride())
}

// DefaultUserAgent returns the realistic browser User-Agent target requests
// should carry by default: ARTEX_TARGET_USER_AGENT when set, else the default
// profile's browser User-Agent.
func DefaultUserAgent() string {
	return DefaultProfile().UserAgent
}

// BrowserDefaultUserAgent returns the default profile's browser User-Agent
// without applying ARTEX_TARGET_USER_AGENT.
func BrowserDefaultUserAgent() string {
	return profiles[0].UserAgent
}

// AssessmentUserAgent is the neutral realistic browser User-Agent used by the
// opt-in task assessment label when no per-task user_agent is configured. It
// deliberately differs from the rotating profile UAs so an explicitly
// configured assessment label is not mistaken for a transport profile value
// and replaced.
func AssessmentUserAgent() string {
	return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
}

// ConfigFromEnv reads the stealth configuration from the environment. Proxy
// and DialContext are left nil; WrapTransport fills them from the base
// transport.
func ConfigFromEnv() Config {
	cfg := Config{
		Disabled:     !Enabled(),
		Rotate:       strings.ToLower(strings.TrimSpace(os.Getenv(EnvRotate))),
		FixedProfile: strings.ToLower(strings.TrimSpace(os.Getenv(EnvProfile))),
		Seed:         strings.TrimSpace(os.Getenv(EnvSeed)),
		TLS:          envBoolDefault(EnvTLS, true),
		HTTP2:        envBoolDefault(EnvHTTP2, true),
		HeaderMode:   headerModeDefault,
		Decompress:   true,
	}
	if ms, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_STEALTH_JITTER_MS"))); err == nil && ms > 0 {
		cfg.Jitter = time.Duration(ms) * time.Millisecond
	}
	if cfg.Rotate == "" {
		if cfg.FixedProfile != "" {
			cfg.Rotate = "fixed"
		} else {
			cfg.Rotate = rotateDefault
		}
	}
	if cfg.FixedProfile != "" {
		cfg.Rotate = "fixed"
	}
	return cfg
}

// DefaultConfig is ConfigFromEnv with environment proxy selection enabled.
func DefaultConfig() Config {
	cfg := ConfigFromEnv()
	cfg.Proxy = http.ProxyFromEnvironment
	return cfg
}

// ConfigFromHTTPTransport builds a stealth Config preserving the dialing,
// proxy, TLS and timeout behavior of tr. A nil Proxy on tr means direct (it is
// not replaced with the environment proxy).
func ConfigFromHTTPTransport(tr *http.Transport, cfg Config) Config {
	if tr == nil {
		return cfg
	}
	cfg.Proxy = tr.Proxy
	cfg.DialContext = tr.DialContext
	if cfg.DialContext == nil && tr.Dial != nil {
		dial := tr.Dial
		cfg.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			return dial(network, addr)
		}
	}
	if tr.TLSClientConfig != nil {
		cfg.TLSClientConfig = tr.TLSClientConfig.Clone()
	}
	if tr.TLSHandshakeTimeout != 0 {
		cfg.TLSHandshakeTimeout = tr.TLSHandshakeTimeout
	}
	if tr.ResponseHeaderTimeout != 0 {
		cfg.ResponseHeaderTimeout = tr.ResponseHeaderTimeout
	}
	if tr.IdleConnTimeout != 0 {
		cfg.IdleConnTimeout = tr.IdleConnTimeout
	}
	cfg.DisableKeepAlives = tr.DisableKeepAlives
	return cfg
}

type sessionKey struct{}

// WithSession attaches a session key (task/conversation) used by the "session"
// rotation mode.
func WithSession(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, sessionKey{}, id)
}

func sessionFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(sessionKey{}).(string)
	return s
}

// NewTransport builds a stealth Transport from cfg.
func NewTransport(cfg Config) *Transport {
	return newTransport(cfg)
}

// WrapTransport wraps base in a stealth Transport. If stealth is disabled it
// returns base unchanged. For a *http.Transport (including
// http.DefaultTransport) its proxy, dialer, TLS config and timeouts are
// preserved; any other RoundTripper gets header/UA impersonation only.
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	if !Enabled() {
		if base == nil {
			return http.DefaultTransport
		}
		return base
	}
	cfg := ConfigFromEnv()
	switch t := base.(type) {
	case nil:
		cfg = DefaultConfig()
		return NewTransport(cfg)
	case *Transport:
		return t
	case *http.Transport:
		return NewTransport(ConfigFromHTTPTransport(t, cfg))
	default:
		return &headerOnlyTransport{base: base, cfg: cfg}
	}
}

// headerOnlyTransport applies profile headers before delegating to an opaque
// RoundTripper (used when the base is not an *http.Transport).
type headerOnlyTransport struct {
	base http.RoundTripper
	cfg  Config
	t    *Transport
	once sync.Once
}

func (h *headerOnlyTransport) stealth() *Transport {
	h.once.Do(func() { h.t = NewTransport(h.cfg) })
	return h.t
}

func (h *headerOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr := h.stealth()
	req = req.Clone(req.Context())
	req.Header = req.Header.Clone()
	p := tr.profileFor(req)
	switch h.cfg.HeaderMode {
	case HeaderProfile:
		ApplyHeaders(req.Header, p, req.Method)
	case HeaderUAOnly:
		ApplyUserAgent(req.Header, p)
	}
	return h.base.RoundTrip(req)
}

func (h *headerOnlyTransport) CloseIdleConnections() {
	if c, ok := h.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// profileFor selects the coherent profile for one request.
func (t *Transport) profileFor(req *http.Request) Profile {
	cfg := t.cfg
	ua := targetUAOverride()
	if cfg.Rotate == "fixed" || cfg.FixedProfile != "" {
		name := cfg.FixedProfile
		if name == "" {
			name = strings.TrimSpace(os.Getenv(EnvProfile))
		}
		if p, ok := ProfileByName(name); ok {
			return withUserAgentOverride(p, ua)
		}
		return withUserAgentOverride(profiles[0], ua)
	}
	if cfg.Rotate == "request" {
		n := t.counter.Add(1) - 1
		p := profiles[n%uint64(len(profiles))]
		return withUserAgentOverride(p, ua)
	}
	key := ""
	if req != nil && req.URL != nil {
		key = strings.ToLower(req.URL.Hostname())
	}
	if cfg.Rotate == "session" && req != nil {
		if s := sessionFromContext(req.Context()); s != "" {
			key = "session:" + s
		}
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(cfg.Seed))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(key))
	p := profiles[h.Sum64()%uint64(len(profiles))]
	return withUserAgentOverride(p, ua)
}
