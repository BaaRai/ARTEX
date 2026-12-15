package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/managementnet"
	"golang.org/x/net/idna"

	"crypto/tls"

	"golang.org/x/net/proxy"
)

// Metadata and reserved private prefixes denied by default unless explicitly
// listed in ARTEX_SCOPE_CIDRS (CONTRACT.md §§1, 5).
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
	"2001::/23",     // IETF Protocol Assignments (Teredo 2001::/32, Benchmarking, ORCHID)
	"2001:db8::/32", // IPv6 documentation (RFC 3849)
	"3fff::/20",     // IPv6 documentation (RFC 9637)
	"2002::/16",     // 6to4 (RFC 3056, embeds arbitrary IPv4)
})

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection per CONTRACT.md §5.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// EgressLogger writes JSONL connection records to stdout and optionally a per-task file.
//
// The egress proxy is the security boundary, so its audit trail must not be able
// to stop recording silently. Every write is checked: the first failure is
// recorded (AuditErr) and repeated to stderr once per state change, and further
// writes are still attempted so a transient failure (full disk freed, fd
// restored) recovers on its own. Stdout is exempt from the audio-on-failure
// warning on purpose: it is a log sink the proxy's own supervisor owns, and a
// closed stdout would otherwise make every connection complain twice.
type EgressLogger struct {
	mu     sync.Mutex
	stdout io.Writer
	file   *os.File
	taskID string

	// auditErr is the last write or disk-space failure, nil while the trail is
	// intact. auditRecovered records whether we already warned about it.
	auditErr      error
	auditWarned   bool
	auditDiskWarn bool
	// AuditMinFreeBytes, when > 0, makes Log check free space before writing and
	// fail loudly once the filesystem drops below it (a full disk is the usual
	// way an egress audit disappears).
	AuditMinFreeBytes uint64
}

// NewEgressLogger creates a logger writing to stdout (or w) and optionally logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if path := strings.TrimSpace(logPath); path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			l.failAudit(fmt.Errorf("create audit log dir for %s: %w", path, err))
		} else if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err != nil {
			l.failAudit(fmt.Errorf("open audit log %s: %w", path, err))
		} else {
			l.file = f
		}
	}
	return l
}

// failAudit records an audit-trail failure and warns on stderr. Must be called
// with l.mu held (or before the logger is shared).
func (l *EgressLogger) failAudit(err error) {
	if err == nil {
		return
	}
	l.auditErr = err
	if l.auditWarned {
		return // already shouted; do not spam per connection
	}
	l.auditWarned = true
	fmt.Fprintf(os.Stderr, "[egress-audit] AUDIT TRAIL BROKEN task=%s: %v\n", l.taskID, err)
}

// AuditErr reports why the audit trail is incomplete, or nil when it is intact.
func (l *EgressLogger) AuditErr() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.auditErr
}

// Cleared reports the previous AuditErr and resets the warning flag so a
// recovery followed by a new failure is reported again.
func (l *EgressLogger) Cleared() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.auditErr
	l.auditErr = nil
	l.auditWarned = false
	l.auditDiskWarn = false
	return err
}

// FreeBytes reports the free space of the filesystem holding the audit log, or
// false when the logger has no file (stdout only) or the query fails.
func (l *EgressLogger) FreeBytes() (uint64, bool) {
	if l == nil {
		return 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return 0, false
	}
	name := l.file.Name()
	i, ok := diskFree(name)
	if !ok {
		return 0, false
	}
	return i, true
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
func (l *EgressLogger) Log(e EgressLogEntry) {
	if l == nil {
		return
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		// Stdout is a sink the supervisor owns; a failure there is not the audit
		// trail, so it is not escalated (see the type comment).
		_, _ = l.stdout.Write(raw)
	}
	if l.file != nil {
		// A full disk is the usual way this trail disappears: check before write
		// so the failure is recorded instead of silently dropping the line.
		if l.AuditMinFreeBytes > 0 {
			if free, ok := diskFree(l.file.Name()); ok && free < l.AuditMinFreeBytes {
				n := l.auditDiskWarn
				l.auditDiskWarn = true
				err := fmt.Errorf("audit log filesystem has %d bytes free, below the %d byte floor", free, l.AuditMinFreeBytes)
				l.auditErr = err
				if !n {
					fmt.Fprintf(os.Stderr, "[egress-audit] DISK LOW task=%s: %v\n", l.taskID, err)
				}
				return
			}
			l.auditDiskWarn = false
		}
		if _, err := l.file.Write(raw); err != nil {
			l.failAudit(fmt.Errorf("write audit log %s: %w", l.file.Name(), err))
			return
		}
		l.auditErr = nil
		l.auditWarned = false
	}
}

// EgressPolicy enforces per-task domain/CIDR allowlists with DNS pinning.

// egressScopeHint makes sandbox egress denials non-silent regarding target-gate approvals.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

var errManagementNetwork = errors.New("egress denied: protected management network; task scope cannot allow this destination")

type EgressPolicy struct {
	TaskID   string
	Domains  []string
	CIDRs    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	// Upstream, when set, is a forward proxy (http, https or socks5) that every
	// allowed connection is tunneled through instead of dialing the target
	// directly. The allowlist check runs first and is unchanged: the upstream
	// changes where traffic leaves from, not what may be reached. A socks5
	// upstream receives the target by name so it resolves (needed for Tor, which
	// also refuses to resolve .onion anywhere else).
	Upstream *url.URL
	Logger   *EgressLogger
	// Never lists prefixes denied even when a scope CIDR covers them (the
	// Kubernetes backend passes cluster and metadata ranges here).
	Never []netip.Prefix
	// ADBEndpoints are exact ip:port platform endpoints (a worker-only ADB
	// broker or device). A SOCKS5 CONNECT to one of these exact endpoints is
	// allowed without a task scope CIDR even when the address is private or
	// in Never; block rules still win, and HTTP CONNECT/plain HTTP never
	// take this exception.
	ADBEndpoints []netip.AddrPort
	// ADBSerial is the single device serial the egress proxy's ADB protocol
	// filter exposes for ADBEndpoints. Empty refuses all ADB protocol streams
	// on those endpoints.
	ADBSerial string

	domainSet    map[string]struct{}
	domainSetLen int
	// Reload is panel-owned. The container proxy receives an immutable policy.
	Reload func(context.Context) (*EgressPolicy, error)

	// denyDomains, denyIPs and denyCIDRs are block rules layered over the
	// allowlists: a match denies even when the same host or address is allowed.
	// They can only narrow egress, never widen it.
	denyDomains []DenyRule
	denyIPs     []netip.Addr
	denyCIDRs   []netip.Prefix

	// AllowAllDomain and AllowAllCIDR carry the "*" sentinel: autonomous mode
	// asks the proxy to admit any host and any public address. They are explicit
	// flags rather than a 0.0.0.0/0 entry so the private/metadata denylist is
	// still consulted -- widening scope must never reach loopback, link-local or
	// cloud metadata endpoints.
	AllowAllDomain bool
	AllowAllCIDR   bool
}

// IsNeverAllowedIP checks the common runner hard denies without resolving a name.
// Runner-specific networks are checked by the runtime proxy.
func IsNeverAllowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range neverCIDRs {
		if netip.MustParsePrefix(prefix).Contains(addr) {
			return true
		}
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		return isDefaultDeniedAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	return false
}

// HostInScope checks a declaration without DNS. Runtime address checks still apply.
func (p *EgressPolicy) HostInScope(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, hit := p.deniedAddr(addr); hit {
			return false
		}
		return p.ipInScopeCIDR(addr)
	}
	if _, hit := p.deniedDomain(host); hit {
		return false
	}
	return p.domainAllowed(host)
}

// DenyRule is one block rule carried into the sandbox egress policy. Kinds are
// the db.AssetInterceptRule kinds that can be expressed at the host/IP layer:
// exact_domain, domain_suffix, fuzzy_domain, exact_ip and cidr. URL kinds have
// no L3/L4 equivalent and are not accepted here.
type DenyRule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

// NewEgressPolicy parses comma-separated domain suffixes and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	if len(domains) > 0 {
		p.Domains = make([]string, 0, len(domains))
		p.domainSet = make(map[string]struct{}, len(domains))
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		// "*" is the autonomous-mode sentinel: admit any host name. It is not a
		// domain, so it must not be pushed as a suffix that could match a host
		// literally named "*".
		if d == ScopeSentinel {
			p.AllowAllDomain = true
			continue
		}
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			p.Domains = append(p.Domains, d)
			p.domainSet[d] = struct{}{}
		}
	}
	p.domainSetLen = len(p.Domains)
	if len(cidrs) > 0 {
		p.CIDRs = make([]netip.Prefix, 0, len(cidrs))
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if raw == ScopeSentinel {
			p.AllowAllCIDR = true
			continue
		}
		if strings.IndexByte(raw, '/') >= 0 {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", raw, err)
			}
			p.CIDRs = append(p.CIDRs, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope IP %q: %w", raw, err)
			}
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// parsedDenyRule is one validated block rule: the normalized kind and pattern
// plus the parsed value for the IP kinds.
type parsedDenyRule struct {
	kind    string
	pattern string
	addr    netip.Addr
	prefix  netip.Prefix
}

// parseDenyRule validates one block rule and returns its normalized form.
// SetDeny and ValidateExecRequest share it, so a request the runner accepts is
// exactly one the policy can build, and vice versa.
func parseDenyRule(r DenyRule) (parsedDenyRule, error) {
	if r.Kind == "" || len(r.Kind) > MaxDenyKindBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule kind must be 1-%d bytes, got %q", MaxDenyKindBytes, r.Kind)
	}
	pat := strings.TrimSpace(r.Pattern)
	if pat == "" {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty pattern", r.Kind)
	}
	if len(pat) > MaxDenyPatternBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern exceeds %d bytes", r.Kind, MaxDenyPatternBytes)
	}
	if strings.ContainsRune(pat, 0) {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern contains a NUL byte", r.Kind)
	}
	switch r.Kind {
	case "exact_domain", "domain_suffix", "fuzzy_domain":
		pat = canonicalDenyDomain(pat, r.Kind)
		if pat == "" {
			return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty domain pattern", r.Kind)
		}
		if err := checkDenyDomainPattern(pat, r.Kind); err != nil {
			return parsedDenyRule{}, err
		}
		return parsedDenyRule{kind: r.Kind, pattern: pat}, nil
	case "exact_ip":
		addr, err := netip.ParseAddr(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny IP %q: %w", pat, err)
		}
		addr = addr.Unmap().WithZone("")
		return parsedDenyRule{kind: r.Kind, pattern: addr.String(), addr: addr}, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny CIDR %q: %w", pat, err)
		}
		pfx = unmapDenyPrefix(pfx).Masked()
		return parsedDenyRule{kind: r.Kind, pattern: pfx.String(), prefix: pfx}, nil
	default:
		return parsedDenyRule{}, fmt.Errorf("unsupported deny rule kind %q", r.Kind)
	}
}

// checkDenyDomainPattern rejects a host pattern that can never match a name: a
// block rule is a host or a host fragment, not a URL, a glob or a host:port.
func checkDenyDomainPattern(pat, kind string) error {
	for _, c := range pat {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		case c > 0x7f: // Unicode input IDNA folded, or a fuzzy fragment
		default:
			return fmt.Errorf("deny rule %q pattern %q contains %q, which cannot appear in a host name", kind, pat, c)
		}
	}
	return nil
}

// unmapDenyPrefix rewrites an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n) to the
// IPv4 prefix it covers. deniedAddr compares against unmapped addresses, so a
// mapped prefix would otherwise never match anything. A prefix that starts
// above the mapped range (bits < 96) keeps its form: it covers IPv6 space that
// the mapped addresses do not.
func unmapDenyPrefix(pfx netip.Prefix) netip.Prefix {
	addr := pfx.Addr()
	if addr.Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), pfx.Bits()-96)
	}
	return pfx
}

// SetDeny parses and stores block rules on top of the allowlists. An unknown
// kind or an invalid pattern is an error: callers must fail closed rather than
// silently drop a rule. The new set replaces the old one only after every rule
// validates, so a bad rule cannot leave the policy half-applied.
func (p *EgressPolicy) SetDeny(rules []DenyRule) error {
	domains := make([]DenyRule, 0, len(rules))
	var ips []netip.Addr
	var cidrs []netip.Prefix
	for _, r := range rules {
		parsed, err := parseDenyRule(r)
		if err != nil {
			return err
		}
		switch parsed.kind {
		case "exact_ip":
			ips = append(ips, parsed.addr)
		case "cidr":
			cidrs = append(cidrs, parsed.prefix)
		default:
			domains = append(domains, DenyRule{Kind: parsed.kind, Pattern: parsed.pattern})
		}
	}
	p.denyDomains = domains
	p.denyIPs = ips
	p.denyCIDRs = cidrs
	return nil
}

// canonicalDenyDomain normalizes one side of a domain comparison the same way
// db.CanonicalInterceptDomain does: trim, lower-case, drop one trailing dot,
// and map to IDNA ASCII. A fuzzy pattern IDNA cannot map is compared as written,
// matching the intercept layer. For a suffix rule one leading "*." or "." is
// dropped first.
func canonicalDenyDomain(pattern, kind string) string {
	d := strings.ToLower(strings.TrimSpace(pattern))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return strings.TrimSuffix(strings.ToLower(ascii), ".")
	}
	return d
}

// deniedDomain returns the first block rule matching a host name.
func (p *EgressPolicy) deniedDomain(host string) (DenyRule, bool) {
	h := canonicalDenyDomain(host, "exact_domain")
	if h == "" {
		return DenyRule{}, false
	}
	for _, r := range p.denyDomains {
		switch r.Kind {
		case "exact_domain":
			if h == r.Pattern {
				return r, true
			}
		case "domain_suffix":
			if h == r.Pattern || strings.HasSuffix(h, "."+r.Pattern) {
				return r, true
			}
		case "fuzzy_domain":
			if strings.Contains(h, r.Pattern) {
				return r, true
			}
		}
	}
	return DenyRule{}, false
}

// deniedAddr returns the first block rule matching an address. A NAT64 address
// (64:ff9b::a.b.c.d) is also matched through the IPv4 address it carries: a
// NAT64 gateway reaches that host, so a rule written as an IPv4 literal or CIDR
// must still win. The reverse does not hold — an IPv4 target is not reachable
// through the NAT64 prefix — so only the mapped form is decoded.
func (p *EgressPolicy) deniedAddr(addr netip.Addr) (DenyRule, bool) {
	addr = addr.Unmap().WithZone("")
	if r, hit := p.deniedAddrExact(addr); hit {
		return r, true
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if r, hit := p.deniedAddrExact(netip.AddrFrom4([4]byte(b[12:]))); hit {
			return r, true
		}
	}
	return DenyRule{}, false
}

func (p *EgressPolicy) deniedAddrExact(addr netip.Addr) (DenyRule, bool) {
	for _, blocked := range p.denyIPs {
		if blocked == addr {
			return DenyRule{Kind: "exact_ip", Pattern: blocked.String()}, true
		}
	}
	for _, pfx := range p.denyCIDRs {
		if pfx.Contains(addr) {
			return DenyRule{Kind: "cidr", Pattern: pfx.String()}, true
		}
	}
	return DenyRule{}, false
}

func denyReason(r DenyRule) string {
	return fmt.Sprintf("blocked by %s rule %q", r.Kind, r.Pattern)
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if p.AllowAllDomain {
		return true
	}
	if p.domainSet != nil && len(p.Domains) == p.domainSetLen {
		for rem := h; ; {
			if _, ok := p.domainSet[rem]; ok {
				return true
			}
			dot := strings.IndexByte(rem, '.')
			if dot < 0 || dot+1 >= len(rem) {
				return false
			}
			rem = rem[dot+1:]
		}
	}
	for _, suffix := range p.Domains {
		if h == suffix || (len(h) > len(suffix) && h[len(h)-len(suffix)-1] == '.' && strings.HasSuffix(h, suffix)) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether host is in scope and not covered by a block
// rule, the check ResolveAndCheck makes on a name before it resolves it. A
// block rule wins over the allowlist here as everywhere else: enrich calls this
// before it emits a panel-side DNS query, so it must not look up a blocked name.
// It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool {
	current, err := p.current(context.Background())
	if err != nil {
		return false
	}
	if _, hit := current.deniedDomain(host); hit {
		return false
	}
	return current.domainAllowed(host)
}

// Refresh only scope; preserve caller-owned transport and hard-deny constraints.
func (p *EgressPolicy) current(ctx context.Context) (*EgressPolicy, error) {
	if p.Reload == nil {
		return p, nil
	}
	fresh, err := p.Reload(ctx)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("egress policy refresh returned no policy")
	}
	current := *fresh
	current.Reload = nil
	current.Never = append(append([]netip.Prefix{}, fresh.Never...), p.Never...)
	current.ADBEndpoints = append(append([]netip.AddrPort{}, fresh.ADBEndpoints...), p.ADBEndpoints...)
	if current.ADBSerial == "" {
		current.ADBSerial = p.ADBSerial
	}
	if p.Resolver != nil {
		current.Resolver = p.Resolver
	}
	if p.Dialer != nil {
		current.Dialer = p.Dialer
	}
	if p.Logger != nil {
		current.Logger = p.Logger
	}
	return &current, nil
}

// DomainAllowed reports whether host passes the domain allowlist on its name
// alone, without resolving DNS or checking addresses.
//
// It is the name-only half of ResolveAndCheck, exported so a caller (or a test)
// can ask "would this host be admitted by name?" without a network lookup. It
// deliberately does NOT mean the host is reachable: a name that passes here is
// still refused at dial time if it resolves to loopback, link-local, private or
// cloud-metadata space. Never use it as the authorization decision on its own.
func (p *EgressPolicy) DomainAllowed(host string) bool {
	return p.domainAllowed(host)
}

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	// Apply to panel tools too, without a runner-supplied Never list. Scope and
	// service-specific endpoint allowances cannot open management networks.
	if managementnet.Contains(addr) {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range p.Never {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ipInScopeCIDR reports whether a scope CIDR opens addr. A NAT64 gateway
// connects 64:ff9b::a.b.c.d (nat64WKP) to a.b.c.d, so no scope opens such an
// address when a.b.c.d is in Never or default-denied. RFC 6052 does not allow
// that prefix for non-global IPv4, and the Kubernetes backend's never-list
// holds the same forms.
func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	addr = addr.Unmap()
	if p.inNever(addr) {
		return false
	}
	// Autonomous mode admits any address that reached this point, which means it
	// already survived the Never list. Callers that must also block metadata
	// addresses check isDefaultDeniedAddr separately and before this function.
	if p.AllowAllCIDR {
		// The one boundary widening must not cross. A literal-IP target reaches
		// this branch on its own (no DNS step), so the private/metadata denylist
		// has to be enforced here too, not only after resolution. Explicit human
		// scope is unaffected: this guard sits inside the AllowAllCIDR branch.
		if nat64WKP.Contains(addr) {
			b := addr.As16()
			if v4 := netip.AddrFrom4([4]byte(b[12:])); p.inNever(v4) || isDefaultDeniedAddr(v4) {
				return false
			}
		}
		return !isDefaultDeniedAddr(addr)
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if v4 := netip.AddrFrom4([4]byte(b[12:])); p.inNever(v4) || isDefaultDeniedAddr(v4) {
			return false
		}
	}
	for _, pfx := range p.CIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	// Only allow public global unicast IPv6 (2000::/3) minus special-use/transition
	// prefixes in defaultDeniedPrefixes; everything else requires ARTEX_SCOPE_CIDRS.
	if addr.Is6() {
		if !ipv6GlobalUnicast.Contains(addr) {
			return true
		}
		for _, pfx := range defaultDeniedPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !addr.Is4() {
		return true
	}
	b := addr.As4()
	switch b[0] {
	case 0, 10, 127:
		return true // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
	case 100:
		return (b[1] >= 64 && b[1] <= 127) || (b[1] == 100 && b[2] == 100 && b[3] == 200) // 100.64.0.0/10, 100.100.100.200/32
	case 168:
		return b[1] == 63 && b[2] == 129 && b[3] == 16 // 168.63.129.16/32
	case 169:
		return b[1] == 254 // 169.254.0.0/16
	case 172:
		return b[1] >= 16 && b[1] <= 31 // 172.16.0.0/12
	case 192:
		return b[1] == 168 // 192.168.0.0/16
	default:
		return b[0] >= 224 // 224.0.0.0/4, 240.0.0.0/4
	}
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

// ErrEgressDNS marks an in-scope host whose name did not resolve to any
// address: the policy allowed it, but there is nothing to connect to. It is not
// a scope refusal, and the proxy reports it as such (decision resolve_failed, HTTP
// 502, SOCKS host unreachable), so an agent does not mistake a host without a
// public address for one waiting on operator approval, or the reverse.
var ErrEgressDNS = errors.New("dns lookup failed")

// ErrEgressUpstream marks an allowed, resolved destination the proxy could not
// connect to (refused, timed out, unreachable).
var ErrEgressUpstream = errors.New("upstream connection failed")

// Egress audit decisions besides allow and deny.
const (
	EgressDecisionResolveFailed = "resolve_failed"
	EgressDecisionError         = "error"
)

func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	if fn, ok := ctx.Value(resolverCtxKey{}).(func(ctx context.Context, host string) ([]netip.Addr, error)); ok && fn != nil {
		return fn(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// ResolveAndCheck validates host against the allowlist, resolves DNS once if host is
// a domain name, checks every resolved IP against default-deny/private/metadata/non-public
// rules, and returns the pinned IP address to dial directly (zero rebinding window).
// On dual-stack hosts it prefers an allowed IPv4 address over IPv6.
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.ResolveAndCheck(ctx, host)
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, errors.New("egress denied: empty host")
	}

	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ARTEX_SCOPE_CIDRS.
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if managementnet.Contains(addr) {
			return addr, errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return addr, fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
		}
		if !p.ipInScopeCIDR(addr) {
			return addr, fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
		}
		return addr, nil
	}

	// Domain target: a block rule wins over any allowlist entry.
	if r, hit := p.deniedDomain(h); hit {
		return netip.Addr{}, fmt.Errorf("egress denied: domain %q is %s", h, denyReason(r))
	}
	if !p.domainAllowed(h) {
		return netip.Addr{}, fmt.Errorf("egress denied: domain %q is not in task scope%s", h, egressScopeHint)
	}

	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return netip.Addr{}, fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", h, ErrEgressDNS, err)
	}
	// Any resolved address covered by a block rule denies the whole name, the
	// same order the target gate applies to a resolved target.
	for _, addr := range addrs {
		if r, hit := p.deniedAddr(addr.Unmap()); hit {
			return addr.Unmap(), fmt.Errorf("egress denied: %q resolves to %s, %s", h, addr.Unmap(), denyReason(r))
		}
	}

	// Prefer an allowed IPv4 address over IPv6 so dual-stack domains work on
	// IPv4-only Docker/Kubernetes egress networks where DialPinned dials once.
	var fallbackV6 netip.Addr
	managementBlocked := false
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			managementBlocked = true
			continue
		}
		allowed := (rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)) || (!isDefaultDeniedAddr(rawAddr) && !p.inNever(addr))
		if !allowed {
			continue
		}
		if addr.Is4() {
			return addr, nil
		}
		if !fallbackV6.IsValid() {
			fallbackV6 = addr
		}
	}
	if fallbackV6.IsValid() {
		return fallbackV6, nil
	}
	if managementBlocked {
		return netip.Addr{}, errManagementNetwork
	}
	return addrs[0].Unmap(), fmt.Errorf("egress denied: %q resolved only to disallowed/private/non-public address %s", h, addrs[0].Unmap())
}

// Check enforces the policy on host:port without dialling: it logs a denial or
// resolve failure as DialPinned does and returns the address DialPinned would dial.
func (p *EgressPolicy) Check(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.checkTarget(ctx, host, port, protocol)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		decision := "deny"
		if errors.Is(err, ErrEgressDNS) {
			decision = EgressDecisionResolveFailed
		}
		p.logDecision(host, port, ipStr, protocol, decision, 0)
		return addr, err
	}
	return addr, nil
}

// checkTarget adds the SOCKS5-only exact ADB endpoint allowance in front of
// ResolveAndCheck. Only a literal IP destination over SOCKS5 that matches a
// configured ip:port is exempted from the scope CIDR and never-list checks;
// block rules still win, and HTTP CONNECT/plain HTTP never take this path.
func (p *EgressPolicy) checkTarget(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.checkTarget(ctx, host, port, protocol)
	}
	if strings.HasSuffix(protocol, "socks5") {
		h := strings.TrimSpace(host)
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if rawAddr, err := netip.ParseAddr(h); err == nil && rawAddr.Zone() == "" {
			addr := rawAddr.Unmap()
			if managementnet.Contains(addr) {
				return addr, errManagementNetwork
			}
			if r, hit := p.deniedAddr(addr); hit {
				return addr, fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
			}
			if p.IsADBEndpoint(addr, port) {
				if !ValidADBSerial(p.ADBSerial) {
					return addr, errors.New("egress denied: ARTEX_ADB_SERIAL is not configured for this task")
				}
				return addr, nil
			}
		}
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err == nil && strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) && !ValidADBSerial(p.ADBSerial) {
		return addr, errors.New("egress denied: ARTEX_ADB_SERIAL is not configured for this task")
	}
	return addr, err
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	addr, err := p.Check(ctx, host, port, protocol)
	if err != nil {
		return nil, addr, err
	}
	up := p.Upstream
	var conn net.Conn
	// target is precomputed for the error path below, which reports what was
	// attempted whether the dial went direct or through the upstream.
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	if up != nil {
		// The policy already verified the target, so the upstream only chooses the
		// exit. Trust note: a socks5 upstream is handed the name and resolves it
		// itself (Tor requires that, and refuses to resolve .onion elsewhere), so
		// the IP is not pinned for that scheme. That is acceptable because the
		// upstream is operator-configured: it is part of the deployment's
		// trust boundary, not something a task can influence. http/https CONNECT
		// to the verified address, keeping the pinned IP.
		conn, err = dialUpstream(ctx, up, host, addr, port)
	} else {
		dialFn := p.Dialer
		if dialFn == nil {
			d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
			dialFn = d.DialContext
		}
		conn, err = dialFn(ctx, "tcp", target)
	}
	if err != nil {
		p.logDecision(host, port, addr.String(), protocol, EgressDecisionError, 0)
		return nil, fmt.Errorf("egress: %w to %s: %w", ErrEgressUpstream, target, err)
	}
	return conn, nil
}

// EgressProxyForSandbox maps the configured global proxy URL to one the sandbox
// containers can reach. A loopback host (a Tor SOCKS5 listener on the host, e.g.
// 127.0.0.1:9050) is unreachable from inside a container, so it is rewritten to
// gatewayHost, which the runner maps to the Docker host gateway (host-gateway).
// Anything else is returned unchanged. An unparsable URL is returned as-is: the
// runner's validation rejects it, and nothing here may hide the operator's value.
func EgressProxyForSandbox(raw, gatewayHost string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || gatewayHost == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	isLoopback := host == "localhost" || (err == nil && addr.Unmap().IsLoopback())
	if !isLoopback {
		return raw
	}
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(gatewayHost, p)
	} else {
		u.Host = gatewayHost
	}
	return u.String()
}

// ParseUpstreamProxy parses a forward-proxy URL into an *url.URL, or nil when it
// is empty (direct egress). Validation is shared with the runner's request
// validation (ValidateEgressProxy) so a value one accepts the other accepts too.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	normalized, err := ValidateEgressProxy(raw)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, nil
	}
	return url.Parse(normalized)
}

// dialUpstream opens a tunnel to host:port through the configured forward proxy.
// socks5 hands the proxy the name (remote resolution: Tor needs it for .onion and
// refuses to resolve names itself); http/https CONNECT to the verified address so
// the pinned IP is what gets dialed. A proxy URL whose host is loopback still
// works from inside a container when the deployment maps it to the gateway.
func dialUpstream(ctx context.Context, up *url.URL, host string, addr netip.Addr, port int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	switch strings.ToLower(up.Scheme) {
	case "socks5":
		// Pass a nil auth when the URL has no credentials: x/net/proxy offers
		// ONLY username/password when an Auth is given, which a proxy that
		// accepts just "no auth" (Tor's default SocksPort) rejects with
		// "invalid username/password".
		var auth *proxy.Auth
		if up.User != nil {
			auth = &proxy.Auth{User: up.User.Username()}
			auth.Password, _ = up.User.Password()
		}
		d, err := proxy.SOCKS5("tcp", up.Host, auth, &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("socks5 upstream dialer has no context support")
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		if parsed := net.ParseIP(host); parsed != nil {
			target = net.JoinHostPort(addr.String(), strconv.Itoa(port))
		}
		return cd.DialContext(dialCtx, "tcp", target)
	case "http", "https":
		addrStr := net.JoinHostPort(addr.String(), strconv.Itoa(port))
		conn, err := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", up.Host)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(up.Scheme, "https") {
			tlsConn := tls.Client(conn, &tls.Config{ServerName: up.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tlsConn.HandshakeContext(dialCtx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			conn = tlsConn
		}
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addrStr}, Host: addrStr, Header: http.Header{}}
		if up.User != nil {
			pw, _ := up.User.Password()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(up.User.Username()+":"+pw)))
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT %s: %s", addrStr, resp.Status)
		}
		if br.Buffered() > 0 {
			// Bytes the proxy sent after the CONNECT reply belong to the tunnel.
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", up.Scheme)
	}
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p.Logger != nil {
		p.Logger.Log(EgressLogEntry{
			TaskID:     p.TaskID,
			Host:       host,
			Port:       port,
			ResolvedIP: ip,
			Protocol:   protocol,
			Decision:   decision,
			Bytes:      n,
		})
	}
}

// CheckURL validates a navigation/fetch URL against the task scope allowlist.
// Only http/https/ws/wss schemes are permitted. Literal IPs must match
// ScopeCIDRs (blocking IMDS, loopback, RFC1918, and arbitrary non-scope IPs).
// Domains must match ScopeDomains and must resolve, and every resolved address
// must be allowed: a lookup error or an empty answer is a denial, and so is a
// name answering a public address next to a private/IMDS/non-public one. CheckURL
// pins nothing, and the connection may be made by someone else (a proxy, the
// browser) that picks any of the answers.
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURL(ctx, rawURL)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("egress denied: empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress denied: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("egress denied: scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("egress denied: URL %q has no host", rawURL)
	}
	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ScopeCIDRs.
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if managementnet.Contains(addr) {
			return errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
		}
		if !p.ipInScopeCIDR(addr) {
			return fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
		}
		return nil
	}
	if r, hit := p.deniedDomain(host); hit {
		return fmt.Errorf("egress denied: domain %q is %s", host, denyReason(r))
	}
	if !p.domainAllowed(host) {
		return fmt.Errorf("egress denied: domain %q is not in task scope%s", host, egressScopeHint)
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return fmt.Errorf("egress denied: dns lookup failed for %q: %v", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("egress denied: dns lookup for %q returned no addresses", host)
	}
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			return errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return fmt.Errorf("egress denied: %q resolves to %s, %s", host, addr, denyReason(r))
		}
		allowedByScope := rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)
		if !allowedByScope && (isDefaultDeniedAddr(rawAddr) || p.inNever(addr)) {
			return fmt.Errorf("egress denied: %q resolved to disallowed/private/non-public address %s", host, addr)
		}
	}
	return nil
}
