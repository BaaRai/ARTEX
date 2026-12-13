// Manager proxy surface (the browser-MCP proxy sync, the global proxy load/set,
// the proxy pool activation and the proxy address/cert/token accessors). Extracted
// verbatim from server/manager.go during the onda 9 god-file split. Byte-exact move.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
// It saves the row's configuration only: a running browser takes it when it
// is restarted. synced is false when there is no browser MCP row to update;
// err is the error it logged.
func (m *Manager) syncBrowserMCPProxy() (synced bool, err error) {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read MCP list: %v", err)
		return false, err
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return false, nil // user removed/renamed it — leave it alone
	}

	// "" when capture is off and no global proxy is set. The global proxy can
	// carry user:password; the row is listed by GET /api/mcp and the address is
	// logged below, so the credentials are left out of both.
	proxy := proxyWithoutCredentials(m.ProxyAddr())
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return false, err
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP now has the capture proxy %s attached (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture proxy configuration removed")
	}
	return true, nil
}

// proxyWithoutCredentials returns a proxy URL without its user:password, for
// log lines and stored rows. An address that does not parse is returned as "":
// its credentials cannot be told apart from the rest.
func proxyWithoutCredentials(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	u.User = nil
	return u.String()
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		// JSON null unmarshals into a nil map. Callers write env["k"]=v.
		return map[string]string{}
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// toolUsesProxy reports whether a custom tool's own configuration sends its
// traffic through a proxy. That call cannot enforce an approved IP, so the
// target gate treats its pins as name-only. A recording-proxy tool is also
// covered by ProxyAddr() when capture is on; the per-tool check covers a
// tool-specific proxy while capture is off.
func (m *Manager) toolUsesProxy(key string) bool {
	if m.pg == nil {
		return false
	}
	t, err := m.pg.GetTool(key)
	if err != nil {
		// A failed read cannot prove the call is direct; treat it as proxied.
		return true
	}
	if t == nil || t.Kind != "http" {
		return false
	}
	var spec struct {
		Proxy             string `json:"proxy"`
		UseRecordingProxy bool   `json:"use_recording_proxy"`
	}
	if json.Unmarshal(t.Exec, &spec) != nil {
		return false
	}
	if strings.TrimSpace(spec.Proxy) != "" {
		return true
	}
	return spec.UseRecordingProxy && m.ProxyAddr() != ""
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// ProxyCaptureToken is the recording proxy's capture token while traffic
// capture is on, "" while it is off: the secret a sandbox egress proxy
// presents to open the capture chain (traffic.CaptureMarkerUser).
func (m *Manager) ProxyCaptureToken() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CaptureToken()
}

// globalProxyReader is the slice of *db.DB needed to load global_proxy at
// manager startup, kept small so load failures are unit-testable without Postgres.
type globalProxyReader interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// loadGlobalProxy reads settingGlobalProxy from g and updates m.globalProxy.
// An absent setting clears m.globalProxy to direct egress; a read error leaves
// m.globalProxy untouched and fails closed so startup never falls back to direct.
func (m *Manager) loadGlobalProxy(g globalProxyReader) error {
	if g == nil {
		return fmt.Errorf("read %s: nil settings store", settingGlobalProxy)
	}
	v, ok, err := g.GetSetting(settingGlobalProxy)
	if err != nil {
		return fmt.Errorf("read %s: %w", settingGlobalProxy, err)
	}
	m.mu.Lock()
	if ok {
		m.globalProxy = strings.TrimSpace(v)
	} else {
		m.globalProxy = ""
	}
	m.mu.Unlock()
	return nil
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy validates, persists and applies a global egress proxy set by
// hand (http/https/socks5, optional user:pass; empty = direct). Persisting it
// deactivates the proxy pool in the same transaction: a value typed in is
// never attributed to a pool entry. It updates the MITM's upstream
// immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	if err := m.pg.SetManualGlobalProxy(raw); err != nil {
		return err
	}
	if st := m.applyGlobalProxy(raw); st.Recorder == applyFailed {
		return errors.New("the global proxy was saved but the recording proxy did not take it")
	}
	return nil
}

// Apply outcomes of one step of a global proxy change.
const (
	applyOK      = "ok"
	applyFailed  = "failed"
	applySkipped = "skipped" // the step does not apply (capture off, no LLM configured)
)

// globalProxyApply reports how a saved global proxy was applied. Saving comes
// first and is all or nothing; each step after it is best effort.
type globalProxyApply struct {
	Saved       bool   `json:"saved"`
	Recorder    string `json:"recorder"`     // the recording proxy's upstream
	BrowserSync string `json:"browser_sync"` // the browser MCP row's --proxy-server; a running browser takes it on restart
	Agents      string `json:"agents"`       // the agent rebuild Settings runs, for capture-off Bash and WebFetch (set by the server)
}

// applyGlobalProxy applies a global proxy that is already saved: in memory,
// then the recorder's upstream (an in-memory swap: existing upstream
// connections and tunnels keep their proxy, new ones take this one), then
// the browser MCP. The caller holds globalProxyMu.
func (m *Manager) applyGlobalProxy(raw string) globalProxyApply {
	st := globalProxyApply{Saved: true, Recorder: applySkipped, BrowserSync: applyOK, Agents: applySkipped}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		st.Recorder = applyOK
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			st.Recorder = applyFailed
		}
	}
	switch synced, err := m.syncBrowserMCPProxy(); {
	case err != nil:
		st.BrowserSync = applyFailed
	case !synced:
		st.BrowserSync = applySkipped
	}
	return st
}

// ActivateProxyPoolEntry makes a pool entry the global proxy: inside one
// transaction the store validates the row it commits, marks it active and
// saves its address as the global proxy; then it is applied. Callers rebuild
// agents afterwards, as for SetGlobalProxy.
func (m *Manager) ActivateProxyPoolEntry(id int64) (pgdb.ProxyPoolEntry, globalProxyApply, error) {
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	e, err := m.pg.ActivateProxyPoolEntry(id, func(addr string) error {
		if _, err := traffic.ValidateProxyURL(addr); err != nil {
			return fmt.Errorf("%w: the stored address is not a valid proxy", pgdb.ErrProxyPoolInvalid)
		}
		return nil
	})
	if err != nil {
		return e, globalProxyApply{}, err
	}
	return e, m.applyGlobalProxy(e.Address), nil
}

// UpdateProxyPoolEntry edits a pool entry. When the edit moves the active
// entry to a new address, the store saved it as the global proxy too, and it
// is applied here; apply is nil otherwise.
func (m *Manager) UpdateProxyPoolEntry(id int64, edit pgdb.ProxyPoolEdit) (pgdb.ProxyPoolEntry, *globalProxyApply, error) {
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	e, err := m.pg.UpdateProxyPoolEntry(id, edit)
	if err != nil || !e.Active || e.Address == m.GlobalProxy() {
		return e, nil, err
	}
	st := m.applyGlobalProxy(e.Address)
	return e, &st, nil
}
