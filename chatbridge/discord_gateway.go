package chatbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/notify"
	"github.com/gorilla/websocket"
)

// The Discord gateway is a WebSocket, not an HTTP long poll. One connection
// per configured bot is kept in this package; Poll waits on its event queue.
// The connection identifies with the privileged message-content intent, so
// the operator must enable it in the developer portal for guild messages to
// carry text (DMs are not subject to that intent).
const (
	// GUILDS | GUILD_MESSAGES | DIRECT_MESSAGES | MESSAGE_CONTENT.
	discordGatewayIntents = 1<<0 | 1<<9 | 1<<12 | 1<<15
	// discordEventBuffer bounds the events waiting for the next Poll. Ordinary
	// messages never evict an acknowledged press; presses reserve their slot
	// before Discord is told they were received.
	discordEventBuffer = 500
	// discordFatalRetry is the pause after an authentication or intent error.
	// It is long because re-identifying with a bad token or a disabled intent
	// cannot succeed, and short enough to recover after the portal is fixed.
	discordFatalRetry = 5 * time.Minute
	// discordInteractionAckWindow bounds the immediate interaction ack. Discord
	// invalidates the interaction token if the initial response takes >3s.
	discordInteractionAckWindow = 2 * time.Second
	// discordResumeAttempts bounds consecutive failed connections to the
	// resume Gateway. After it, the session is discarded and the Gateway is
	// discovered again for a fresh Identify.
	discordResumeAttempts = 3
)

var discordGatewayDialer = &websocket.Dialer{
	HandshakeTimeout: 20 * time.Second,
	NetDialContext:   notify.GuardedDialContext,
}

type discordSession struct {
	token  string
	base   string
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{}

	mu       sync.Mutex
	ready    bool
	err      error
	events   []Update
	pending  []Update
	reserved int
	// access is the allowlist snapshot from the latest poll or save. It is
	// used only for queue admission: unallowlisted traffic must not displace
	// commands from chats the operator actually serves.
	access        Access
	accessSet     bool
	accessVersion int64
	lastID        int64
	session       string
	resume        string
	sequence      int64

	// Resume fallback is tracked per connection attempt. A resume URL that
	// cannot be reached must not be retried forever.
	resumeAttempt  bool
	resumeOK       bool
	resumeFailures int
}

func newDiscordSession(token, base string) *discordSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &discordSession{
		token:  token,
		base:   base,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
		wake:   make(chan struct{}, 1),
	}
}

type discordSessionManager struct {
	mu       sync.Mutex
	sessions map[string]*discordSession
	// blocked is set by a disable or teardown. A runner that read the old
	// enabled configuration before the save must not create a fresh Gateway
	// while the bridge is off.
	blocked bool
	// activeKey and activeVersion retain the latest saved or observed
	// connection. A runner that read an older configuration must not reopen
	// its Gateway after a replacement save activated a different one.
	activeKey     string
	activeVersion int64
	// access is the latest allowlist a save applied. New sessions inherit it
	// so a poll that read an older row cannot reopen the old admission window.
	access        Access
	accessSet     bool
	accessVersion int64
}

var discordSessions = &discordSessionManager{sessions: map[string]*discordSession{}}

// ErrDiscordSessionBlocked reports that a saved disable or teardown won the
// race with a poll that had already read the old enabled configuration.
var ErrDiscordSessionBlocked = errors.New("discord gateway is stopped")

// ErrDiscordConnectionSuperseded reports that a save activated a different
// token or API endpoint after the runner read its configuration. The runner
// re-reads the row immediately instead of waiting for the idle timer.
var ErrDiscordConnectionSuperseded = errors.New("discord gateway connection was replaced")

func discordSessionKey(cfg map[string]any) string {
	return cfgString(cfg, "bot_token") + "\x00" + discordBaseURL(cfg)
}

// get returns the gateway session of a configuration, or nil when the
// manager is blocked or the configuration was superseded.
func (m *discordSessionManager) get(cfg map[string]any) *discordSession {
	s, _ := m.lookup(cfg)
	return s
}

// lookup returns the session for cfg, creating it if needed. When ctx carries
// an access snapshot, it is applied before a new gateway starts, so the first
// events cannot arrive while admission is still unset.
func (m *discordSessionManager) lookup(cfg map[string]any, contexts ...context.Context) (*discordSession, error) {
	var ctx context.Context
	if len(contexts) > 0 {
		ctx = contexts[0]
	}
	token := cfgString(cfg, "bot_token")
	base := discordBaseURL(cfg)
	key := discordSessionKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blocked {
		return nil, ErrDiscordSessionBlocked
	}
	if m.activeKey != "" && key != m.activeKey {
		return nil, ErrDiscordConnectionSuperseded
	}
	if s := m.sessions[key]; s != nil {
		select {
		case <-s.done:
			delete(m.sessions, key)
		default:
			if ctx != nil {
				s.applyAccess(ctx)
			}
			return s, nil
		}
	}
	for k, s := range m.sessions {
		s.stop()
		delete(m.sessions, k)
	}
	s := newDiscordSession(token, base)
	if m.accessSet {
		s.access = m.access
		s.accessVersion = m.accessVersion
		s.accessSet = true
	}
	if ctx != nil {
		s.applyAccess(ctx)
	}
	m.sessions[key] = s
	go s.run()
	return s, nil
}

// prepare reconciles the saved connection with the running one. An unchanged
// token and API address keeps the session and its queue; a replacement stops
// the old intake before the caller verifies the new configuration. It never
// clears blocked: a runner may have read the enabled row just before a disable
// save, so only that save's enable counterpart may reopen the manager.
//
// version is the config_version of the row the runner read. A save that already
// activated a newer connection wins over this preparation, and a different
// connection at the same version is refused.
func (m *discordSessionManager) prepare(cfg map[string]any, version int64) {
	key := discordSessionKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blocked {
		return
	}
	if version < m.activeVersion {
		return
	}
	if version == m.activeVersion && m.activeKey != "" && key != m.activeKey {
		return
	}
	m.activeVersion, m.activeKey = version, key
	m.prepareLocked(cfg)
}

// enable is the activation boundary of an enabled save. It reopens the manager
// after a disable and reconciles the saved connection in the same critical
// section, so a stale runner cannot observe the reopened state in between.
func (m *discordSessionManager) enable(cfg map[string]any, version int64) {
	key := discordSessionKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if version < m.activeVersion {
		return
	}
	m.activeVersion, m.activeKey = version, key
	m.blocked = false
	m.prepareLocked(cfg)
}

// disable is the activation boundary of a disabled save. Recording its
// version keeps a runner that read an older enabled row from preparing or
// opening that superseded connection.
func (m *discordSessionManager) disable(cfg map[string]any, version int64) {
	key := discordSessionKey(cfg)
	m.mu.Lock()
	if version < m.activeVersion {
		m.mu.Unlock()
		return
	}
	m.activeVersion, m.activeKey = version, key
	m.blocked = true
	sessions := m.takeAllLocked()
	m.mu.Unlock()
	stopDiscordSessionList(sessions)
}

func (m *discordSessionManager) prepareLocked(cfg map[string]any) {
	key := discordSessionKey(cfg)
	if s := m.sessions[key]; s != nil {
		select {
		case <-s.done:
			delete(m.sessions, key)
		default:
			return
		}
	}
	for k, s := range m.sessions {
		s.stop()
		delete(m.sessions, k)
	}
}

// stopAll blocks new sessions, removes every running one and clears its queued
// work. It is used when the bridge is switched off and on runner teardown, so
// an old gateway cannot keep receiving events.
func (m *discordSessionManager) stopAll() {
	m.mu.Lock()
	m.blocked = true
	sessions := m.takeAllLocked()
	m.mu.Unlock()
	stopDiscordSessionList(sessions)
}

// setAccess updates queue admission on running sessions as soon as an
// allowlist save takes effect. Poll also refreshes this snapshot, but waiting
// for the next poll would leave a window where newly allowed work can be
// displaced by traffic the old snapshot admitted. The version keeps a poll
// that read an older row from restoring that stale snapshot.
func (m *discordSessionManager) setAccess(chats, users []string, versions ...int64) {
	var version int64
	if len(versions) > 0 {
		version = versions[0]
	}
	acc := Access{
		Chats: append([]string(nil), chats...),
		Users: append([]string(nil), users...),
	}
	m.mu.Lock()
	if version > 0 && m.accessSet && m.accessVersion > 0 && version < m.accessVersion {
		m.mu.Unlock()
		return
	}
	m.access, m.accessSet = acc, true
	if version > 0 {
		m.accessVersion = version
	}
	sessions := make([]*discordSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.setAccess(acc, version)
	}
}

// haltAll removes every running session without changing blocked. The runner
// uses it after reading a disabled or unreadable row. That read may be stale
// by the time it runs: an enabled save may have reopened the manager already,
// and blocking here would leave the following enabled poll unable to recover.
func (m *discordSessionManager) haltAll() {
	m.mu.Lock()
	sessions := m.takeAllLocked()
	m.mu.Unlock()
	stopDiscordSessionList(sessions)
}

func (m *discordSessionManager) takeAllLocked() []*discordSession {
	sessions := make([]*discordSession, 0, len(m.sessions))
	for k, s := range m.sessions {
		sessions = append(sessions, s)
		delete(m.sessions, k)
	}
	return sessions
}

func stopDiscordSessionList(sessions []*discordSession) {
	for _, s := range sessions {
		s.stop()
	}
}

// discardPending drops batches that were returned by Poll but not
// acknowledged. Events that arrived after the batch stay queued.
func (m *discordSessionManager) discardPending() {
	m.mu.Lock()
	sessions := make([]*discordSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.mu.Lock()
		s.pending = nil
		s.mu.Unlock()
	}
}

// StopDiscordSessions terminates all Discord gateway intake and blocks new
// sessions until an enabled save. The server calls it on runner teardown.
func StopDiscordSessions() { discordSessions.stopAll() }

// HaltDiscordSessions terminates current Discord gateway intake without
// changing whether the manager is blocked. Runner observations of a disabled
// or unreadable row use it so a stale read cannot undo a concurrent enable.
func HaltDiscordSessions() { discordSessions.haltAll() }

// UpdateDiscordAccess applies a saved allowlist to running gateway sessions
// immediately, so queue admission does not wait for the next poll. The
// optional version is the saved config_version; omit it for an unversioned
// update.
func UpdateDiscordAccess(chats, users []string, version ...int64) {
	var v int64
	if len(version) > 0 {
		v = version[0]
	}
	discordSessions.setAccess(chats, users, v)
}

// PrepareDiscordSession stops a running gateway only when the saved token or
// API address changed. Saving an allowlist or another non-connection setting
// must not drop the events already received by the same gateway. It does not
// reopen a manager blocked by a disable save or teardown, and it refuses a
// configuration older than the one a save already activated.
func PrepareDiscordSession(cfg map[string]any, version int64) {
	discordSessions.prepare(cfg, version)
}

// EnableDiscordSession reopens gateway intake after an enabled save and then
// reconciles the saved connection. The save handler must call it only after the
// enabled row is committed; runner-side preparation must use
// PrepareDiscordSession so it cannot undo a concurrent disable.
func EnableDiscordSession(cfg map[string]any, version int64) {
	discordSessions.enable(cfg, version)
}

// DisableDiscordSession blocks gateway intake after a disabled save and records
// the saved configuration version, so a runner holding an older enabled row
// cannot reopen its connection.
func DisableDiscordSession(cfg map[string]any, version int64) {
	discordSessions.disable(cfg, version)
}

// DiscardPending implements chatbridge.PendingDiscarder.
func (discordTransport) DiscardPending() { discordSessions.discardPending() }

func (s *discordSession) stop() {
	s.mu.Lock()
	s.events = nil
	s.pending = nil
	s.reserved = 0
	s.mu.Unlock()
	s.cancel()
}

func (s *discordSession) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *discordSession) setReady() {
	s.mu.Lock()
	s.ready, s.err = true, nil
	s.mu.Unlock()
	s.signal()
}

func (s *discordSession) setErr(err error) {
	s.mu.Lock()
	s.ready, s.err = false, err
	s.mu.Unlock()
	s.signal()
}

func (s *discordSession) redact(text string) string {
	return redactDiscordSecrets(text, s.token)
}

func (s *discordSession) applyAccess(ctx context.Context) {
	acc, ok := accessFromContext(ctx)
	version := accessVersionFromContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		s.access = Access{}
		s.accessSet = false
		s.accessVersion = 0
		return
	}
	// A poll that read an older row must not restore the allowlist a newer
	// save already replaced. Version 0 is an unversioned context (tests and
	// non-runner callers): it applies, but does not weaken the version guard.
	if version > 0 && s.accessSet && s.accessVersion > 0 && version < s.accessVersion {
		return
	}
	s.access = acc
	s.accessSet = true
	if version > 0 {
		s.accessVersion = version
	}
}

func (s *discordSession) setAccess(acc Access, version int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version > 0 && s.accessSet && s.accessVersion > 0 && version < s.accessVersion {
		return
	}
	s.access = acc
	s.accessSet = true
	if version > 0 {
		s.accessVersion = version
	}
}

// accessRefusalLocked returns the same refusal text as Router.RouteCallback
// for an event the allowlist does not serve. Without an access snapshot every
// event keeps the old admission behavior. The caller holds s.mu.
func (s *discordSession) accessRefusal(u Update) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accessRefusalLocked(u)
}

func (s *discordSession) accessRefusalLocked(u Update) (string, bool) {
	if !s.accessSet {
		return "", false
	}
	return callbackAccessRefusal(s.access, u)
}

// eventAllowedLocked reports whether u belongs to a chat and sender the
// allowlist serves. The caller holds s.mu.
func (s *discordSession) eventAllowedLocked(u Update) bool {
	_, refused := s.accessRefusalLocked(u)
	return !refused
}

// dropOrdinaryLocked makes room for an incoming event. Unallowlisted ordinary
// traffic is dropped first and can never displace allowlisted work. If the
// incoming event is itself unallowlisted, only another unallowlisted ordinary
// event may be dropped; otherwise the new event is refused.
func (s *discordSession) dropOrdinaryLocked(incomingAllowed bool) bool {
	drop := -1
	for i := range s.events {
		if s.events[i].CallbackID == "" && !s.eventAllowedLocked(s.events[i]) {
			drop = i
			break
		}
	}
	if drop < 0 && incomingAllowed {
		for i := range s.events {
			if s.events[i].CallbackID == "" {
				drop = i
				break
			}
		}
	}
	if drop < 0 {
		return false
	}
	copy(s.events[drop:], s.events[drop+1:])
	s.events[len(s.events)-1] = Update{}
	s.events = s.events[:len(s.events)-1]
	return true
}

func (s *discordSession) enqueue(u Update) {
	s.mu.Lock()
	if len(s.events)+s.reserved >= discordEventBuffer && !s.dropOrdinaryLocked(s.eventAllowedLocked(u)) {
		s.mu.Unlock()
		return
	}
	s.events = append(s.events, u)
	s.mu.Unlock()
	s.signal()
}

// reserveCallback checks press access and reserves a queue slot in one
// critical section, before Discord is told that the press was received. It
// returns refusal text when the allowlist rejects the press, or an empty
// string when the queue has no room. Once acknowledged, a press must not be
// evicted by a later event, so the slot is held until the press is enqueued.
func (s *discordSession) reserveCallback(u Update) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if text, refused := s.accessRefusalLocked(u); refused {
		return text, false
	}
	if len(s.events)+s.reserved >= discordEventBuffer && !s.dropOrdinaryLocked(s.eventAllowedLocked(u)) {
		return "", false
	}
	s.reserved++
	return "", true
}

func (s *discordSession) tryReserveCallback(u Update) bool {
	_, ok := s.reserveCallback(u)
	return ok
}

func (s *discordSession) releaseCallback() {
	s.mu.Lock()
	if s.reserved > 0 {
		s.reserved--
	}
	s.mu.Unlock()
}

// enqueueReserved fills a slot held by tryReserveCallback. A stopped session
// clears reservations, so a late acknowledgement cannot add work to it.
func (s *discordSession) enqueueReserved(u Update) {
	s.mu.Lock()
	if s.reserved == 0 {
		s.mu.Unlock()
		return
	}
	s.reserved--
	s.events = append(s.events, u)
	s.mu.Unlock()
	s.signal()
}

// poll waits until the gateway has an event or the window ends. IDs are
// assigned here, above the caller's cursor, so a restarted ARTEX never writes
// a cursor older than the one already stored.
//
// A returned batch stays pending until a later call carries an offset past
// it. If the server fails to commit the cursor, the next Poll returns the
// same batch with the same IDs instead of losing it.
func (s *discordSession) poll(ctx context.Context, offset int64) ([]Update, error) {
	timer := time.NewTimer(discordPollWindow)
	defer timer.Stop()
	wake := s.wake
	for {
		s.mu.Lock()
		if len(s.pending) > 0 {
			drop := 0
			for drop < len(s.pending) && s.pending[drop].ID < offset {
				drop++
			}
			if drop > 0 {
				s.pending = append([]Update(nil), s.pending[drop:]...)
			}
			if len(s.pending) > 0 {
				batch := append([]Update(nil), s.pending...)
				s.mu.Unlock()
				return batch, nil
			}
		}
		if s.err != nil {
			err := s.err
			s.mu.Unlock()
			return nil, err
		}
		if s.ready && len(s.events) > 0 {
			batch := s.events
			s.events = nil
			base := offset
			if now := time.Now().UnixNano(); now > base {
				base = now
			}
			if s.lastID > base {
				base = s.lastID
			}
			for i := range batch {
				base++
				batch[i].ID = base
			}
			s.lastID = base
			s.pending = append([]Update(nil), batch...)
			s.mu.Unlock()
			return batch, nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.ctx.Done():
			return nil, context.Canceled
		case <-wake:
		case <-timer.C:
			// An empty poll means "online" to the runner. While the gateway
			// is still connecting there is no poll to report, so keep
			// waiting; the runner shows "connecting" until the session is
			// ready or an error is set.
			s.mu.Lock()
			ready := s.ready
			s.mu.Unlock()
			if !ready {
				timer.Reset(discordPollWindow)
				continue
			}
			return nil, nil
		}
	}
}

// discordFatalError marks a gateway failure that cannot be fixed by retrying
// the same configuration (bad token, disabled intent).
type discordFatalError struct{ err error }

func (e *discordFatalError) Error() string { return e.err.Error() }
func (e *discordFatalError) Unwrap() error { return e.err }

func (s *discordSession) beginConnect() {
	s.mu.Lock()
	s.resumeAttempt, s.resumeOK = false, false
	s.mu.Unlock()
}

// finishConnect records a failed resume attempt. After a bounded number of
// them the resume session is discarded, so the next attempt discovers a fresh
// Gateway and identifies instead of retrying a dead resume URL forever.
func (s *discordSession) finishConnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resumeOK {
		s.resumeFailures = 0
		return
	}
	if !s.resumeAttempt {
		return
	}
	s.resumeFailures++
	if s.resumeFailures < discordResumeAttempts {
		return
	}
	s.session, s.resume, s.sequence = "", "", 0
	s.resumeFailures = 0
}

func (s *discordSession) run() {
	defer close(s.done)
	backoff := time.Second
	for s.ctx.Err() == nil {
		started := time.Now()
		s.beginConnect()
		err := s.connectAndServe()
		s.finishConnect()
		if s.ctx.Err() != nil {
			return
		}
		wait := backoff
		var fatal *discordFatalError
		if errors.As(err, &fatal) {
			s.setErr(fatal.err)
			wait = discordFatalRetry
		} else {
			s.setErr(err)
			if time.Since(started) > time.Minute {
				backoff = time.Second
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-s.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (s *discordSession) gatewayURL() (string, error) {
	s.mu.Lock()
	session, resume := s.session, s.resume
	s.mu.Unlock()
	if session != "" && resume != "" {
		if gateway, err := normalizeDiscordGatewayURL(resume); err == nil {
			s.mu.Lock()
			s.resumeAttempt = true
			s.mu.Unlock()
			if !discordGatewayDestinationAllowed(s.base, gateway) {
				return "", errors.New("discord gateway: resume destination is not the configured API destination")
			}
			return gateway, nil
		}
	}
	var out struct {
		URL string `json:"url"`
	}
	err := discordAPICall(s.ctx, s.base, s.token, "gateway", "GET", "/gateway/bot", nil, &out)
	if err != nil {
		var auth *discordAuthError
		if errors.As(err, &auth) {
			return "", &discordFatalError{err}
		}
		return "", err
	}
	gateway, err := normalizeDiscordGatewayURL(out.URL)
	if err != nil {
		return "", err
	}
	if !discordGatewayDestinationAllowed(s.base, gateway) {
		return "", errors.New("discord gateway: discovered destination is not the configured API destination")
	}
	return gateway, nil
}

// discordGatewayDestinationAllowed binds a provider-selected Gateway to the
// destination the operator configured. A REST relay may nominate a Gateway
// only on its own host and port; Discord's official API may use Discord's
// gateway hosts. Without this, a provider could point the WebSocket at an
// unrelated host:port that happens to have a management-network exception.
func discordGatewayDestinationAllowed(base, gateway string) bool {
	b, err := url.Parse(base)
	if err != nil {
		return false
	}
	g, err := url.Parse(gateway)
	if err != nil {
		return false
	}
	baseHost := strings.ToLower(b.Hostname())
	gatewayHost := strings.ToLower(g.Hostname())
	if baseHost == "discord.com" || strings.HasSuffix(baseHost, ".discord.com") {
		return (gatewayHost == "discord.gg" || strings.HasSuffix(gatewayHost, ".discord.gg")) &&
			discordURLPort(g) == "443"
	}
	return baseHost == gatewayHost && discordURLPort(b) == discordURLPort(g)
}

func discordURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch u.Scheme {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

func normalizeDiscordGatewayURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New("discord gateway: invalid gateway URL")
	}
	if u.User != nil {
		return "", errors.New("discord gateway: the gateway URL must not carry credentials")
	}
	if u.Scheme != "wss" && u.Scheme != "ws" {
		return "", errors.New("discord gateway: unsupported URL scheme")
	}
	httpScheme := "https"
	if u.Scheme == "ws" {
		httpScheme = "http"
		if !notify.AllowLocalTargets() {
			return "", fmt.Errorf("discord gateway: a ws:// gateway requires %s=1", notify.AllowLocalTargetsEnv)
		}
		if !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("discord gateway: a ws:// gateway must target a loopback test server")
		}
	}
	if err := notify.ValidateEndpointURL(httpScheme + "://" + u.Host); err != nil {
		return "", fmt.Errorf("discord gateway: invalid address: %w", err)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	q := u.Query()
	q.Set("v", "10")
	q.Set("encoding", "json")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type discordGatewayPacket struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d"`
	S  *int64          `json:"s"`
	T  string          `json:"t"`
}

type discordHello struct {
	HeartbeatInterval int `json:"heartbeat_interval"`
}

func (s *discordSession) connectAndServe() error {
	gateway, err := s.gatewayURL()
	if err != nil {
		return err
	}
	ws, resp, err := discordGatewayDialer.DialContext(s.ctx, gateway, nil)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("discord gateway: HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("discord gateway dial: %s", notify.RedactTransportError(err))
	}
	defer ws.Close()
	// Cancelling the session (token change, shutdown) must interrupt the
	// blocking read, not wait for the next heartbeat deadline.
	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-s.ctx.Done():
			_ = ws.Close()
		case <-connDone:
		}
	}()

	var writeMu sync.Mutex
	writeJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteJSON(v)
	}

	_ = ws.SetReadDeadline(time.Now().Add(30 * time.Second))
	var hello discordGatewayPacket
	if err := ws.ReadJSON(&hello); err != nil {
		return fmt.Errorf("discord gateway hello: %s", s.redact(err.Error()))
	}
	if hello.Op != 10 {
		return fmt.Errorf("discord gateway: expected hello (op 10), got op %d", hello.Op)
	}
	var h discordHello
	_ = json.Unmarshal(hello.D, &h)
	interval := time.Duration(h.HeartbeatInterval) * time.Millisecond
	if interval <= 0 {
		interval = 41250 * time.Millisecond
	}
	readWindow := 2*interval + 5*time.Second
	// The hello deadline was short; from here on the connection lives on
	// heartbeats, so allow two full intervals before declaring it dead.
	_ = ws.SetReadDeadline(time.Now().Add(readWindow))

	// Heartbeat ACK tracking: Discord closes a connection whose client does
	// not receive an ACK between two heartbeats, so the client must treat a
	// missing ACK as a dead connection and reconnect.
	var hbMu sync.Mutex
	var lastBeat, lastACK time.Time
	sendHeartbeat := func() error {
		s.mu.Lock()
		seq := s.sequence
		s.mu.Unlock()
		var d any
		if seq > 0 {
			d = seq
		}
		hbMu.Lock()
		lastBeat = time.Now()
		hbMu.Unlock()
		return writeJSON(map[string]any{"op": 1, "d": d})
	}

	stopHeartbeat := make(chan struct{})
	var heartbeat sync.WaitGroup
	heartbeat.Add(1)
	go func() {
		defer heartbeat.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stopHeartbeat:
				return
			case <-s.ctx.Done():
				return
			case <-t.C:
				hbMu.Lock()
				zombie := !lastBeat.IsZero() && lastACK.Before(lastBeat)
				hbMu.Unlock()
				if zombie {
					_ = ws.Close()
					return
				}
				if err := sendHeartbeat(); err != nil {
					_ = ws.Close()
					return
				}
			}
		}
	}()
	defer func() {
		close(stopHeartbeat)
		heartbeat.Wait()
	}()

	s.mu.Lock()
	session, seq := s.session, s.sequence
	s.mu.Unlock()
	if session != "" {
		err = writeJSON(map[string]any{"op": 6, "d": map[string]any{
			"token":      s.token,
			"session_id": session,
			"seq":        seq,
		}})
	} else {
		err = writeJSON(map[string]any{"op": 2, "d": map[string]any{
			"token":   s.token,
			"intents": discordGatewayIntents,
			"properties": map[string]string{
				"os":      "linux",
				"browser": "artex",
				"device":  "artex",
			},
		}})
	}
	if err != nil {
		return fmt.Errorf("discord gateway identify: %w", err)
	}

	for {
		var pkt discordGatewayPacket
		if err := ws.ReadJSON(&pkt); err != nil {
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			var closeErr *websocket.CloseError
			if errors.As(err, &closeErr) {
				reason := s.redact(closeErr.Text)
				switch closeErr.Code {
				case 4004:
					return &discordFatalError{fmt.Errorf("discord gateway: authentication failed (4004 %s)", reason)}
				case 4006, 4007, 4009:
					// The session or its sequence is no longer usable: start
					// over with a fresh identify.
					s.mu.Lock()
					s.session, s.resume, s.sequence = "", "", 0
					s.mu.Unlock()
					return fmt.Errorf("discord gateway: session expired (%d %s)", closeErr.Code, reason)
				case 4010, 4011, 4012:
					return &discordFatalError{fmt.Errorf("discord gateway: invalid shard or API version (%d %s)", closeErr.Code, reason)}
				case 4013, 4014:
					return &discordFatalError{fmt.Errorf("discord gateway: invalid or disallowed intents (%d %s); enable the Message Content intent in the developer portal", closeErr.Code, reason)}
				}
				return fmt.Errorf("discord gateway closed (%d %s)", closeErr.Code, reason)
			}
			return fmt.Errorf("discord gateway read: %s", s.redact(err.Error()))
		}
		_ = ws.SetReadDeadline(time.Now().Add(readWindow))
		switch pkt.Op {
		case 0: // dispatch
			if pkt.S != nil {
				s.mu.Lock()
				s.sequence = *pkt.S
				s.mu.Unlock()
			}
			s.dispatch(pkt.T, pkt.D)
		case 1: // heartbeat requested
			if err := sendHeartbeat(); err != nil {
				return fmt.Errorf("discord gateway heartbeat: %w", err)
			}
		case 7: // reconnect
			return errors.New("discord gateway: reconnect requested")
		case 9: // invalid session
			var resumable bool
			_ = json.Unmarshal(pkt.D, &resumable)
			if !resumable {
				s.mu.Lock()
				s.session, s.resume, s.sequence = "", "", 0
				s.mu.Unlock()
			}
			return errors.New("discord gateway: session is invalid")
		case 11: // heartbeat ACK
			hbMu.Lock()
			lastACK = time.Now()
			hbMu.Unlock()
		}
	}
}

func (s *discordSession) dispatch(event string, raw json.RawMessage) {
	switch event {
	case "READY":
		var ready struct {
			SessionID        string `json:"session_id"`
			ResumeGatewayURL string `json:"resume_gateway_url"`
		}
		if json.Unmarshal(raw, &ready) == nil && ready.SessionID != "" {
			s.mu.Lock()
			s.session, s.resume = ready.SessionID, ready.ResumeGatewayURL
			s.resumeOK, s.resumeFailures = true, 0
			s.mu.Unlock()
			s.setReady()
		}
	case "RESUMED":
		s.mu.Lock()
		s.resumeOK, s.resumeFailures = true, 0
		s.mu.Unlock()
		s.setReady()
	case "MESSAGE_CREATE":
		s.messageCreated(raw)
	case "INTERACTION_CREATE":
		s.interactionCreated(raw)
	}
}

func (s *discordSession) messageCreated(raw json.RawMessage) {
	var m struct {
		ChannelID string       `json:"channel_id"`
		GuildID   string       `json:"guild_id"`
		Author    *discordUser `json:"author"`
		Content   string       `json:"content"`
		Timestamp string       `json:"timestamp"`
		WebhookID string       `json:"webhook_id"`
	}
	if json.Unmarshal(raw, &m) != nil || m.Author == nil || m.ChannelID == "" {
		return
	}
	u := Update{
		ChatID:   m.ChannelID,
		ChatType: "guild",
		UserID:   m.Author.ID,
		UserName: m.Author.Username,
		FromBot:  m.Author.Bot || m.WebhookID != "",
		Text:     m.Content,
	}
	if m.GuildID == "" {
		u.ChatType = ChatTypePrivate
	}
	if ts, err := time.Parse(time.RFC3339, m.Timestamp); err == nil {
		u.Date = ts
	}
	s.enqueue(u)
}

func (s *discordSession) interactionCreated(raw json.RawMessage) {
	var in struct {
		ID            string `json:"id"`
		Token         string `json:"token"`
		ApplicationID string `json:"application_id"`
		Type          int    `json:"type"`
		GuildID       string `json:"guild_id"`
		ChannelID     string `json:"channel_id"`
		Data          struct {
			CustomID string `json:"custom_id"`
		} `json:"data"`
		Message *struct {
			ID        string `json:"id"`
			ChannelID string `json:"channel_id"`
		} `json:"message"`
		Member *struct {
			User discordUser `json:"user"`
		} `json:"member"`
		User *discordUser `json:"user"`
	}
	if json.Unmarshal(raw, &in) != nil || in.Type != 3 { // MESSAGE_COMPONENT
		return
	}
	user := in.User
	if in.Member != nil {
		user = &in.Member.User
	}
	if user == nil || in.ID == "" || in.Token == "" {
		return
	}
	chatID := in.ChannelID
	messageID := ""
	if in.Message != nil {
		if chatID == "" {
			chatID = in.Message.ChannelID
		}
		messageID = in.Message.ID
	}
	if chatID == "" {
		return
	}
	u := Update{
		ChatID:       chatID,
		ChatType:     "guild",
		UserID:       user.ID,
		UserName:     user.Username,
		FromBot:      user.Bot,
		CallbackID:   in.ID + "|" + in.Token,
		CallbackData: in.Data.CustomID,
		MessageID:    messageID,
	}
	if in.GuildID == "" {
		u.ChatType = ChatTypePrivate
	}
	if discordSnowflakeRe.MatchString(in.ApplicationID) {
		go s.acknowledgeAndEnqueue(u, in.ID, in.Token, in.ApplicationID)
		return
	}
	// Without an application id the press cannot be acknowledged from the
	// gateway reader. It is not acked here, so ordinary queue eviction rules
	// apply and the runner can still answer it normally.
	s.enqueue(u)
}

// acknowledgeAndEnqueue answers the interaction inside Discord's three-second
// window, then makes the press available to the server. The eventual decision
// notice is sent later through the interaction follow-up webhook.
func (s *discordSession) acknowledgeAndEnqueue(u Update, id, token, appID string) {
	if text, ok := s.reserveCallback(u); !ok {
		// Answer the press, but do not reserve capacity for a decision the
		// router would refuse, or when the queue has no safe slot for it.
		if text == "" {
			text = "ARTEX is busy processing other button presses. Try again in a moment."
		}
		s.rejectInteraction(id, token, text)
		return
	}
	if s.acknowledgeInteraction(id, token) {
		u.CallbackID = id + "|" + token + "|" + appID + "|" + discordDeferredMarker
	}
	if s.ctx.Err() != nil {
		s.releaseCallback()
		return
	}
	s.enqueueReserved(u)
}

func (s *discordSession) acknowledgeInteraction(id, token string) bool {
	ctx, cancel := context.WithTimeout(s.ctx, discordInteractionAckWindow)
	defer cancel()
	body := map[string]any{"type": discordInteractionUpdate}
	path := "/interactions/" + id + "/" + url.PathEscape(token) + "/callback"
	return discordInteractionAPICall(ctx, s.base, s.token, token, "acknowledgeInteraction", http.MethodPost, path, body, nil) == nil
}

func (s *discordSession) rejectInteraction(id, token, text string) {
	ctx, cancel := context.WithTimeout(s.ctx, discordInteractionAckWindow)
	defer cancel()
	body := map[string]any{
		"type": discordInteractionReply,
		"data": map[string]any{
			"content":          text,
			"flags":            discordEphemeralFlag,
			"allowed_mentions": map[string]any{"parse": []string{}},
		},
	}
	path := "/interactions/" + id + "/" + url.PathEscape(token) + "/callback"
	_ = discordInteractionAPICall(ctx, s.base, s.token, token, "rejectInteraction", http.MethodPost, path, body, nil)
}
