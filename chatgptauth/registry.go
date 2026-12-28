package chatgptauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"sync"

	"github.com/Autumn-27/artex/db"
)

var validConnectionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidConnectionID reports whether id is a connection id Manager/Registry
// would accept (or "", meaning "default"). Callers that persist an explicit
// id outside this package — a profile's chatgpt_connection_id, say — should
// check it before saving: an id Registry.Manager would reject leaves that
// profile permanently unable to connect or activate until corrected by hand.
func ValidConnectionID(id string) bool {
	return id == "" || validConnectionID.MatchString(id)
}

// Registry holds one Manager per named ChatGPT connection, so independent
// ChatGPT Subscription profiles each keep their own Sign-in-with-ChatGPT OAuth
// session (own dynamic client registration, own workspace) instead of sharing
// one global connection and its workspace restriction. Every connection's
// OAuth state lives in Postgres (db.ChatGPTConnection), not on local disk, so
// every artex/artex-worker replica shares the same session.
//
// "" and "default" both mean the one connection that existed before
// per-profile ids did; it keeps using the same "default" row, so upgrading
// never signs an existing install out.
type Registry struct {
	store     *db.DB
	callback  string
	legacyDir string // where "default"'s pre-migration chatgpt-auth.json may still be; "" once migrated

	mu       sync.Mutex
	managers map[string]*Manager
}

// NewRegistry checks the same preconditions as New (a loopback callback URL
// registered for this installation, a usable database) without loading any
// connection's row yet — those load lazily, one per id. legacyDir is the key
// directory a pre-migration (file-backed, single-account) install used; pass
// "" for a fresh install with nothing to migrate.
func NewRegistry(store *db.DB, callbackURL, legacyDir string) (*Registry, error) {
	if callbackURL != "http://127.0.0.1:8787/auth/callback" {
		return nil, errors.New("invalid chatgpt callback URL")
	}
	if store == nil {
		return nil, errors.New("database required")
	}
	return &Registry{store: store, callback: callbackURL, legacyDir: legacyDir, managers: map[string]*Manager{}}, nil
}

// NewConnectionID returns a short random id for a new ChatGPT connection slot.
func NewConnectionID() (string, error) {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cgpt_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// Manager returns the Manager for a connection id, creating it (and its
// database row) on first use. "" behaves like "default".
func (r *Registry) Manager(id string) (*Manager, error) {
	if id == "" {
		id = "default"
	}
	if !validConnectionID.MatchString(id) {
		return nil, errors.New("invalid chatgpt connection id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.managers[id]; ok {
		return m, nil
	}
	legacyDir := ""
	if id == "default" {
		legacyDir = r.legacyDir
	}
	m, err := newManager(r.store, r.callback, id, legacyDir)
	if err != nil {
		return nil, err
	}
	r.managers[id] = m
	return m, nil
}

func (r *Registry) Start(ctx context.Context, id string) (string, error) {
	m, err := r.Manager(id)
	if err != nil {
		return "", err
	}
	return m.Start(ctx)
}

func (r *Registry) Status(id string) Status {
	m, err := r.Manager(id)
	if err != nil {
		return Status{}
	}
	return m.Status()
}

func (r *Registry) Models(ctx context.Context, id string) ([]Model, error) {
	m, err := r.Manager(id)
	if err != nil {
		return nil, err
	}
	return m.Models(ctx)
}

func (r *Registry) Disconnect(ctx context.Context, id string) error {
	m, err := r.Manager(id)
	if err != nil {
		return err
	}
	return m.Disconnect(ctx)
}

// Callback dispatches an OAuth callback to whichever connection's pending
// authorization request matches the returned state. Every connection shares
// one fixed loopback redirect_uri, so the callback itself carries no
// connection id — only the earlier Start call's state does. The pending
// request itself stays in-memory on the Manager that started it: the
// loopback sign-in round-trip happens against this one running process.
func (r *Registry) Callback(ctx context.Context, values url.Values) error {
	state := values.Get("state")
	if state == "" {
		return ErrInvalidCallback
	}
	r.mu.Lock()
	var target *Manager
	for _, m := range r.managers {
		m.mu.Lock()
		match := m.waiting != nil && m.waiting.state == state
		m.mu.Unlock()
		if match {
			target = m
			break
		}
	}
	r.mu.Unlock()
	if target == nil {
		return ErrInvalidCallback
	}
	return target.Callback(ctx, values)
}
