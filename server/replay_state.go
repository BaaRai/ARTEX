package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Replay state is deliberately process-local. It contains request templates and
// explicitly selected cookies, never bearer-token groups or inferred credentials.
// Every entry is scoped by task/conversation + actor + session; task deletion,
// cancellation and server shutdown drop the whole owner subtree.
const (
	maxReplayOwners           = 64
	maxReplayActorsPerOwner   = 16
	maxReplaySessionsPerActor = 8
	maxReplaySessions         = 512
	maxReplayCookies          = 4096
	maxReplayCookiesPerState  = 64
	maxReplayTemplates        = 128
	maxReplayTemplatesOwner   = 16
	maxReplayCookieValue      = 4096
	maxReplayInFlight         = 16
)

type replayOwner struct {
	TaskID         int64
	ConversationID string
}

func (o replayOwner) key() string {
	if o.TaskID > 0 {
		return fmt.Sprintf("task:%d", o.TaskID)
	}
	return "conversation:" + o.ConversationID
}

type replayHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type replayRequest struct {
	Method  string
	URL     string
	Headers []replayHeader
	Body    []byte
}

type replayTemplate struct {
	owner   replayOwner
	actor   string
	session string
	request replayRequest
	seq     uint64
}

type replayCookie struct {
	Name    string
	Value   string
	Path    string
	Secure  bool
	Expires time.Time
}

type replayActorState struct {
	cookies map[string]replayCookie // host + NUL + cookie name + NUL + path
}

type replayOwnerState struct {
	actors     map[string]map[string]*replayActorState // actor -> session -> state
	generation uint64
}

type replayRegistry struct {
	mu             sync.Mutex
	owners         map[string]*replayOwnerState
	slots          chan struct{}
	sessions       int
	cookies        int
	templates      map[string]*replayTemplate
	nextTemplate   uint64
	nextGeneration uint64
}

func newReplayRegistry() *replayRegistry {
	return &replayRegistry{
		owners:    map[string]*replayOwnerState{},
		slots:     make(chan struct{}, maxReplayInFlight),
		templates: map[string]*replayTemplate{},
	}
}

func (r *replayRegistry) acquire(ctx context.Context) (func(), error) {
	select {
	case r.slots <- struct{}{}:
		return func() { <-r.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// reserve returns the owner generation that admitted a replay. Completion
// writes must present the same token so a cleanup and new reservation cannot
// accept writes from the older request.
func (r *replayRegistry) reserve(owner replayOwner, actor, session string) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.stateLocked(owner, actor, session, true); err != nil {
		return 0, err
	}
	return r.owners[owner.key()].generation, nil
}

func (r *replayRegistry) stateLocked(owner replayOwner, actor, session string, create bool) (*replayActorState, error) {
	key := owner.key()
	os := r.owners[key]
	if os == nil {
		if !create {
			return nil, nil
		}
		if len(r.owners) >= maxReplayOwners {
			return nil, fmt.Errorf("replay owner capacity reached; clean up completed tasks/conversations")
		}
		r.nextGeneration++
		os = &replayOwnerState{actors: map[string]map[string]*replayActorState{}, generation: r.nextGeneration}
		r.owners[key] = os
	}
	sessions := os.actors[actor]
	if sessions == nil {
		if len(os.actors) >= maxReplayActorsPerOwner {
			return nil, fmt.Errorf("replay actor capacity reached for this task/conversation")
		}
		if !create {
			return nil, nil
		}
		sessions = map[string]*replayActorState{}
		os.actors[actor] = sessions
	}
	st := sessions[session]
	if st == nil {
		if !create {
			return nil, nil
		}
		if len(sessions) >= maxReplaySessionsPerActor || r.sessions >= maxReplaySessions {
			return nil, fmt.Errorf("replay session capacity reached")
		}
		st = &replayActorState{cookies: map[string]replayCookie{}}
		sessions[session] = st
		r.sessions++
	}
	return st, nil
}

func (r *replayRegistry) reservationStateLocked(owner replayOwner, actor, session string, generation uint64) (*replayActorState, error) {
	os := r.owners[owner.key()]
	if os == nil || os.generation != generation {
		return nil, fmt.Errorf("replay reservation was cleaned up or replaced while the request was running")
	}
	st, err := r.stateLocked(owner, actor, session, false)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("replay actor/session state was cleaned up while the request was running")
	}
	return st, nil
}

func cloneReplayRequest(in replayRequest) replayRequest {
	out := in
	out.Headers = append([]replayHeader(nil), in.Headers...)
	out.Body = append([]byte(nil), in.Body...)
	return out
}

// newEphemeralTemplateID reserves a process-local template key that cannot be
// mistaken for a durable traffic exchange.
func (r *replayRegistry) newEphemeralTemplateID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextTemplate++
	return fmt.Sprintf("ephemeral-%d", r.nextTemplate)
}

func (r *replayRegistry) template(owner replayOwner, actor, session, id string) (replayRequest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.templates[id]
	if t == nil || t.owner != owner || t.actor != actor || t.session != session {
		return replayRequest{}, false
	}
	return cloneReplayRequest(t.request), true
}

func (r *replayRegistry) storeTemplate(id string, owner replayOwner, actor, session string, generation uint64, req replayRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.reservationStateLocked(owner, actor, session, generation); err != nil {
		return err
	}
	if _, exists := r.templates[id]; exists {
		return fmt.Errorf("replay exchange ID collision")
	}
	perOwner := 0
	var oldestOwnerID string
	var oldestOwnerSeq uint64
	for oldID, old := range r.templates {
		if old.owner != owner {
			continue
		}
		perOwner++
		if oldestOwnerID == "" || old.seq < oldestOwnerSeq {
			oldestOwnerID, oldestOwnerSeq = oldID, old.seq
		}
	}
	if perOwner >= maxReplayTemplatesOwner {
		delete(r.templates, oldestOwnerID)
	}
	if len(r.templates) >= maxReplayTemplates {
		var oldestID string
		var oldestSeq uint64
		for oldID, old := range r.templates {
			if oldestID == "" || old.seq < oldestSeq {
				oldestID, oldestSeq = oldID, old.seq
			}
		}
		delete(r.templates, oldestID)
	}
	r.nextTemplate++
	r.templates[id] = &replayTemplate{owner: owner, actor: actor, session: session,
		request: cloneReplayRequest(req), seq: r.nextTemplate}
	return nil
}

func cookieHost(u *url.URL) string {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

func replayCookieKey(host, name, path string) string {
	return host + "\x00" + name + "\x00" + path
}

// cookiesFor returns only explicitly selected, unexpired cookies for this exact
// host and request path/scheme under the admitted owner generation. It never
// consults URL userinfo, Authorization or response history to synthesize state.
func (r *replayRegistry) cookiesFor(owner replayOwner, actor, session string, generation uint64, u *url.URL, selected map[string]bool, now time.Time) (map[string]replayCookie, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]replayCookie{}
	st, err := r.reservationStateLocked(owner, actor, session, generation)
	if err != nil {
		return out, err
	}
	if u == nil {
		return out, nil
	}
	host := cookieHost(u)
	for key, c := range st.cookies {
		if !selected[c.Name] || !strings.HasPrefix(key, host+"\x00"+c.Name+"\x00") {
			continue
		}
		if !c.Expires.IsZero() && !now.Before(c.Expires) {
			delete(st.cookies, key)
			r.cookies--
			continue
		}
		if (c.Secure && u.Scheme != "https") || !cookiePathMatch(c.Path, u.Path) {
			continue
		}
		// RFC path specificity chooses at most one value per selected name; this
		// avoids merging same-name cookies from unrelated application paths.
		if current, ok := out[c.Name]; !ok || len(c.Path) > len(current.Path) {
			out[c.Name] = c
		}
	}
	return out, nil
}

// storeCookies consumes only the selected response Cookie objects produced by
// net/http from Set-Cookie. A Domain attribute cannot widen scope: it must name
// the response host exactly, otherwise the cookie is dropped.
func (r *replayRegistry) storeCookies(owner replayOwner, actor, session string, generation uint64, u *url.URL, selected map[string]bool, cookies []*http.Cookie, now time.Time) (stored []string, dropped int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u == nil {
		return nil, len(cookies), nil
	}
	st, err := r.reservationStateLocked(owner, actor, session, generation)
	if err != nil {
		return nil, len(cookies), err
	}
	host := cookieHost(u)
	seen := map[string]bool{}
	for _, c := range cookies {
		if c == nil || !selected[c.Name] {
			continue
		}
		domain := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(c.Domain), "."), ".")
		if len(c.Value) > maxReplayCookieValue || (c.Domain != "" && domain != host) {
			dropped++
			continue
		}
		path := c.Path
		if path == "" || path[0] != '/' {
			path = defaultCookiePath(u.Path)
		}
		key := replayCookieKey(host, c.Name, path)
		remove := c.MaxAge < 0 || (!c.Expires.IsZero() && !now.Before(c.Expires))
		if remove {
			if _, ok := st.cookies[key]; ok {
				delete(st.cookies, key)
				r.cookies--
			}
			if !seen[c.Name] {
				stored = append(stored, c.Name)
				seen[c.Name] = true
			}
			continue
		}
		if _, updating := st.cookies[key]; !updating && (len(st.cookies) >= maxReplayCookiesPerState || r.cookies >= maxReplayCookies) {
			dropped++
			continue
		}
		expires := c.Expires
		if c.MaxAge > 0 {
			expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		if _, updating := st.cookies[key]; !updating {
			r.cookies++
		}
		st.cookies[key] = replayCookie{Name: c.Name, Value: c.Value, Path: path, Secure: c.Secure, Expires: expires}
		if !seen[c.Name] {
			stored = append(stored, c.Name)
			seen[c.Name] = true
		}
	}
	sort.Strings(stored)
	return stored, dropped, nil
}

func defaultCookiePath(p string) string {
	if p == "" || p[0] != '/' {
		return "/"
	}
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func cookiePathMatch(cookiePath, requestPath string) bool {
	if cookiePath == "" || cookiePath == "/" {
		return true
	}
	if requestPath == "" {
		requestPath = "/"
	}
	if requestPath == cookiePath {
		return true
	}
	return strings.HasPrefix(requestPath, cookiePath) && (strings.HasSuffix(cookiePath, "/") || requestPath[len(cookiePath)] == '/')
}

func (r *replayRegistry) dropOwner(owner replayOwner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropOwnerLocked(owner.key())
}

func (r *replayRegistry) dropOwnerLocked(key string) {
	os := r.owners[key]
	if os != nil {
		for _, sessions := range os.actors {
			r.sessions -= len(sessions)
			for _, st := range sessions {
				r.cookies -= len(st.cookies)
			}
		}
	}
	delete(r.owners, key)
	for id, t := range r.templates {
		if t.owner.key() == key {
			delete(r.templates, id)
		}
	}
}

func (r *replayRegistry) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.owners = map[string]*replayOwnerState{}
	r.templates = map[string]*replayTemplate{}
	r.sessions, r.cookies = 0, 0
}
