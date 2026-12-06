package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/cookiejar"
	"sort"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
)

// CookieName is the browser cookie that carries the session id. It is
// scoped to the proxy domain so proxied hosts receive it.
const CookieName = "kp_session"

// Session is one logged-in user's session. Fields other than LastSeen are
// fixed at creation.
type Session struct {
	ID        string
	User      auth.User
	CreatedAt time.Time
	// CSRFToken protects forms posted within the session (logout, admin).
	CSRFToken string
	// Jar holds publisher cookies for this session on the server. They are
	// never sent to the browser.
	Jar http.CookieJar
	// RemoteAddr is the client address at login, for the admin view.
	RemoteAddr string

	mu       sync.Mutex
	lastSeen time.Time
}

// LastSeen returns the time the session was last used.
func (s *Session) LastSeen() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeen
}

// Options configure a Manager.
type Options struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	// Now is used in tests; nil means time.Now.
	Now func() time.Time
}

// Manager keeps sessions in memory.
type Manager struct {
	opts     Options
	mu       sync.RWMutex
	sessions map[string]*Session
}

// NewManager returns an empty session manager.
func NewManager(opts Options) *Manager {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Manager{opts: opts, sessions: make(map[string]*Session)}
}

// NewToken returns 32 random bytes, base64url encoded.
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("session: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Create starts a new session for u. A new random id is always issued, so
// an id an attacker planted before login is never reused (session
// fixation).
func (m *Manager) Create(u auth.User, remoteAddr string) *Session {
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		panic("session: cookiejar: " + err.Error())
	}
	now := m.opts.Now()
	s := &Session{
		ID:         NewToken(),
		User:       u,
		CreatedAt:  now,
		CSRFToken:  NewToken(),
		Jar:        jar,
		RemoteAddr: remoteAddr,
		lastSeen:   now,
	}
	m.mu.Lock()
	m.sessions[s.ID] = s
	m.mu.Unlock()
	return s
}

// Get returns a live session and marks it as used. Expired sessions are
// removed and reported as missing.
func (m *Manager) Get(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	m.mu.RLock()
	s, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	now := m.opts.Now()
	if m.expired(s, now) {
		m.Destroy(id)
		return nil, false
	}
	s.mu.Lock()
	s.lastSeen = now
	s.mu.Unlock()
	return s, true
}

func (m *Manager) expired(s *Session, now time.Time) bool {
	if now.Sub(s.CreatedAt) >= m.opts.AbsoluteTimeout {
		return true
	}
	return now.Sub(s.LastSeen()) >= m.opts.IdleTimeout
}

// Destroy ends one session.
func (m *Manager) Destroy(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

// DestroyUser ends every session of a user, for example when they are
// blocked. It returns how many sessions ended.
func (m *Manager) DestroyUser(userID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.sessions {
		if s.User.ID == userID {
			delete(m.sessions, id)
			n++
		}
	}
	return n
}

// List returns the live sessions, newest first.
func (m *Manager) List() []*Session {
	now := m.opts.Now()
	m.mu.RLock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if !m.expired(s, now) {
			out = append(out, s)
		}
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Purge removes expired sessions and returns how many it removed.
func (m *Manager) Purge() int {
	now := m.opts.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.sessions {
		if m.expired(s, now) {
			delete(m.sessions, id)
			n++
		}
	}
	return n
}

// Run purges expired sessions every interval until ctx ends.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Purge()
		}
	}
}
