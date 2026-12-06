package abuse

import (
	"strings"
	"sync"
	"time"
)

// LoginLimiterOptions configure a LoginLimiter. Zero values get defaults.
type LoginLimiterOptions struct {
	// MaxFailures failed logins for one username within Window lock that
	// username for Lockout. Defaults: 5, 15 minutes, 15 minutes.
	MaxFailures int
	Window      time.Duration
	Lockout     time.Duration
	// MaxPerIP login attempts from one client address per minute, whatever
	// the username. Default 20.
	MaxPerIP int
	Now      func() time.Time
}

// LoginLimiter rate-limits login attempts per client address and locks a
// username after repeated failures. It keeps state in memory.
type LoginLimiter struct {
	opts LoginLimiterOptions

	mu       sync.Mutex
	failures map[string][]time.Time // username -> recent failure times
	locked   map[string]time.Time   // username -> locked until
	attempts map[string][]time.Time // ip -> attempt times in the last minute
}

// NewLoginLimiter returns a limiter with defaults applied.
func NewLoginLimiter(opts LoginLimiterOptions) *LoginLimiter {
	if opts.MaxFailures <= 0 {
		opts.MaxFailures = 5
	}
	if opts.Window <= 0 {
		opts.Window = 15 * time.Minute
	}
	if opts.Lockout <= 0 {
		opts.Lockout = 15 * time.Minute
	}
	if opts.MaxPerIP <= 0 {
		opts.MaxPerIP = 20
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &LoginLimiter{
		opts:     opts,
		failures: map[string][]time.Time{},
		locked:   map[string]time.Time{},
		attempts: map[string][]time.Time{},
	}
}

// Decision is the result of Allow.
type Decision int

// Decisions.
const (
	Allowed Decision = iota
	TooManyFromIP
	UsernameLocked
)

func key(username string) string { return strings.ToLower(strings.TrimSpace(username)) }

func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && !ts[i].After(cutoff) {
		i++
	}
	return ts[i:]
}

// Allow records a login attempt from ip for username and says whether it
// may proceed. Call it before checking the password.
func (l *LoginLimiter) Allow(ip, username string) Decision {
	now := l.opts.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	a := append(prune(l.attempts[ip], now.Add(-time.Minute)), now)
	l.attempts[ip] = a
	if len(a) > l.opts.MaxPerIP {
		return TooManyFromIP
	}
	if until, ok := l.locked[key(username)]; ok {
		if now.Before(until) {
			return UsernameLocked
		}
		delete(l.locked, key(username))
	}
	return Allowed
}

// Failure records a failed login for username. It reports whether the
// username is now locked.
func (l *LoginLimiter) Failure(username string) bool {
	now := l.opts.Now()
	k := key(username)
	l.mu.Lock()
	defer l.mu.Unlock()
	f := append(prune(l.failures[k], now.Add(-l.opts.Window)), now)
	if len(f) >= l.opts.MaxFailures {
		l.locked[k] = now.Add(l.opts.Lockout)
		delete(l.failures, k)
		return true
	}
	l.failures[k] = f
	return false
}

// Success clears the failure count for username.
func (l *LoginLimiter) Success(username string) {
	l.mu.Lock()
	delete(l.failures, key(username))
	l.mu.Unlock()
}

// Unlock clears a lockout, for the admin portal.
func (l *LoginLimiter) Unlock(username string) {
	l.mu.Lock()
	delete(l.locked, key(username))
	delete(l.failures, key(username))
	l.mu.Unlock()
}

// Purge drops state older than the longest window, to bound memory.
func (l *LoginLimiter) Purge() {
	now := l.opts.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, a := range l.attempts {
		if a = prune(a, now.Add(-time.Minute)); len(a) == 0 {
			delete(l.attempts, ip)
		} else {
			l.attempts[ip] = a
		}
	}
	for k, f := range l.failures {
		if f = prune(f, now.Add(-l.opts.Window)); len(f) == 0 {
			delete(l.failures, k)
		} else {
			l.failures[k] = f
		}
	}
	for k, until := range l.locked {
		if !now.Before(until) {
			delete(l.locked, k)
		}
	}
}
