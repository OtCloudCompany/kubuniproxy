package abuse

import (
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

func newLimiter() (*LoginLimiter, *fakeClock) {
	c := &fakeClock{t: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)}
	return NewLoginLimiter(LoginLimiterOptions{Now: c.Now}), c
}

func TestLockoutAfterFailures(t *testing.T) {
	l, c := newLimiter()
	for i := 1; i <= 5; i++ {
		if d := l.Allow("192.0.2.1", "Alice"); d != Allowed {
			t.Fatalf("attempt %d: %v, want Allowed", i, d)
		}
		locked := l.Failure("alice")
		if locked != (i == 5) {
			t.Fatalf("attempt %d: locked = %v", i, locked)
		}
	}
	if d := l.Allow("198.51.100.7", "ALICE"); d != UsernameLocked {
		t.Fatalf("after 5 failures: %v, want UsernameLocked (any IP, any case)", d)
	}
	c.t = c.t.Add(15 * time.Minute)
	if d := l.Allow("192.0.2.1", "alice"); d != Allowed {
		t.Fatalf("after lockout: %v, want Allowed", d)
	}
}

func TestFailuresOutsideWindowDoNotCount(t *testing.T) {
	l, c := newLimiter()
	for i := 0; i < 4; i++ {
		l.Failure("bob")
	}
	c.t = c.t.Add(16 * time.Minute)
	if l.Failure("bob") {
		t.Fatal("old failures counted towards lockout")
	}
}

func TestSuccessResetsFailures(t *testing.T) {
	l, _ := newLimiter()
	for i := 0; i < 4; i++ {
		l.Failure("carol")
	}
	l.Success("carol")
	if l.Failure("carol") {
		t.Fatal("failures survived a successful login")
	}
}

func TestPerIPLimit(t *testing.T) {
	l, c := newLimiter()
	for i := 0; i < 20; i++ {
		if d := l.Allow("192.0.2.9", "user"); d != Allowed {
			t.Fatalf("attempt %d: %v", i, d)
		}
	}
	if d := l.Allow("192.0.2.9", "other"); d != TooManyFromIP {
		t.Fatalf("21st attempt: %v, want TooManyFromIP", d)
	}
	if d := l.Allow("192.0.2.10", "user"); d != Allowed {
		t.Fatalf("other IP: %v, want Allowed", d)
	}
	c.t = c.t.Add(61 * time.Second)
	if d := l.Allow("192.0.2.9", "user"); d != Allowed {
		t.Fatalf("after a minute: %v, want Allowed", d)
	}
}

func TestUnlockAndPurge(t *testing.T) {
	l, c := newLimiter()
	for i := 0; i < 5; i++ {
		l.Failure("dave")
	}
	l.Unlock("dave")
	if d := l.Allow("192.0.2.1", "dave"); d != Allowed {
		t.Fatalf("after Unlock: %v", d)
	}
	c.t = c.t.Add(time.Hour)
	l.Purge()
	if len(l.attempts)+len(l.failures)+len(l.locked) != 0 {
		t.Fatal("Purge left stale state")
	}
}
