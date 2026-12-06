package session

import (
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newManager() (*Manager, *clock) {
	c := &clock{t: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)}
	return NewManager(Options{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 2 * time.Hour, Now: c.Now}), c
}

var alice = auth.User{ID: "local:alice", Username: "alice"}

func TestCreateGetDestroy(t *testing.T) {
	m, _ := newManager()
	s := m.Create(alice, "192.0.2.1")
	if len(s.ID) < 40 || s.CSRFToken == "" || s.CSRFToken == s.ID {
		t.Fatalf("weak session tokens: id %q csrf %q", s.ID, s.CSRFToken)
	}
	if s2 := m.Create(alice, "192.0.2.1"); s2.ID == s.ID {
		t.Fatal("two sessions share an id")
	}
	got, ok := m.Get(s.ID)
	if !ok || got != s {
		t.Fatal("Get did not return the session")
	}
	m.Destroy(s.ID)
	if _, ok := m.Get(s.ID); ok {
		t.Fatal("session still present after Destroy")
	}
	if _, ok := m.Get(""); ok {
		t.Fatal("empty id matched a session")
	}
}

func TestIdleTimeout(t *testing.T) {
	m, c := newManager()
	s := m.Create(alice, "")
	c.Add(29 * time.Minute)
	if _, ok := m.Get(s.ID); !ok {
		t.Fatal("session expired before idle timeout")
	}
	c.Add(29 * time.Minute) // activity above reset the idle clock
	if _, ok := m.Get(s.ID); !ok {
		t.Fatal("activity did not extend the session")
	}
	c.Add(30 * time.Minute)
	if _, ok := m.Get(s.ID); ok {
		t.Fatal("session survived the idle timeout")
	}
}

func TestAbsoluteTimeout(t *testing.T) {
	m, c := newManager()
	s := m.Create(alice, "")
	for i := 0; i < 7; i++ { // active every 20 minutes for 2h20m
		c.Add(20 * time.Minute)
		_, ok := m.Get(s.ID)
		if i < 5 && !ok {
			t.Fatalf("session ended early at step %d", i)
		}
		if i == 6 && ok {
			t.Fatal("session survived the absolute timeout")
		}
	}
}

func TestDestroyUserAndList(t *testing.T) {
	m, c := newManager()
	m.Create(alice, "")
	c.Add(time.Minute)
	m.Create(alice, "")
	c.Add(time.Minute)
	bob := m.Create(auth.User{ID: "local:bob"}, "")

	list := m.List()
	if len(list) != 3 || list[0] != bob {
		t.Fatalf("List = %d sessions, newest first want bob", len(list))
	}
	if n := m.DestroyUser("local:alice"); n != 2 {
		t.Fatalf("DestroyUser ended %d sessions, want 2", n)
	}
	if len(m.List()) != 1 {
		t.Fatal("alice's sessions remain")
	}
}

func TestPurge(t *testing.T) {
	m, c := newManager()
	m.Create(alice, "")
	c.Add(time.Hour)
	if n := m.Purge(); n != 1 {
		t.Fatalf("Purge removed %d, want 1", n)
	}
}

func TestCookieJarIsPerSession(t *testing.T) {
	m, _ := newManager()
	a := m.Create(alice, "")
	b := m.Create(auth.User{ID: "local:bob"}, "")
	u, _ := url.Parse("https://www.jstor.org/")
	a.Jar.SetCookies(u, []*http.Cookie{{Name: "JSESSIONID", Value: "alice-secret"}})
	if got := b.Jar.Cookies(u); len(got) != 0 {
		t.Fatalf("bob's jar sees %v", got)
	}
	if got := a.Jar.Cookies(u); len(got) != 1 || got[0].Value != "alice-secret" {
		t.Fatalf("alice's jar = %v", got)
	}
}
