package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash = %q", h)
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("two hashes of the same password are equal (salt not random)")
	}
	for pw, want := range map[string]bool{
		"correct horse battery":  true,
		"correct horse battery ": false,
		"":                       false,
	} {
		ok, err := VerifyPassword(h, pw)
		if err != nil || ok != want {
			t.Errorf("VerifyPassword(%q) = %v, %v; want %v", pw, ok, err, want)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if _, err := HashPassword("short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("short password: %v", err)
	}
	if _, err := HashPassword(strings.Repeat("x", 2000)); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("long password: %v", err)
	}
	if _, err := HashPassword("ñandú-ñandú-ñ"); err != nil { // 13 characters, more bytes
		t.Fatalf("unicode password: %v", err)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	for _, h := range []string{
		"", "plain", "$argon2i$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=18$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=99999999,t=2,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=19456,t=2,p=1$!!!$aGFzaA",
	} {
		if _, err := VerifyPassword(h, "whatever-password"); err == nil {
			t.Errorf("VerifyPassword accepted malformed hash %q", h)
		}
	}
}

type memStore struct {
	users  map[string]LocalUser
	logins int
}

func (m *memStore) UserByUsername(_ context.Context, name string) (LocalUser, error) {
	u, ok := m.users[strings.ToLower(name)]
	if !ok {
		return LocalUser{}, ErrUserNotFound
	}
	return u, nil
}

func (m *memStore) RecordLogin(context.Context, int64, time.Time) error {
	m.logins++
	return nil
}

func TestLocalBackend(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	store := &memStore{users: map[string]LocalUser{
		"admin":    {ID: 1, Username: "admin", PasswordHash: hash, Role: RoleSuperAdmin},
		"gone":     {ID: 2, Username: "gone", PasswordHash: hash, Role: RoleUser, Disabled: true},
		"nopasswd": {ID: 3, Username: "nopasswd", Role: RoleUser},
	}}
	b := &Local{Store: store}
	ctx := context.Background()

	u, err := b.Authenticate(ctx, Credentials{Username: " Admin ", Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if u.ID != "local:admin" || !u.IsAdmin() || store.logins != 1 {
		t.Fatalf("user = %+v, logins %d", u, store.logins)
	}

	tests := []struct {
		user, pass string
		want       error
	}{
		{"admin", "wrong password!", ErrInvalidCredentials},
		{"missing", "correct horse battery", ErrInvalidCredentials},
		{"nopasswd", "", ErrInvalidCredentials},
		{"gone", "wrong password!", ErrInvalidCredentials}, // no hint that it exists
		{"gone", "correct horse battery", ErrDisabled},
	}
	for _, tt := range tests {
		if _, err := b.Authenticate(ctx, Credentials{Username: tt.user, Password: tt.pass}); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", tt.user, err, tt.want)
		}
	}
}

func TestValidRole(t *testing.T) {
	if !ValidRole(RoleLibraryAdmin) || ValidRole("root") {
		t.Fatal("ValidRole wrong")
	}
}
