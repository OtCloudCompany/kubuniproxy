package auth

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Roles a user can hold. Admin roles are used by the admin portal.
const (
	RoleUser         = "user"
	RoleSuperAdmin   = "super_admin"
	RoleLibraryAdmin = "library_admin"
	RoleStatsViewer  = "stats_viewer"
)

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool {
	switch r {
	case RoleUser, RoleSuperAdmin, RoleLibraryAdmin, RoleStatsViewer:
		return true
	}
	return false
}

// Errors returned by backends. Login pages must show the same message for
// ErrInvalidCredentials whatever the cause, so attackers cannot tell
// whether a username exists.
var (
	ErrInvalidCredentials = errors.New("auth: invalid username or password")
	ErrDisabled           = errors.New("auth: account disabled")
)

// User is an authenticated user, as returned by any backend.
type User struct {
	ID          string // stable identifier, prefixed with the backend name
	Username    string
	DisplayName string
	Role        string
	// Groups are used for resource authorisation (Phase 1).
	Groups []string
	// Attributes carry backend-specific data such as a Koha patron category.
	Attributes map[string]string
}

// IsAdmin reports whether the user may use the admin portal.
func (u User) IsAdmin() bool {
	return u.Role == RoleSuperAdmin || u.Role == RoleLibraryAdmin || u.Role == RoleStatsViewer
}

// Credentials are what a user typed on the login page.
type Credentials struct {
	Username string
	Password string
}

// Backend authenticates credentials. Local accounts, Koha, LDAP, OIDC and
// SAML all implement it.
type Backend interface {
	Name() string
	Authenticate(ctx context.Context, c Credentials) (User, error)
}

// LocalUser is a local account as stored in the database.
type LocalUser struct {
	ID           int64
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	Role         string
	Disabled     bool
	CreatedAt    time.Time
	LastLoginAt  *time.Time
}

// LocalUserStore is the storage the local backend needs.
type LocalUserStore interface {
	UserByUsername(ctx context.Context, username string) (LocalUser, error)
	RecordLogin(ctx context.Context, id int64, at time.Time) error
}

// ErrUserNotFound is returned by stores when a username does not exist.
var ErrUserNotFound = errors.New("auth: user not found")

// Local authenticates accounts stored in KubuniProxy's own database.
type Local struct {
	Store LocalUserStore
	Now   func() time.Time
}

// Name implements Backend.
func (l *Local) Name() string { return "local" }

// Authenticate implements Backend.
func (l *Local) Authenticate(ctx context.Context, c Credentials) (User, error) {
	username := strings.TrimSpace(c.Username)
	u, err := l.Store.UserByUsername(ctx, username)
	if errors.Is(err, ErrUserNotFound) {
		_, _ = VerifyPassword(dummyHash, c.Password) // equalise timing
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, err
	}
	hash := u.PasswordHash
	if hash == "" {
		hash = dummyHash // account without a password cannot log in
	}
	ok, err := VerifyPassword(hash, c.Password)
	if err != nil || !ok || u.PasswordHash == "" {
		return User{}, ErrInvalidCredentials
	}
	if u.Disabled {
		return User{}, ErrDisabled
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	if err := l.Store.RecordLogin(ctx, u.ID, now()); err != nil {
		return User{}, err
	}
	return User{
		ID:          "local:" + u.Username,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Role:        u.Role,
	}, nil
}
