package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
)

const timeFormat = "2006-01-02T15:04:05.000Z"

// Users stores local accounts. It implements auth.LocalUserStore.
type Users struct{ db *DB }

var _ auth.LocalUserStore = Users{}

// Users returns the local account store.
func (d *DB) Users() Users { return Users{db: d} }

// ErrUserExists is returned when creating a username that is taken.
var ErrUserExists = errors.New("store: username already exists")

// Create adds a local account and returns its id.
func (s Users) Create(ctx context.Context, u auth.LocalUser) (int64, error) {
	if !auth.ValidRole(u.Role) {
		return 0, fmt.Errorf("store: invalid role %q", u.Role)
	}
	res, err := s.db.sql.ExecContext(ctx,
		`INSERT INTO users (username, display_name, email, password_hash, role, disabled)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Role, u.Disabled)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return 0, ErrUserExists
		}
		return 0, fmt.Errorf("store: create user: %w", err)
	}
	return res.LastInsertId()
}

const userColumns = `id, username, display_name, email, password_hash, role, disabled, created_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (auth.LocalUser, error) {
	var u auth.LocalUser
	var created string
	var last sql.NullString
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash,
		&u.Role, &u.Disabled, &created, &last); err != nil {
		return auth.LocalUser{}, err
	}
	u.CreatedAt, _ = time.Parse(timeFormat, created)
	if last.Valid {
		if t, err := time.Parse(timeFormat, last.String); err == nil {
			u.LastLoginAt = &t
		}
	}
	return u, nil
}

// UserByUsername implements auth.LocalUserStore. Usernames match
// case-insensitively.
func (s Users) UserByUsername(ctx context.Context, username string) (auth.LocalUser, error) {
	u, err := scanUser(s.db.sql.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE username = ?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return auth.LocalUser{}, auth.ErrUserNotFound
	}
	if err != nil {
		return auth.LocalUser{}, fmt.Errorf("store: get user: %w", err)
	}
	return u, nil
}

// List returns all local accounts ordered by username.
func (s Users) List(ctx context.Context) ([]auth.LocalUser, error) {
	rows, err := s.db.sql.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
	}
	defer rows.Close()
	var out []auth.LocalUser
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list users: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s Users) update(ctx context.Context, username, set string, args ...any) error {
	args = append(args, username)
	// set is always a constant from this file, never user input.
	q := `UPDATE users SET ` + set + `, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE username = ?` //nolint:gosec // see above
	res, err := s.db.sql.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("store: update user: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return auth.ErrUserNotFound
	}
	return nil
}

// SetPassword replaces a user's password hash.
func (s Users) SetPassword(ctx context.Context, username, hash string) error {
	return s.update(ctx, username, "password_hash = ?", hash)
}

// SetDisabled enables or disables an account.
func (s Users) SetDisabled(ctx context.Context, username string, disabled bool) error {
	return s.update(ctx, username, "disabled = ?", disabled)
}

// SetRole changes a user's role.
func (s Users) SetRole(ctx context.Context, username, role string) error {
	if !auth.ValidRole(role) {
		return fmt.Errorf("store: invalid role %q", role)
	}
	return s.update(ctx, username, "role = ?", role)
}

// RecordLogin implements auth.LocalUserStore.
func (s Users) RecordLogin(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.sql.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`,
		at.UTC().Format(timeFormat), id)
	if err != nil {
		return fmt.Errorf("store: record login: %w", err)
	}
	return nil
}
