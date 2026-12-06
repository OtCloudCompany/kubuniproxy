package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
)

func TestUsers(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	users := db.Users()

	id, err := users.Create(ctx, auth.LocalUser{Username: "Admin", PasswordHash: "h1", Role: auth.RoleSuperAdmin})
	if err != nil || id == 0 {
		t.Fatalf("Create = %d, %v", id, err)
	}
	if _, err := users.Create(ctx, auth.LocalUser{Username: "admin", Role: auth.RoleUser}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := users.Create(ctx, auth.LocalUser{Username: "x", Role: "root"}); err == nil {
		t.Fatal("invalid role accepted")
	}

	u, err := users.UserByUsername(ctx, "ADMIN")
	if err != nil || u.Username != "Admin" || u.Role != auth.RoleSuperAdmin || u.CreatedAt.IsZero() {
		t.Fatalf("UserByUsername = %+v, %v", u, err)
	}
	if _, err := users.UserByUsername(ctx, "nobody"); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("missing user: %v", err)
	}

	if err := users.SetPassword(ctx, "admin", "h2"); err != nil {
		t.Fatal(err)
	}
	if err := users.SetDisabled(ctx, "admin", true); err != nil {
		t.Fatal(err)
	}
	if err := users.SetRole(ctx, "admin", auth.RoleStatsViewer); err != nil {
		t.Fatal(err)
	}
	if err := users.SetRole(ctx, "nobody", auth.RoleUser); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("SetRole on missing user: %v", err)
	}
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	if err := users.RecordLogin(ctx, id, at); err != nil {
		t.Fatal(err)
	}

	list, err := users.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %v, %v", list, err)
	}
	got := list[0]
	if got.PasswordHash != "h2" || !got.Disabled || got.Role != auth.RoleStatsViewer ||
		got.LastLoginAt == nil || !got.LastLoginAt.Equal(at) {
		t.Fatalf("after updates: %+v", got)
	}
}
