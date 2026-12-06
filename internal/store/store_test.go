package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
)

func openTemp(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestMigrateUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)

	pending, err := db.Pending(ctx)
	if err != nil || !pending {
		t.Fatalf("Pending = %v, %v; want true on a new database", pending, err)
	}
	n, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("Migrate applied nothing on a new database")
	}
	if n, err := db.Migrate(ctx); err != nil || n != 0 {
		t.Fatalf("second Migrate = %d, %v; want 0, nil", n, err)
	}

	var buf bytes.Buffer
	if err := db.MigrationStatus(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "00001_init.sql") || !strings.Contains(buf.String(), "applied") {
		t.Fatalf("status = %q", buf.String())
	}

	if err := db.MigrateDown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, "SELECT 1 FROM users"); err == nil {
		t.Fatal("users table still exists after migrating down")
	}
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate up again: %v", err)
	}
}

func TestSchemaConstraints(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) error {
		_, err := db.SQL().ExecContext(ctx, q, args...)
		return err
	}
	if err := exec(`INSERT INTO resources (name, source) VALUES ('JSTOR', 'harvested')`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO resources (name, source) VALUES ('JSTOR', 'custom')`); err != nil {
		t.Fatalf("same name from another source should be allowed: %v", err)
	}
	if err := exec(`INSERT INTO resources (name, source) VALUES ('X', 'bogus')`); err == nil {
		t.Fatal("invalid source accepted")
	}
	if err := exec(`INSERT INTO users (username) VALUES ('Admin')`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO users (username) VALUES ('admin')`); err == nil {
		t.Fatal("usernames must be unique regardless of case")
	}
	if err := exec(`INSERT INTO users (username, role) VALUES ('x', 'root')`); err == nil {
		t.Fatal("invalid role accepted")
	}
}

func TestAliasesWithMapper(t *testing.T) {
	ctx := context.Background()
	db := openTemp(t)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	m, err := hostmap.New("proxy.example.ac.ke", db.Aliases())
	if err != nil {
		t.Fatal(err)
	}
	origin := hostmap.Origin{Scheme: "https", Host: "journals.example.org", Port: 8443}
	ph, err := m.ProxyHost(ctx, origin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ph, hostmap.AliasPrefix) {
		t.Fatalf("ProxyHost = %q, want alias", ph)
	}

	// A new mapper over the same database decodes the alias.
	m2, err := hostmap.New("proxy.example.ac.ke", db.Aliases())
	if err != nil {
		t.Fatal(err)
	}
	got, err := m2.Origin(ctx, ph)
	if err != nil {
		t.Fatal(err)
	}
	if got != origin {
		t.Fatalf("Origin = %+v, want %+v", got, origin)
	}

	label := strings.TrimSuffix(ph, ".proxy.example.ac.ke")
	other := hostmap.Origin{Scheme: "https", Host: "other.example.org"}
	if err := db.Aliases().SaveAlias(ctx, label, other); !errors.Is(err, hostmap.ErrAliasCollision) {
		t.Fatalf("SaveAlias with a different origin: err = %v, want collision", err)
	}
	if err := db.Aliases().SaveAlias(ctx, label, origin); err != nil {
		t.Fatalf("SaveAlias with the same origin: %v", err)
	}
}

func TestOpenEmptyPath(t *testing.T) {
	if _, err := Open(context.Background(), ""); err == nil {
		t.Fatal("Open accepted an empty path")
	}
}
