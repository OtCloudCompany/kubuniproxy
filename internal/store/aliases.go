package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
)

// Aliases is a hostmap.AliasStore backed by the host_aliases table.
type Aliases struct{ db *DB }

var _ hostmap.AliasStore = Aliases{}

// Aliases returns the database alias store.
func (d *DB) Aliases() Aliases { return Aliases{db: d} }

// LookupAlias implements hostmap.AliasStore.
func (a Aliases) LookupAlias(ctx context.Context, label string) (hostmap.Origin, bool, error) {
	var o hostmap.Origin
	err := a.db.sql.QueryRowContext(ctx,
		`SELECT scheme, host, port FROM host_aliases WHERE label = ?`, label,
	).Scan(&o.Scheme, &o.Host, &o.Port)
	if errors.Is(err, sql.ErrNoRows) {
		return hostmap.Origin{}, false, nil
	}
	if err != nil {
		return hostmap.Origin{}, false, fmt.Errorf("store: lookup alias: %w", err)
	}
	return o, true, nil
}

// SaveAlias implements hostmap.AliasStore. Saving an existing label with
// the same origin is a no-op; a different origin is a collision.
func (a Aliases) SaveAlias(ctx context.Context, label string, o hostmap.Origin) error {
	_, err := a.db.sql.ExecContext(ctx,
		`INSERT INTO host_aliases (label, scheme, host, port) VALUES (?, ?, ?, ?)
		 ON CONFLICT (label) DO NOTHING`, label, o.Scheme, o.Host, o.Port)
	if err != nil {
		return fmt.Errorf("store: save alias: %w", err)
	}
	got, ok, err := a.LookupAlias(ctx, label)
	if err != nil {
		return err
	}
	if !ok || got != o {
		return fmt.Errorf("%w: %s", hostmap.ErrAliasCollision, label)
	}
	return nil
}
