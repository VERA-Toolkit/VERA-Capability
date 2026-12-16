// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Option configures a Store opened by Open.
type Option func(*Store) error

// WithClock injects the authority clock used for ObservedAt, generated
// timestamps (registered_at, reviewed_at, granted_at, revoked_at) and the
// `ObservedAt >= valid_until` expiry comparison. The default is time.Now. The
// clock value is always converted to UTC and truncated to microseconds before
// use, so receipts are identical to rows read back from PostgreSQL.
func WithClock(clock func() time.Time) Option {
	return func(s *Store) error {
		if clock == nil {
			return invalidInput("WithClock requires a non-nil clock function")
		}
		s.clock = clock
		return nil
	}
}

// Store is the PostgreSQL implementation of Authority. Its pool is safe for
// concurrent use. All writes are single transactions appending facts; the only
// read-side method, Authorize, is one read-only SQL statement.
type Store struct {
	pool  *pgxpool.Pool
	clock func() time.Time
}

var _ Authority = (*Store)(nil)

// Open connects to PostgreSQL, pings the server and verifies that the
// capability schema is migrated to the version this binary expects. A missing
// schema (ErrSchemaMissing), a different version (ErrSchemaVersionMismatch) or
// an unreachable database is an Open error: startup must fail closed rather
// than run without a usable authority.
func Open(ctx context.Context, dsn string, opts ...Option) (*Store, error) {
	if isBlank(dsn) {
		return nil, invalidInput("PostgreSQL DSN is required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("capability: parse DSN: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("capability: open PostgreSQL pool: %w", err)
	}
	s := &Store{pool: pool, clock: time.Now}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(s); err != nil {
			pool.Close()
			return nil, err
		}
	}
	if err := s.ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := s.CheckSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) ping(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("capability: ping PostgreSQL: %w", err)
	}
	return nil
}

// Close releases the connection pool.
func (s *Store) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
}

// CheckSchema verifies that capability.schema_migrations exists and that its
// highest version equals SchemaVersion. The app role only needs SELECT on the
// migration ledger for this check.
func (s *Store) CheckSchema(ctx context.Context) error {
	var current int64
	const q = `SELECT COALESCE((SELECT max(version) FROM capability.schema_migrations), 0)::bigint`
	if err := s.pool.QueryRow(ctx, q).Scan(&current); err != nil {
		if isUndefinedTable(err) {
			return fmt.Errorf("%w: %v", ErrSchemaMissing, err)
		}
		return fmt.Errorf("capability: check schema: %w", err)
	}
	if current != SchemaVersion {
		return schemaMismatch("database has migration version %d, binary expects %d", current, SchemaVersion)
	}
	return nil
}

// now is the single authority time source: full clock value canonicalized.
func (s *Store) now() time.Time { return canonicalTime(s.clock()) }

func pgErrorCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func isUniqueViolation(err error) bool { return pgErrorCode(err) == "23505" }

func isUndefinedTable(err error) bool {
	code := pgErrorCode(err)
	return code == "42P01" || code == "3F000"
}

// resolveUniqueRetry is used after a concurrent INSERT lost a unique-key race.
// It re-reads the conflicting row outside the rolled-back transaction so an
// identical replay still returns the original receipt and a differing replay
// is reported as ErrConflict.
func resolveUniqueRetry[T any](ctx context.Context, lookup func(context.Context) (T, bool, error), matches func(T) bool, what string) (T, error) {
	var zero T
	existing, found, err := lookup(ctx)
	if err != nil {
		return zero, err
	}
	if found && matches(existing) {
		return existing, nil
	}
	return zero, conflict("%s collides with an existing identity", what)
}
