// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

// WithSkillType enables the additive skill asset type (capability_type
// "skill", source_kind "department", "skill:<name>" sub_key). It is a
// feature flag and is disabled by default: when disabled every validation,
// governance and authorization path behaves exactly like the tool-only
// slice, and skill commands or skill references are rejected fail-closed.
func WithSkillType(enabled bool) Option {
	return func(s *Store) error {
		s.skillTypeEnabled = enabled
		return nil
	}
}

// WithMCPType enables the additive MCP asset type (capability_type "mcp",
// source_kind "operations" or "supplier", "mcp:<tool_name>" sub_key, per-tool
// release rows derived from one server release, and server-version soft
// revocation). It is a feature flag and is disabled by default: when disabled
// every validation, governance and authorization path behaves exactly like the
// tool/skill slice, and MCP commands or MCP references are rejected
// fail-closed.
func WithMCPType(enabled bool) Option {
	return func(s *Store) error {
		s.mcpTypeEnabled = enabled
		return nil
	}
}

// Store is the PostgreSQL implementation of Authority. Its pool is safe for
// concurrent use. All writes are single transactions appending facts; the only
// read-side method, Authorize, is one read-only SQL statement.
type Store struct {
	pool             *pgxpool.Pool
	clock            func() time.Time
	skillTypeEnabled bool
	mcpTypeEnabled   bool
}

var _ Authority = (*Store)(nil)
var _ CapabilityAssetAuthorizer = (*Store)(nil)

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

// CheckSchema verifies that the ledger and all four fact tables exist and that
// capability.schema_migrations contains exactly the embedded migrations
// (versions and names) up to SchemaVersion. The app role only needs SELECT on
// the migration ledger and the tables for this check. Missing objects return
// ErrSchemaMissing; a missing, extra, renamed or future ledger row returns
// ErrSchemaVersionMismatch.
func (s *Store) CheckSchema(ctx context.Context) error {
	const objectsSQL = `SELECT
		to_regclass('capability.schema_migrations') IS NOT NULL,
		to_regclass('capability.releases') IS NOT NULL,
		to_regclass('capability.reviews') IS NOT NULL,
		to_regclass('capability.grants') IS NOT NULL,
		to_regclass('capability.revocations') IS NOT NULL`
	var haveLedger, haveReleases, haveReviews, haveGrants, haveRevocations bool
	if err := s.pool.QueryRow(ctx, objectsSQL).Scan(
		&haveLedger, &haveReleases, &haveReviews, &haveGrants, &haveRevocations); err != nil {
		return fmt.Errorf("capability: check schema objects: %w", err)
	}
	var missing []string
	if !haveLedger {
		missing = append(missing, "capability.schema_migrations")
	}
	if !haveReleases {
		missing = append(missing, "capability.releases")
	}
	if !haveReviews {
		missing = append(missing, "capability.reviews")
	}
	if !haveGrants {
		missing = append(missing, "capability.grants")
	}
	if !haveRevocations {
		missing = append(missing, "capability.revocations")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %s", ErrSchemaMissing, strings.Join(missing, ", "))
	}
	known, err := allMigrations()
	if err != nil {
		return err
	}
	if known[len(known)-1].Version != SchemaVersion {
		return schemaMismatch("binary migration set ends at version %d but SchemaVersion is %d",
			known[len(known)-1].Version, SchemaVersion)
	}
	applied, err := s.loadLedger(ctx)
	if err != nil {
		if isUndefinedTable(err) {
			return fmt.Errorf("%w: %v", ErrSchemaMissing, err)
		}
		return fmt.Errorf("capability: check schema ledger: %w", err)
	}
	return verifyCurrentLedger(known, applied)
}

func (s *Store) loadLedger(ctx context.Context) (map[int64]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT version, name FROM capability.schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := make(map[int64]string)
	for rows.Next() {
		var version int64
		var name string
		if err := rows.Scan(&version, &name); err != nil {
			return nil, err
		}
		applied[version] = name
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return applied, nil
}

func verifyCurrentLedger(known []Migration, applied map[int64]string) error {
	want := make(map[int64]string, len(known))
	for _, mig := range known {
		want[mig.Version] = mig.Name
	}
	for _, version := range sortedVersions(applied) {
		name, ok := want[version]
		if !ok {
			return schemaMismatch("database contains unknown migration version %d", version)
		}
		if name != applied[version] {
			return schemaMismatch("migration version %d is named %q in the database but %q in this binary",
				version, applied[version], name)
		}
	}
	for _, mig := range known {
		if _, ok := applied[mig.Version]; !ok {
			return schemaMismatch("database is missing migration version %d (%s)", mig.Version, mig.Name)
		}
	}
	if len(applied) != len(known) {
		return schemaMismatch("database ledger has %d migrations, binary expects %d", len(applied), len(known))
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
