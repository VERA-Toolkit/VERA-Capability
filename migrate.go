// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// SchemaVersion is the capability schema migration version this binary
// expects in capability.schema_migrations. It is versioned independently of
// agent.schema_migrations.
const SchemaVersion int64 = 1

const migrationLockNamespace = "vera-capability/schema-migrations"

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one embedded, ordered capability schema migration.
type Migration struct {
	Version int64
	Name    string
	SQL     string
}

// Migrations returns the embedded migrations in ascending version order.
func Migrations() ([]Migration, error) { return allMigrations() }

func allMigrations() ([]Migration, error) {
	files, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return nil, fmt.Errorf("capability: list embedded migrations: %w", err)
	}
	sort.Strings(files)
	out := make([]Migration, 0, len(files))
	var previous int64
	for _, file := range files {
		base := strings.TrimSuffix(path.Base(file), ".sql")
		parts := strings.SplitN(base, "_", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("capability: migration file %q must be named <version>_<name>.sql", file)
		}
		version, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("capability: migration file %q has no positive version", file)
		}
		if version <= previous {
			return nil, fmt.Errorf("capability: migration %q is not in ascending version order", file)
		}
		body, err := migrationFS.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("capability: read migration %q: %w", file, err)
		}
		out = append(out, Migration{Version: version, Name: parts[1], SQL: string(body)})
		previous = version
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("capability: no embedded migrations found")
	}
	return out, nil
}

// AppliedMigration identifies one ledger row.
type AppliedMigration struct {
	Version int64  `json:"version"`
	Name    string `json:"name"`
}

// MigrationResult reports what Migrator.Up did.
type MigrationResult struct {
	PreviousVersion int64              `json:"previous_version"`
	Version         int64              `json:"version"`
	Applied         []AppliedMigration `json:"applied"`
}

// Migrator applies the embedded capability schema migrations using a
// migration-role (owner) DSN. It never shares a ledger or version sequence with
// the agent schema. The migration role owns the capability schema and its
// tables; runtime/app roles must not own them.
type Migrator struct {
	dsn string
}

// NewMigrator validates the DSN syntax and returns a Migrator.
func NewMigrator(dsn string) (*Migrator, error) {
	if isBlank(dsn) {
		return nil, invalidInput("PostgreSQL DSN is required")
	}
	if _, err := pgx.ParseConfig(dsn); err != nil {
		return nil, fmt.Errorf("capability: parse DSN: %w", err)
	}
	return &Migrator{dsn: dsn}, nil
}

// Migrate is a convenience wrapper around NewMigrator(dsn).Up(ctx).
func Migrate(ctx context.Context, dsn string) (MigrationResult, error) {
	m, err := NewMigrator(dsn)
	if err != nil {
		return MigrationResult{}, err
	}
	return m.Up(ctx)
}

const createLedgerSQL = `CREATE TABLE IF NOT EXISTS capability.schema_migrations (
	version bigint PRIMARY KEY,
	name text NOT NULL,
	applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
)`

// Up serializes concurrent migrators with a session advisory lock, verifies
// that every ledger row is a known migration, then applies pending migrations
// in ascending version order. Each migration and its ledger row commit in one
// transaction. A ledger containing an unknown/newer version is a mismatch error
// (fail closed, never downgrade).
func (m *Migrator) Up(ctx context.Context) (MigrationResult, error) {
	known, err := allMigrations()
	if err != nil {
		return MigrationResult{}, err
	}
	conn, err := pgx.Connect(ctx, m.dsn)
	if err != nil {
		return MigrationResult{}, fmt.Errorf("capability: connect PostgreSQL: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, migrationLockNamespace); err != nil {
		return MigrationResult{}, fmt.Errorf("capability: acquire migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, migrationLockNamespace)
	}()

	if err := bootstrapLedger(ctx, conn); err != nil {
		return MigrationResult{}, err
	}
	applied, err := loadAppliedMigrations(ctx, conn)
	if err != nil {
		return MigrationResult{}, err
	}
	if err := verifyApplied(known, applied); err != nil {
		return MigrationResult{}, err
	}
	result := MigrationResult{Version: maxAppliedVersion(applied)}
	result.PreviousVersion = result.Version
	for _, mig := range known {
		if _, ok := applied[mig.Version]; ok {
			continue
		}
		if err := applyMigration(ctx, conn, mig); err != nil {
			return MigrationResult{}, err
		}
		result.Applied = append(result.Applied, AppliedMigration{Version: mig.Version, Name: mig.Name})
		result.Version = mig.Version
	}
	return result, nil
}

func bootstrapLedger(ctx context.Context, conn *pgx.Conn) error {
	statements := []string{
		`CREATE SCHEMA IF NOT EXISTS capability`,
		`REVOKE ALL PRIVILEGES ON SCHEMA capability FROM PUBLIC`,
		createLedgerSQL,
		`REVOKE ALL PRIVILEGES ON TABLE capability.schema_migrations FROM PUBLIC`,
	}
	for _, stmt := range statements {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("capability: bootstrap migration ledger: %w", err)
		}
	}
	return nil
}

func loadAppliedMigrations(ctx context.Context, conn *pgx.Conn) (map[int64]string, error) {
	rows, err := conn.Query(ctx, `SELECT version, name FROM capability.schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("capability: read migration ledger: %w", err)
	}
	defer rows.Close()
	applied := make(map[int64]string)
	for rows.Next() {
		var version int64
		var name string
		if err := rows.Scan(&version, &name); err != nil {
			return nil, fmt.Errorf("capability: scan migration ledger: %w", err)
		}
		applied[version] = name
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: read migration ledger: %w", err)
	}
	return applied, nil
}

func verifyApplied(known []Migration, applied map[int64]string) error {
	knownByName := make(map[int64]string, len(known))
	for _, mig := range known {
		knownByName[mig.Version] = mig.Name
	}
	for _, version := range sortedVersions(applied) {
		name, ok := knownByName[version]
		if !ok {
			return schemaMismatch("database contains unknown migration version %d", version)
		}
		if name != applied[version] {
			return schemaMismatch("migration version %d is named %q in the database but %q in this binary", version, applied[version], name)
		}
	}
	return nil
}

func sortedVersions(applied map[int64]string) []int64 {
	versions := make([]int64, 0, len(applied))
	for v := range applied {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	return versions
}

func maxAppliedVersion(applied map[int64]string) int64 {
	var max int64
	for v := range applied {
		if v > max {
			max = v
		}
	}
	return max
}

func applyMigration(ctx context.Context, conn *pgx.Conn, mig Migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("capability: begin migration %04d: %w", mig.Version, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	// The embedded migration is a multi-statement script with dollar-quoted
	// function bodies; the simple protocol sends it verbatim as one batch.
	if _, err := tx.Exec(ctx, mig.SQL, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("capability: apply migration %04d_%s: %w", mig.Version, mig.Name, err)
	}
	const insertLedger = `INSERT INTO capability.schema_migrations (version, name) VALUES ($1, $2)`
	if _, err := tx.Exec(ctx, insertLedger, mig.Version, mig.Name); err != nil {
		return fmt.Errorf("capability: record migration %04d_%s: %w", mig.Version, mig.Name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("capability: commit migration %04d_%s: %w", mig.Version, mig.Name, err)
	}
	return nil
}

// GrantAppRole (re)sets the exact runtime privileges on the capability schema:
//
//	USAGE on schema capability
//	SELECT, INSERT on the four append-only fact tables
//	SELECT on capability.schema_migrations (for startup version verification)
//
// Every wider direct privilege on those objects is revoked first. The role
// must already exist and must not own the schema or tables (owners keep
// implicit privileges and the trigger remains the second line of defence).
// Identity/serial value access is not granted: inserts into reviews.review_seq
// work for identity columns without sequence privileges. Run this as the
// migration/owner role after each migration.
func (m *Migrator) GrantAppRole(ctx context.Context, appRole string) error {
	if isBlank(appRole) {
		return invalidInput("app role name is required")
	}
	conn, err := pgx.Connect(ctx, m.dsn)
	if err != nil {
		return fmt.Errorf("capability: connect PostgreSQL: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, appRole).Scan(&exists); err != nil {
		return fmt.Errorf("capability: look up role %q: %w", appRole, err)
	}
	if !exists {
		return invalidInput("role %q does not exist", appRole)
	}
	role := pgx.Identifier{appRole}.Sanitize()
	facts := "capability.releases, capability.reviews, capability.grants, capability.revocations"
	statements := []string{
		`REVOKE ALL PRIVILEGES ON SCHEMA capability FROM ` + role,
		`GRANT USAGE ON SCHEMA capability TO ` + role,
		`REVOKE ALL PRIVILEGES ON TABLE ` + facts + ` FROM ` + role,
		`GRANT SELECT, INSERT ON TABLE ` + facts + ` TO ` + role,
		`REVOKE ALL PRIVILEGES ON TABLE capability.schema_migrations FROM ` + role,
		`GRANT SELECT ON TABLE capability.schema_migrations TO ` + role,
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("capability: provision app role %q: %w", appRole, err)
			}
		}
		return nil
	})
	return err
}
