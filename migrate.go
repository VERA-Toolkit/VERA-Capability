// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"embed"
	"errors"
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
const SchemaVersion int64 = 2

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
// Everything happens in one transaction, fail-closed:
//
//  1. Precheck the target role: it must exist, must be a plain role (not
//     superuser, BYPASSRLS, CREATEDB, CREATEROLE or REPLICATION), must not own
//     the capability schema, any relation or routine in it, and neither it nor
//     any role in its transitive membership closure may hold (directly or
//     inherited, including PUBLIC and column-level grants) CREATE on the
//     schema, UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER on the four fact
//     tables, anything beyond SELECT on the migration ledger, or USAGE /
//     SELECT / UPDATE on any sequence in the schema (e.g. the identity
//     sequence reviews_review_seq_seq; setval/nextval privileges would let a
//     role manipulate review_seq). The app role needs no sequence privileges
//     because identity INSERT works without them. In particular a role with
//     wider privileges today is rejected rather than "repaired": revoke stray
//     grants and remove memberships manually before provisioning.
//  2. REVOKE all direct privileges on those objects from the target role and
//     grant exactly the contract above.
//  3. Re-check effective privileges (and the membership closure) inside the
//     same transaction. Any wider or missing privilege rolls the whole
//     transaction back and returns an ErrInvalidInput-wrapped error.
//
// Scope: the membership closure walks explicit pg_auth_members only;
// PostgreSQL predefined roles and cluster-level capabilities are not expanded
// beyond what the has_* probes already reflect on capability objects. The
// migration/owner role owns the schema, relations and routines; a PostgreSQL
// superuser can always bypass these application-level checks. Run this as the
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
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := precheckAppRole(ctx, tx, appRole); err != nil {
			return err
		}
		role := pgx.Identifier{appRole}.Sanitize()
		statements := []string{
			`REVOKE ALL PRIVILEGES ON SCHEMA capability FROM ` + role,
			`GRANT USAGE ON SCHEMA capability TO ` + role,
			`REVOKE ALL PRIVILEGES ON TABLE ` + appRoleFacts + ` FROM ` + role,
			`GRANT SELECT, INSERT ON TABLE ` + appRoleFacts + ` TO ` + role,
			`REVOKE ALL PRIVILEGES ON TABLE capability.schema_migrations FROM ` + role,
			`GRANT SELECT ON TABLE capability.schema_migrations TO ` + role,
		}
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("capability: provision app role %q: %w", appRole, err)
			}
		}
		if err := checkNoWiderPrivileges(ctx, tx, appRole); err != nil {
			return err
		}
		return verifyAppRoleEffective(ctx, tx, appRole)
	})
}

const appRoleFacts = "capability.releases, capability.reviews, capability.grants, capability.revocations"

// appRoleSequencePrivilegesSQL lists every sequence privilege (USAGE, SELECT,
// UPDATE) held by the target role or any role in its transitive membership
// closure on any sequence (relkind='S') in schema capability. The app role
// needs none of them: identity INSERT works without sequence privileges.
const appRoleSequencePrivilegesSQL = `
WITH RECURSIVE closure(roleid) AS (
    SELECT oid FROM pg_roles WHERE rolname = $1
    UNION
    SELECT m.roleid
      FROM pg_auth_members m
      JOIN closure c ON m.member = c.roleid
)
SELECT r.rolname || ':' || seq.relname || ':' || p.priv
  FROM closure c
  JOIN pg_roles r ON r.oid = c.roleid
  JOIN pg_class seq
    ON seq.relkind = 'S'
   AND seq.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = 'capability')
  CROSS JOIN LATERAL (
      VALUES
        ('USAGE', has_sequence_privilege(r.oid, seq.oid, 'USAGE')),
        ('SELECT', has_sequence_privilege(r.oid, seq.oid, 'SELECT')),
        ('UPDATE', has_sequence_privilege(r.oid, seq.oid, 'UPDATE'))
  ) AS p(priv, held)
 WHERE p.held
 ORDER BY 1`

// appRoleEffectiveSequenceSQL is the effective-privilege probe for the target
// role itself on every sequence in schema capability. Any row it returns is
// a post-apply verification mismatch: the app role must hold no sequence
// privilege at all.
const appRoleEffectiveSequenceSQL = `
SELECT seq.relname || ':' || p.priv
  FROM pg_class seq
  JOIN pg_namespace n ON n.oid = seq.relnamespace AND n.nspname = 'capability'
  CROSS JOIN LATERAL (
      VALUES
        ('USAGE', has_sequence_privilege($1, seq.oid, 'USAGE')),
        ('SELECT', has_sequence_privilege($1, seq.oid, 'SELECT')),
        ('UPDATE', has_sequence_privilege($1, seq.oid, 'UPDATE'))
  ) AS p(priv, held)
 WHERE seq.relkind = 'S' AND p.held
 ORDER BY 1`

// appRoleWiderPrivilegesSQL returns every privilege beyond the app-role
// contract held by the target role or any role in its transitive membership
// closure (roles it is a member of, directly or indirectly). Membership
// options (INHERIT/SET) are deliberately ignored: any closure role with wider
// privileges is treated as a potential escalation path and rejected. The
// has_* functions include ownership, PUBLIC grants, superuser/BYPASSRLS and
// the role's own memberships, and has_any_column_privilege also covers
// column-level grants.
const appRoleWiderPrivilegesSQL = `
WITH RECURSIVE closure(roleid) AS (
    SELECT oid FROM pg_roles WHERE rolname = $1
    UNION
    SELECT m.roleid
      FROM pg_auth_members m
      JOIN closure c ON m.member = c.roleid
)
SELECT r.rolname || ':' || p.priv
  FROM closure c
  JOIN pg_roles r ON r.oid = c.roleid
  CROSS JOIN LATERAL (
      VALUES
        ('schema CREATE', has_schema_privilege(r.oid, 'capability', 'CREATE')),
        ('releases UPDATE', has_any_column_privilege(r.oid, 'capability.releases', 'UPDATE')),
        ('releases DELETE', has_table_privilege(r.oid, 'capability.releases', 'DELETE')),
        ('releases TRUNCATE', has_table_privilege(r.oid, 'capability.releases', 'TRUNCATE')),
        ('releases REFERENCES', has_any_column_privilege(r.oid, 'capability.releases', 'REFERENCES')),
        ('releases TRIGGER', has_table_privilege(r.oid, 'capability.releases', 'TRIGGER')),
        ('reviews UPDATE', has_any_column_privilege(r.oid, 'capability.reviews', 'UPDATE')),
        ('reviews DELETE', has_table_privilege(r.oid, 'capability.reviews', 'DELETE')),
        ('reviews TRUNCATE', has_table_privilege(r.oid, 'capability.reviews', 'TRUNCATE')),
        ('reviews REFERENCES', has_any_column_privilege(r.oid, 'capability.reviews', 'REFERENCES')),
        ('reviews TRIGGER', has_table_privilege(r.oid, 'capability.reviews', 'TRIGGER')),
        ('grants UPDATE', has_any_column_privilege(r.oid, 'capability.grants', 'UPDATE')),
        ('grants DELETE', has_table_privilege(r.oid, 'capability.grants', 'DELETE')),
        ('grants TRUNCATE', has_table_privilege(r.oid, 'capability.grants', 'TRUNCATE')),
        ('grants REFERENCES', has_any_column_privilege(r.oid, 'capability.grants', 'REFERENCES')),
        ('grants TRIGGER', has_table_privilege(r.oid, 'capability.grants', 'TRIGGER')),
        ('revocations UPDATE', has_any_column_privilege(r.oid, 'capability.revocations', 'UPDATE')),
        ('revocations DELETE', has_table_privilege(r.oid, 'capability.revocations', 'DELETE')),
        ('revocations TRUNCATE', has_table_privilege(r.oid, 'capability.revocations', 'TRUNCATE')),
        ('revocations REFERENCES', has_any_column_privilege(r.oid, 'capability.revocations', 'REFERENCES')),
        ('revocations TRIGGER', has_table_privilege(r.oid, 'capability.revocations', 'TRIGGER')),
        ('schema_migrations INSERT', has_any_column_privilege(r.oid, 'capability.schema_migrations', 'INSERT')),
        ('schema_migrations UPDATE', has_any_column_privilege(r.oid, 'capability.schema_migrations', 'UPDATE')),
        ('schema_migrations DELETE', has_table_privilege(r.oid, 'capability.schema_migrations', 'DELETE')),
        ('schema_migrations TRUNCATE', has_table_privilege(r.oid, 'capability.schema_migrations', 'TRUNCATE')),
        ('schema_migrations REFERENCES', has_any_column_privilege(r.oid, 'capability.schema_migrations', 'REFERENCES')),
        ('schema_migrations TRIGGER', has_table_privilege(r.oid, 'capability.schema_migrations', 'TRIGGER'))
  ) AS p(priv, held)
 WHERE p.held
 ORDER BY 1`

// appRoleEffectiveSQL is the exact post-provisioning effective-privilege
// contract for the target role itself (including PUBLIC and inherited grants).
const appRoleEffectiveSQL = `
WITH probes(priv, want, held) AS (
    SELECT 'schema USAGE', true, has_schema_privilege($1, 'capability', 'USAGE')
    UNION ALL SELECT 'schema CREATE', false, has_schema_privilege($1, 'capability', 'CREATE')
    UNION ALL SELECT 'releases SELECT', true, has_table_privilege($1, 'capability.releases', 'SELECT')
    UNION ALL SELECT 'releases INSERT', true, has_table_privilege($1, 'capability.releases', 'INSERT')
    UNION ALL SELECT 'releases UPDATE', false, has_any_column_privilege($1, 'capability.releases', 'UPDATE')
    UNION ALL SELECT 'releases DELETE', false, has_table_privilege($1, 'capability.releases', 'DELETE')
    UNION ALL SELECT 'releases TRUNCATE', false, has_table_privilege($1, 'capability.releases', 'TRUNCATE')
    UNION ALL SELECT 'releases REFERENCES', false, has_any_column_privilege($1, 'capability.releases', 'REFERENCES')
    UNION ALL SELECT 'releases TRIGGER', false, has_table_privilege($1, 'capability.releases', 'TRIGGER')
    UNION ALL SELECT 'reviews SELECT', true, has_table_privilege($1, 'capability.reviews', 'SELECT')
    UNION ALL SELECT 'reviews INSERT', true, has_table_privilege($1, 'capability.reviews', 'INSERT')
    UNION ALL SELECT 'reviews UPDATE', false, has_any_column_privilege($1, 'capability.reviews', 'UPDATE')
    UNION ALL SELECT 'reviews DELETE', false, has_table_privilege($1, 'capability.reviews', 'DELETE')
    UNION ALL SELECT 'reviews TRUNCATE', false, has_table_privilege($1, 'capability.reviews', 'TRUNCATE')
    UNION ALL SELECT 'reviews REFERENCES', false, has_any_column_privilege($1, 'capability.reviews', 'REFERENCES')
    UNION ALL SELECT 'reviews TRIGGER', false, has_table_privilege($1, 'capability.reviews', 'TRIGGER')
    UNION ALL SELECT 'grants SELECT', true, has_table_privilege($1, 'capability.grants', 'SELECT')
    UNION ALL SELECT 'grants INSERT', true, has_table_privilege($1, 'capability.grants', 'INSERT')
    UNION ALL SELECT 'grants UPDATE', false, has_any_column_privilege($1, 'capability.grants', 'UPDATE')
    UNION ALL SELECT 'grants DELETE', false, has_table_privilege($1, 'capability.grants', 'DELETE')
    UNION ALL SELECT 'grants TRUNCATE', false, has_table_privilege($1, 'capability.grants', 'TRUNCATE')
    UNION ALL SELECT 'grants REFERENCES', false, has_any_column_privilege($1, 'capability.grants', 'REFERENCES')
    UNION ALL SELECT 'grants TRIGGER', false, has_table_privilege($1, 'capability.grants', 'TRIGGER')
    UNION ALL SELECT 'revocations SELECT', true, has_table_privilege($1, 'capability.revocations', 'SELECT')
    UNION ALL SELECT 'revocations INSERT', true, has_table_privilege($1, 'capability.revocations', 'INSERT')
    UNION ALL SELECT 'revocations UPDATE', false, has_any_column_privilege($1, 'capability.revocations', 'UPDATE')
    UNION ALL SELECT 'revocations DELETE', false, has_table_privilege($1, 'capability.revocations', 'DELETE')
    UNION ALL SELECT 'revocations TRUNCATE', false, has_table_privilege($1, 'capability.revocations', 'TRUNCATE')
    UNION ALL SELECT 'revocations REFERENCES', false, has_any_column_privilege($1, 'capability.revocations', 'REFERENCES')
    UNION ALL SELECT 'revocations TRIGGER', false, has_table_privilege($1, 'capability.revocations', 'TRIGGER')
    UNION ALL SELECT 'schema_migrations SELECT', true, has_table_privilege($1, 'capability.schema_migrations', 'SELECT')
    UNION ALL SELECT 'schema_migrations INSERT', false, has_any_column_privilege($1, 'capability.schema_migrations', 'INSERT')
    UNION ALL SELECT 'schema_migrations UPDATE', false, has_any_column_privilege($1, 'capability.schema_migrations', 'UPDATE')
    UNION ALL SELECT 'schema_migrations DELETE', false, has_table_privilege($1, 'capability.schema_migrations', 'DELETE')
    UNION ALL SELECT 'schema_migrations TRUNCATE', false, has_table_privilege($1, 'capability.schema_migrations', 'TRUNCATE')
    UNION ALL SELECT 'schema_migrations REFERENCES', false, has_any_column_privilege($1, 'capability.schema_migrations', 'REFERENCES')
    UNION ALL SELECT 'schema_migrations TRIGGER', false, has_table_privilege($1, 'capability.schema_migrations', 'TRIGGER')
)
SELECT priv FROM probes WHERE want <> held ORDER BY priv`

// precheckAppRole validates everything that could make the SELECT/INSERT-only
// app-role model meaningless before any privilege is changed.
func precheckAppRole(ctx context.Context, tx pgx.Tx, appRole string) error {
	var superuser, bypassRLS, createDB, createRole, replication bool
	err := tx.QueryRow(ctx, `SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
		FROM pg_roles WHERE rolname = $1`, appRole).Scan(
		&superuser, &bypassRLS, &createDB, &createRole, &replication)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalidInput("role %q does not exist", appRole)
	}
	if err != nil {
		return fmt.Errorf("capability: look up role %q: %w", appRole, err)
	}
	if superuser || bypassRLS || createDB || createRole || replication {
		return invalidInput("role %q has disallowed attributes (superuser=%t, bypassrls=%t, createdb=%t, createrole=%t, replication=%t); the app role must be a plain non-privileged role",
			appRole, superuser, bypassRLS, createDB, createRole, replication)
	}
	if err := checkAppRoleNotOwner(ctx, tx, appRole); err != nil {
		return err
	}
	return checkNoWiderPrivileges(ctx, tx, appRole)
}

// checkAppRoleNotOwner rejects a runtime role that owns the capability schema,
// any relation or any routine in that schema. Owners bypass privilege grants
// and can alter, recreate or disable triggers and functions, so the
// SELECT/INSERT-only model is only meaningful for a non-owner role.
func checkAppRoleNotOwner(ctx context.Context, q rowQuerier, appRole string) error {
	const query = `SELECT
		COALESCE((SELECT n.nspowner = r.oid FROM pg_namespace n WHERE n.nspname = 'capability'), false),
		EXISTS (
			SELECT 1
			  FROM pg_class c
			  JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE n.nspname = 'capability'
			   AND c.relowner = r.oid
		),
		EXISTS (
			SELECT 1
			  FROM pg_proc p
			  JOIN pg_namespace n ON n.oid = p.pronamespace
			 WHERE n.nspname = 'capability'
			   AND p.proowner = r.oid
		)
		FROM pg_roles r
		WHERE r.rolname = $1`
	var schemaOwner, relationOwner, routineOwner bool
	err := q.QueryRow(ctx, query, appRole).Scan(&schemaOwner, &relationOwner, &routineOwner)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalidInput("role %q does not exist", appRole)
	}
	if err != nil {
		return fmt.Errorf("capability: inspect ownership for role %q: %w", appRole, err)
	}
	if schemaOwner || relationOwner || routineOwner {
		return invalidInput("role %q owns capability objects (schema=%t, relation=%t, routine=%t); the app role must be a non-owner",
			appRole, schemaOwner, relationOwner, routineOwner)
	}
	return nil
}

// checkNoWiderPrivileges rejects any wider privilege held by the target role
// or any role in its transitive membership closure.
func checkNoWiderPrivileges(ctx context.Context, tx pgx.Tx, appRole string) error {
	found, err := queryStringList(ctx, tx, appRoleWiderPrivilegesSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: check effective privileges for role %q: %w", appRole, err)
	}
	sequenceFound, err := queryStringList(ctx, tx, appRoleSequencePrivilegesSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: check sequence privileges for role %q: %w", appRole, err)
	}
	found = append(found, sequenceFound...)
	if len(found) > 0 {
		return invalidInput("role %q has or inherits wider privileges than the capability app-role contract allows: %s",
			appRole, strings.Join(found, ", "))
	}
	return nil
}

// verifyAppRoleEffective re-checks the exact effective-privilege contract
// after REVOKE/GRANT, inside the same transaction. Any mismatch is returned as
// an error so that pgx.BeginFunc rolls every privilege change back.
func verifyAppRoleEffective(ctx context.Context, tx pgx.Tx, appRole string) error {
	mismatches, err := queryStringList(ctx, tx, appRoleEffectiveSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: verify effective privileges for role %q: %w", appRole, err)
	}
	sequenceMismatches, err := queryStringList(ctx, tx, appRoleEffectiveSequenceSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: verify sequence privileges for role %q: %w", appRole, err)
	}
	mismatches = append(mismatches, sequenceMismatches...)
	if len(mismatches) > 0 {
		return invalidInput("role %q effective privileges do not match the capability app-role contract after REVOKE/GRANT: %s",
			appRole, strings.Join(mismatches, ", "))
	}
	return nil
}

func queryStringList(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, sql string, args ...any) ([]string, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var item string
		if err := rows.Scan(&item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
