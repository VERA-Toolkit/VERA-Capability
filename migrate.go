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
const SchemaVersion int64 = 3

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
		tables, err := existingAppRoleFactTables(ctx, tx)
		if err != nil {
			return err
		}
		if err := precheckAppRole(ctx, tx, appRole, tables); err != nil {
			return err
		}
		role := pgx.Identifier{appRole}.Sanitize()
		facts := strings.Join(tables, ", ")
		statements := []string{
			`REVOKE ALL PRIVILEGES ON SCHEMA capability FROM ` + role,
			`GRANT USAGE ON SCHEMA capability TO ` + role,
			`REVOKE ALL PRIVILEGES ON TABLE ` + facts + ` FROM ` + role,
			`GRANT SELECT, INSERT ON TABLE ` + facts + ` TO ` + role,
			`REVOKE ALL PRIVILEGES ON TABLE capability.schema_migrations FROM ` + role,
			`GRANT SELECT ON TABLE capability.schema_migrations TO ` + role,
		}
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("capability: provision app role %q: %w", appRole, err)
			}
		}
		if err := checkNoWiderPrivileges(ctx, tx, appRole, tables); err != nil {
			return err
		}
		return verifyAppRoleEffective(ctx, tx, appRole, tables)
	})
}

var appRoleFactTableOrder = []string{
	"capability.releases", "capability.reviews", "capability.grants", "capability.revocations",
	"capability.skill_releases", "capability.skill_reviews", "capability.skill_grants",
	"capability.skill_revocations", "capability.skill_audit_outbox", "capability.skill_audit_delivered",
}

// existingAppRoleFactTables returns the capability fact tables that exist in
// the current schema version, in fixed order. A v2 schema after a rollback has
// only the four tool tables; v3 also has the additive skill/outbox tables.
func existingAppRoleFactTables(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx,
		`SELECT x FROM unnest($1::text[]) WITH ORDINALITY AS u(x, n)
		  WHERE to_regclass(x) IS NOT NULL ORDER BY n`, appRoleFactTableOrder)
	if err != nil {
		return nil, fmt.Errorf("capability: inspect capability relations: %w", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tables, nil
}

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

// appRoleSchemaWiderSQL returns wider schema privileges held by the target
// role or any role in its transitive membership closure.
const appRoleSchemaWiderSQL = `
WITH RECURSIVE closure(roleid) AS (
    SELECT oid FROM pg_roles WHERE rolname = $1
    UNION
    SELECT m.roleid
      FROM pg_auth_members m
      JOIN closure c ON m.member = c.roleid
)
SELECT r.rolname || ':schema CREATE'
  FROM closure c
  JOIN pg_roles r ON r.oid = c.roleid
 WHERE has_schema_privilege(r.oid, 'capability', 'CREATE')
 ORDER BY 1`

// appRoleTableWiderSQL returns wider privileges beyond the SELECT/INSERT
// app-role contract on one relation, held by the target role or any closure
// role. $3 forbids INSERT too (used for the read-only schema_migrations
// ledger).
const appRoleTableWiderSQL = `
WITH RECURSIVE closure(roleid) AS (
    SELECT oid FROM pg_roles WHERE rolname = $1
    UNION
    SELECT m.roleid
      FROM pg_auth_members m
      JOIN closure c ON m.member = c.roleid
)
SELECT r.rolname || ':' || $2 || ':' || p.priv
  FROM closure c
  JOIN pg_roles r ON r.oid = c.roleid
  CROSS JOIN LATERAL (
      VALUES
        ('UPDATE', has_any_column_privilege(r.oid, $2, 'UPDATE')),
        ('DELETE', has_table_privilege(r.oid, $2, 'DELETE')),
        ('TRUNCATE', has_table_privilege(r.oid, $2, 'TRUNCATE')),
        ('REFERENCES', has_any_column_privilege(r.oid, $2, 'REFERENCES')),
        ('TRIGGER', has_table_privilege(r.oid, $2, 'TRIGGER')),
        ('INSERT', $3::bool AND has_any_column_privilege(r.oid, $2, 'INSERT'))
  ) AS p(priv, held)
 WHERE p.held
 ORDER BY 1`

// appRoleSchemaEffectiveSQL is the post-apply schema privilege probe.
const appRoleSchemaEffectiveSQL = `
WITH probes(priv, want, held) AS (
    SELECT 'schema USAGE', true, has_schema_privilege($1, 'capability', 'USAGE')
    UNION ALL SELECT 'schema CREATE', false, has_schema_privilege($1, 'capability', 'CREATE')
)
SELECT priv FROM probes WHERE want <> held ORDER BY priv`

// appRoleTableEffectiveSQL verifies that the target role holds exactly SELECT
// and INSERT on one fact table.
const appRoleTableEffectiveSQL = `
SELECT $2 || ': missing ' || p.priv
  FROM (
      VALUES
        ('SELECT', has_table_privilege($1, $2, 'SELECT')),
        ('INSERT', has_table_privilege($1, $2, 'INSERT'))
  ) AS p(priv, held)
 WHERE NOT held
 ORDER BY 1`

// appRoleSchemaMigrationsEffectiveSQL verifies the target role has SELECT on
// the migration ledger.
const appRoleSchemaMigrationsEffectiveSQL = `
SELECT 'schema_migrations: missing SELECT'
 WHERE NOT has_table_privilege($1, 'capability.schema_migrations', 'SELECT')`

// precheckAppRole validates everything that could make the SELECT/INSERT-only
// app-role model meaningless before any privilege is changed.
func precheckAppRole(ctx context.Context, tx pgx.Tx, appRole string, tables []string) error {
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
	return checkNoWiderPrivileges(ctx, tx, appRole, tables)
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
func checkNoWiderPrivileges(ctx context.Context, tx pgx.Tx, appRole string, tables []string) error {
	found, err := queryStringList(ctx, tx, appRoleSchemaWiderSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: check effective privileges for role %q: %w", appRole, err)
	}
	for _, table := range tables {
		rows, err := queryStringList(ctx, tx, appRoleTableWiderSQL, appRole, table, table == "capability.schema_migrations")
		if err != nil {
			return fmt.Errorf("capability: check effective privileges for role %q on %s: %w", appRole, table, err)
		}
		found = append(found, rows...)
	}
	ledgerRows, err := queryStringList(ctx, tx, appRoleTableWiderSQL, appRole, "capability.schema_migrations", true)
	if err != nil {
		return fmt.Errorf("capability: check effective privileges for role %q on schema_migrations: %w", appRole, err)
	}
	found = append(found, ledgerRows...)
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
func verifyAppRoleEffective(ctx context.Context, tx pgx.Tx, appRole string, tables []string) error {
	mismatches, err := queryStringList(ctx, tx, appRoleSchemaEffectiveSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: verify effective privileges for role %q: %w", appRole, err)
	}
	for _, table := range tables {
		rows, err := queryStringList(ctx, tx, appRoleTableEffectiveSQL, appRole, table)
		if err != nil {
			return fmt.Errorf("capability: verify effective privileges for role %q on %s: %w", appRole, table, err)
		}
		mismatches = append(mismatches, rows...)
	}
	ledgerMismatches, err := queryStringList(ctx, tx, appRoleSchemaMigrationsEffectiveSQL, appRole)
	if err != nil {
		return fmt.Errorf("capability: verify effective privileges for role %q on schema_migrations: %w", appRole, err)
	}
	mismatches = append(mismatches, ledgerMismatches...)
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
