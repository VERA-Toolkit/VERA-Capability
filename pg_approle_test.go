// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"reflect"
	"testing"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestCapabilityPGAppRolePrivileges exercises the real runtime role model:
// a login role that owns nothing is granted only USAGE on the schema, SELECT +
// INSERT on the four fact tables and SELECT on the migration ledger. Every
// governance command and Authorize must work through that role, while
// UPDATE/DELETE/TRUNCATE/DDL are rejected by PostgreSQL with SQLSTATE 42501.
func TestCapabilityPGAppRolePrivileges(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()

	roleName, password := env.createAppRole()
	requireNoError(t, env.migrator.GrantAppRole(ctx, roleName), "GrantAppRole")
	missing := "cap_missing_role_" + randomHex(6)
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, missing), capability.ErrInvalidInput, "GrantAppRole unknown role")

	// Ownership rejection: an app role must not own the schema, fact tables or
	// ledger (owners keep implicit privileges and could disable triggers).
	ownerCandidate, _ := env.createAppRole()
	quotedCandidate := pgx.Identifier{ownerCandidate}.Sanitize()
	var currentUser string
	requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT current_user`).Scan(&currentUser), "read current_user")
	quotedOwner := pgx.Identifier{currentUser}.Sanitize()
	_, err := env.ownerPool.Exec(ctx, `ALTER SCHEMA capability OWNER TO `+quotedCandidate)
	requireNoError(t, err, "make candidate own schema for negative test")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, ownerCandidate), capability.ErrInvalidInput, "GrantAppRole schema owner")
	_, err = env.ownerPool.Exec(ctx, `ALTER SCHEMA capability OWNER TO `+quotedOwner)
	requireNoError(t, err, "restore schema owner")

	_, err = env.ownerPool.Exec(ctx, `GRANT USAGE, CREATE ON SCHEMA capability TO `+quotedCandidate)
	requireNoError(t, err, "grant candidate DDL privileges for ownership probe")
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.revocations OWNER TO `+quotedCandidate)
	requireNoError(t, err, "make candidate own revocations for negative test")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, ownerCandidate), capability.ErrInvalidInput, "GrantAppRole table owner")
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.revocations OWNER TO `+quotedOwner)
	requireNoError(t, err, "restore revocations owner")
	_, err = env.ownerPool.Exec(ctx, `REVOKE ALL PRIVILEGES ON SCHEMA capability FROM `+quotedCandidate)
	requireNoError(t, err, "revoke candidate DDL privileges after ownership probe")

	// A role that inherits wider privileges through membership is rejected.
	// The group holds only a column-level UPDATE on one fact table; the member
	// has no direct grants, yet the closure check must catch it.
	groupRole, _ := env.createAppRole()
	quotedGroup := pgx.Identifier{groupRole}.Sanitize()
	memberRole, _ := env.createAppRole()
	quotedMember := pgx.Identifier{memberRole}.Sanitize()
	t.Cleanup(func() {
		_, _ = env.ownerPool.Exec(context.Background(), `REVOKE `+quotedGroup+` FROM `+quotedMember)
	})
	_, err = env.ownerPool.Exec(ctx, `GRANT UPDATE (scope) ON TABLE capability.grants TO `+quotedGroup)
	requireNoError(t, err, "grant group role column-level UPDATE on grants")
	_, err = env.ownerPool.Exec(ctx, `GRANT `+quotedGroup+` TO `+quotedMember)
	requireNoError(t, err, "add member role to group")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, memberRole), capability.ErrInvalidInput, "GrantAppRole member with inherited column UPDATE")
	var memberUsage bool
	requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT has_schema_privilege($1, 'capability', 'USAGE')`, memberRole).Scan(&memberUsage), "check member was not partially provisioned")
	if memberUsage {
		t.Fatalf("rejected member role was partially provisioned with schema USAGE")
	}

	// Direct wider privileges are rejected before any REVOKE/GRANT runs.
	directRole, _ := env.createAppRole()
	quotedDirect := pgx.Identifier{directRole}.Sanitize()
	_, err = env.ownerPool.Exec(ctx, `GRANT DELETE ON TABLE capability.reviews TO `+quotedDirect)
	requireNoError(t, err, "grant direct role DELETE on reviews")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, directRole), capability.ErrInvalidInput, "GrantAppRole role with direct DELETE")

	// Elevated role attributes (BYPASSRLS shown; superuser/CREATEDB/CREATEROLE/
	// REPLICATION are checked the same way) are rejected.
	elevatedRole, _ := env.createAppRole()
	_, err = env.ownerPool.Exec(ctx, `ALTER ROLE `+pgx.Identifier{elevatedRole}.Sanitize()+` BYPASSRLS`)
	requireNoError(t, err, "set BYPASSRLS on probe role")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, elevatedRole), capability.ErrInvalidInput, "GrantAppRole BYPASSRLS role")

	// Sequence privileges in the capability schema are never part of the app
	// role contract: USAGE, SELECT or UPDATE (which would allow nextval/setval
	// manipulation of review_seq) are rejected before any REVOKE/GRANT, and
	// the rejected role receives zero grants and keeps its pre-existing state.
	const reviewSeq = "capability.reviews_review_seq_seq"
	sequenceProbes := []struct {
		name      string
		privilege string
		sql       string
	}{
		{"USAGE", "USAGE", `GRANT USAGE ON SEQUENCE ` + reviewSeq + ` TO `},
		{"SELECT", "SELECT", `GRANT SELECT ON SEQUENCE ` + reviewSeq + ` TO `},
		{"UPDATE", "UPDATE", `GRANT UPDATE ON SEQUENCE ` + reviewSeq + ` TO `},
	}
	for _, probe := range sequenceProbes {
		seqRole, _ := env.createAppRole()
		quotedSeqRole := pgx.Identifier{seqRole}.Sanitize()
		_, err = env.ownerPool.Exec(ctx, probe.sql+quotedSeqRole)
		requireNoError(t, err, "grant sequence "+probe.name+" to probe role")
		requireErrorIs(t, env.migrator.GrantAppRole(ctx, seqRole), capability.ErrInvalidInput, "GrantAppRole role with sequence "+probe.name)
		var schemaUsage bool
		requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT has_schema_privilege($1::name, 'capability', 'USAGE')`, seqRole).Scan(&schemaUsage), "check sequence-privileged role not partially provisioned")
		if schemaUsage {
			t.Fatalf("rejected role with sequence %s was partially provisioned with schema USAGE", probe.name)
		}
		var stillHeld bool
		requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT has_sequence_privilege($1::name, $2::text, $3::text)`, seqRole, reviewSeq, probe.privilege).Scan(&stillHeld), "check rejected role state unchanged")
		if !stillHeld {
			t.Fatalf("rejected role with sequence %s had its existing sequence privilege mutated", probe.name)
		}
	}
	// Sequence USAGE inherited through group membership is caught by the
	// closure probe as well.
	seqGroup, _ := env.createAppRole()
	seqMember, _ := env.createAppRole()
	quotedSeqGroup := pgx.Identifier{seqGroup}.Sanitize()
	quotedSeqMember := pgx.Identifier{seqMember}.Sanitize()
	t.Cleanup(func() {
		_, _ = env.ownerPool.Exec(context.Background(), `REVOKE `+quotedSeqGroup+` FROM `+quotedSeqMember)
	})
	_, err = env.ownerPool.Exec(ctx, `GRANT USAGE ON SEQUENCE `+reviewSeq+` TO `+quotedSeqGroup)
	requireNoError(t, err, "grant group sequence USAGE")
	_, err = env.ownerPool.Exec(ctx, `GRANT `+quotedSeqGroup+` TO `+quotedSeqMember)
	requireNoError(t, err, "add member to sequence group")
	requireErrorIs(t, env.migrator.GrantAppRole(ctx, seqMember), capability.ErrInvalidInput, "GrantAppRole member inheriting sequence USAGE")

	// Privilege catalog: exact privilege set on every capability table.
	privChecks := []struct {
		table string
		priv  string
		want  bool
	}{
		{"releases", "SELECT", true}, {"releases", "INSERT", true}, {"releases", "UPDATE", false}, {"releases", "DELETE", false}, {"releases", "TRUNCATE", false},
		{"reviews", "SELECT", true}, {"reviews", "INSERT", true}, {"reviews", "UPDATE", false}, {"reviews", "DELETE", false}, {"reviews", "TRUNCATE", false},
		{"grants", "SELECT", true}, {"grants", "INSERT", true}, {"grants", "UPDATE", false}, {"grants", "DELETE", false}, {"grants", "TRUNCATE", false},
		{"revocations", "SELECT", true}, {"revocations", "INSERT", true}, {"revocations", "UPDATE", false}, {"revocations", "DELETE", false}, {"revocations", "TRUNCATE", false},
		{"schema_migrations", "SELECT", true}, {"schema_migrations", "INSERT", false}, {"schema_migrations", "UPDATE", false}, {"schema_migrations", "DELETE", false},
	}
	for _, pc := range privChecks {
		var got bool
		err := env.ownerPool.QueryRow(ctx, `SELECT has_table_privilege($1, $2, $3)`, roleName, "capability."+pc.table, pc.priv).Scan(&got)
		requireNoError(t, err, "has_table_privilege "+pc.table+" "+pc.priv)
		if got != pc.want {
			t.Fatalf("has_table_privilege(%q, capability.%s, %s) = %v, want %v", roleName, pc.table, pc.priv, got, pc.want)
		}
	}
	for _, schemaPriv := range []struct {
		priv string
		want bool
	}{{"USAGE", true}, {"CREATE", false}} {
		var got bool
		err := env.ownerPool.QueryRow(ctx, `SELECT has_schema_privilege($1, 'capability', $2)`, roleName, schemaPriv.priv).Scan(&got)
		requireNoError(t, err, "has_schema_privilege "+schemaPriv.priv)
		if got != schemaPriv.want {
			t.Fatalf("has_schema_privilege(%q, capability, %s) = %v, want %v", roleName, schemaPriv.priv, got, schemaPriv.want)
		}
	}

	// Open the Store with the app role: CheckSchema must succeed with the
	// ledger's SELECT-only grant.
	appDSN := dsnWithUserPassword(t, env.dsn, roleName, password)
	appStore, err := capability.Open(ctx, appDSN, capability.WithClock(env.clock.Now))
	requireNoError(t, err, "Open as app role")
	t.Cleanup(appStore.Close)

	// Full governance lifecycle and Authorize through the SELECT/INSERT-only role.
	rel, err := appStore.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "app role RegisterRelease")
	rev, err := appStore.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-app-1", rel))
	requireNoError(t, err, "app role RecordReview")
	if rev.ReviewSeq != 1 {
		t.Fatalf("app-role review seq = %d, want 1", rev.ReviewSeq)
	}
	gr, err := appStore.Grant(ctx, grantorActor, defaultGrantCmd("grant-app-1", rel))
	requireNoError(t, err, "app role Grant")
	dec, err := appStore.Authorize(ctx, runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "app role Authorize")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, string(rel.ReleaseID), string(rev.ReviewID), string(gr.GrantID))

	// Concurrent appends also work as the app role (advisory lock path).
	rv, err := appStore.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-app-grant", GrantID: gr.GrantID, Reason: "app role revokes the grant",
	})
	requireNoError(t, err, "app role RevokeGrant")
	if rv.TargetKind != capability.RevokeTargetGrant || rv.TargetID != string(gr.GrantID) {
		t.Fatalf("app-role revocation = %+v", rv)
	}
	dec, err = appStore.Authorize(ctx, runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "app role Authorize after revoke")
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantRevoked, string(rel.ReleaseID), string(rev.ReviewID), string(gr.GrantID))

	// Direct SQL through a real app-role connection.
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open raw app pool: %v", err)
	}
	t.Cleanup(appPool.Close)
	before := env.factSnapshot()

	// Isolated sequence-privilege probes: the clean app role holds none of
	// USAGE/SELECT/UPDATE on the identity sequence and is denied setval/nextval
	// through its own connection with SQLSTATE 42501 and no sequence change
	// (identity INSERT via RecordReview above worked without them).
	for _, priv := range []string{"USAGE", "SELECT", "UPDATE"} {
		var held bool
		requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT has_sequence_privilege($1::name, 'capability.reviews_review_seq_seq', $2::text)`, roleName, priv).Scan(&held), "check app role sequence "+priv)
		if held {
			t.Fatalf("clean app role unexpectedly holds sequence %s", priv)
		}
	}
	var beforeSeq int64
	requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT last_value FROM capability.reviews_review_seq_seq`).Scan(&beforeSeq), "read sequence before setval probe")
	_, err = appPool.Exec(ctx, `SELECT setval('capability.reviews_review_seq_seq', 777)`)
	requireSQLState(t, err, "42501")
	_, err = appPool.Exec(ctx, `SELECT nextval('capability.reviews_review_seq_seq')`)
	requireSQLState(t, err, "42501")
	var afterSeq int64
	requireNoError(t, env.ownerPool.QueryRow(ctx, `SELECT last_value FROM capability.reviews_review_seq_seq`).Scan(&afterSeq), "read sequence after setval probe")
	if afterSeq != beforeSeq {
		t.Fatalf("sequence last_value changed by rejected app-role calls: %d -> %d", beforeSeq, afterSeq)
	}

	mutations := []struct {
		name string
		sql  string
	}{
		{"update-releases-alias", `UPDATE capability.releases SET display_alias = 'hijacked' WHERE release_id = 'rel-read-v1'`},
		{"update-releases-digest", `UPDATE capability.releases SET release_digest = 'sha256:hijacked' WHERE release_id = 'rel-read-v1'`},
		{"delete-releases", `DELETE FROM capability.releases WHERE release_id = 'rel-read-v1'`},
		{"update-reviews-verdict", `UPDATE capability.reviews SET verdict = 'rejected' WHERE review_id = 'rev-app-1'`},
		{"delete-reviews", `DELETE FROM capability.reviews WHERE review_id = 'rev-app-1'`},
		{"update-grants-scope", `UPDATE capability.grants SET scope = 'scope-hijacked' WHERE grant_id = 'grant-app-1'`},
		{"delete-grants", `DELETE FROM capability.grants WHERE grant_id = 'grant-app-1'`},
		{"update-revocations-reason", `UPDATE capability.revocations SET reason = 'hijacked' WHERE revocation_id = 'rev-app-grant'`},
		{"delete-revocations", `DELETE FROM capability.revocations WHERE revocation_id = 'rev-app-grant'`},
		{"truncate-releases", `TRUNCATE capability.releases CASCADE`},
		{"truncate-reviews", `TRUNCATE capability.reviews CASCADE`},
		{"truncate-grants", `TRUNCATE capability.grants CASCADE`},
		{"truncate-revocations", `TRUNCATE capability.revocations CASCADE`},
		{"create-table-ddl", `CREATE TABLE capability.hijacked (id int)`},
		{"drop-table-ddl", `DROP TABLE capability.reviews`},
		{"update-migration-ledger", `UPDATE capability.schema_migrations SET name = 'hijacked' WHERE version = 1`},
		{"delete-migration-ledger", `DELETE FROM capability.schema_migrations WHERE version = 1`},
		{"insert-migration-ledger", `INSERT INTO capability.schema_migrations (version, name) VALUES (42, 'hijacked')`},
	}
	for _, m := range mutations {
		_, err := appPool.Exec(ctx, m.sql)
		if err == nil {
			t.Fatalf("app role %s unexpectedly succeeded", m.name)
		}
		requireSQLState(t, err, "42501")
		if after := env.factSnapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("app role %s: facts changed after rejected statement", m.name)
		}
	}
	assertFactCounts(t, env, 1, 1, 1, 1)

	// The app role can still SELECT and INSERT (proven above); a fresh direct
	// INSERT of an idempotent-equivalent fact is accepted by privilege checks.
	var n int
	requireNoError(t, appPool.QueryRow(ctx, `SELECT count(*) FROM capability.releases`).Scan(&n), "app role SELECT releases")
	if n != 1 {
		t.Fatalf("app role SELECT releases count = %d, want 1", n)
	}

	// The trigger is the second line of defence: the table owner (which does
	// hold UPDATE/DELETE privileges) is still rejected with SQLSTATE 42501.
	_, err = env.ownerPool.Exec(ctx, `UPDATE capability.grants SET scope = 'owner-hijack' WHERE grant_id = 'grant-app-1'`)
	requireSQLState(t, err, "42501")
	_, err = env.ownerPool.Exec(ctx, `DELETE FROM capability.reviews WHERE review_id = 'rev-app-1'`)
	requireSQLState(t, err, "42501")
	if after := env.factSnapshot(); !reflect.DeepEqual(after, before) {
		t.Fatalf("owner trigger-protected mutations changed facts")
	}
}
