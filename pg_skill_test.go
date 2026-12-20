// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

func baseDigest(fill byte) string {
	return "sha256:" + strings.Repeat(string([]byte{fill}), 64)
}

func baseSkillManifest(fill, version byte) contracts.SkillManifest {
	return contracts.SkillManifest{
		SkillID: "dev.skill", Version: "v" + string([]byte{version}),
		Owner: "dept:qa", Supplier: "dept:supplier", SourceURI: "https://example.test/skills/dev.skill",
		Entry: contracts.SkillEntryFile,
		Files: []contracts.SkillFile{
			{Path: "SKILL.md", SHA256: baseDigest(fill), Bytes: 128},
			{Path: "references/guide.md", SHA256: baseDigest('b'), Bytes: 64},
		},
		Scan: &contracts.SkillScan{
			RuleVersion: "skill-scan-v1", Verdict: contracts.SkillScanAnnotated,
			EvidenceDigest: baseDigest('e'),
		},
	}
}

func baseReleaseManifest(m contracts.SkillManifest) capability.ReleaseManifest {
	digest, err := m.Digest()
	if err != nil {
		panic(err)
	}
	return capability.ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "skill-local", Version: m.Version, ToolName: m.SkillID, Digest: digest,
		},
		ReleaseDigest: digest, CapabilityType: capability.CapabilityTypeSkill,
		CapabilityID: m.SkillID, SourceKind: capability.SourceKindLocal,
		Owner: m.Owner, DisplayAlias: "Dev Skill", Skill: &m,
	}
}

func baseSkillReview(id string, rel capability.Release) capability.RecordReviewCommand {
	digest := rel.Manifest.ReleaseDigest
	snapshot := "content:sha256/abc"
	return capability.RecordReviewCommand{
		ReviewID: contracts.ReviewID(id), ReleaseID: rel.ReleaseID,
		ReleaseDigest: digest, ToolDigest: digest, Verdict: capability.VerdictApproved,
		RuleVersion: "skill-review-v1", EvidenceDigest: digest,
		AssetDigest: &digest, AssetSnapshotRef: &snapshot,
	}
}

func baseIndependentActors() (capability.TrustedActor, capability.TrustedActor, capability.TrustedActor, capability.TrustedActor) {
	registrar := capability.TrustedActor{Subject: "base:registrar", Roles: []string{capability.RoleRegistrar}}
	reviewer := capability.TrustedActor{Subject: "base:reviewer", Roles: []string{capability.RoleReviewer}}
	grantor := capability.TrustedActor{Subject: "base:grantor", Roles: []string{capability.RoleGrantor}}
	revoker := capability.TrustedActor{Subject: "base:revoker", Roles: []string{capability.RoleRevoker}}
	return registrar, reviewer, grantor, revoker
}

func baseSkillGrant(id string, rel capability.Release, subject, scope string) capability.GrantCommand {
	return capability.GrantCommand{
		GrantID: contracts.GrantID(id), SubjectKind: capability.SubjectActor,
		Subject: subject, Scope: scope, Ref: rel.Manifest.Ref, SubKey: capability.SkillSubKey(),
	}
}

func baseSeedGrantedSkill(t *testing.T, env *testEnv) (capability.Release, capability.TrustedActor, capability.TrustedActor, capability.TrustedActor) {
	t.Helper()
	ctx := env.ctx()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-base-skill-v1", Manifest: baseReleaseManifest(baseSkillManifest('a', '1')),
	})
	requireNoError(t, err, "register skill")
	_, err = env.store.RecordReview(ctx, reviewer, baseSkillReview("rev-base-1", rel))
	requireNoError(t, err, "review skill")
	_, err = env.store.Grant(ctx, grantor, baseSkillGrant("grant-base-1", rel, runtimeSubject, runtimeScope))
	requireNoError(t, err, "grant skill")
	return rel, registrar, reviewer, grantor
}

func TestSkillLifecycleAndRestart(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseSeedGrantedSkill(t, env)
	dec, err := env.store.AuthorizeSkill(ctx, runtimeCaller(), rel.Manifest.Ref, "")
	requireNoError(t, err, "authorize skill")
	if !dec.Allowed || dec.Reason != contracts.AuthorizationReasonAllowed || dec.GrantID != "grant-base-1" || dec.ReviewID != "rev-base-1" {
		t.Fatalf("allowed skill decision = %+v", dec)
	}
	denials := []struct {
		name   string
		caller contracts.TrustedCaller
		ref    contracts.CapabilityToolRef
		subKey string
		reason contracts.AuthorizationReason
	}{
		{"scope", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: "other"}, rel.Manifest.Ref, "", contracts.AuthorizationReasonGrantMissing},
		{"subject", contracts.TrustedCaller{Subject: "other", Roles: []string{"agent-runtime"}, Scope: runtimeScope}, rel.Manifest.Ref, "", contracts.AuthorizationReasonGrantMissing},
		{"version", runtimeCaller(), contracts.CapabilityToolRef{ServerID: "skill-local", Version: "v9", ToolName: "dev.skill", Digest: rel.Manifest.Ref.Digest}, "", contracts.AuthorizationReasonReleaseUnknown},
		{"digest", runtimeCaller(), contracts.CapabilityToolRef{ServerID: "skill-local", Version: "v1", ToolName: "dev.skill", Digest: baseDigest('f')}, "", contracts.AuthorizationReasonReleaseUnknown},
		{"subkey", runtimeCaller(), rel.Manifest.Ref, "tool:dev.skill", contracts.AuthorizationReasonInputInvalid},
	}
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			got, err := env.store.AuthorizeSkill(ctx, tc.caller, tc.ref, tc.subKey)
			requireNoError(t, err, "deny skill")
			if got.Allowed || got.Reason != tc.reason {
				t.Fatalf("decision = %+v want reason %s", got, tc.reason)
			}
		})
	}
	restarted, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now), capability.WithAuditSink(env.audit))
	requireNoError(t, err, "reopen capability store")
	t.Cleanup(restarted.Close)
	gotRel, found, err := restarted.GetSkillRelease(ctx, rel.Manifest.Ref)
	requireNoError(t, err, "read skill release after restart")
	if !found || gotRel.ReleaseID != rel.ReleaseID || gotRel.Manifest.Skill == nil || gotRel.Manifest.Skill.Scan == nil {
		t.Fatalf("restarted skill release = %+v found=%v", gotRel, found)
	}
	gotDec, err := restarted.AuthorizeSkill(ctx, runtimeCaller(), rel.Manifest.Ref, "")
	requireNoError(t, err, "authorize after restart")
	if !gotDec.Allowed {
		t.Fatalf("restart decision = %+v", gotDec)
	}
	_, revoker, _, _ := baseIndependentActors()
	_, err = restarted.RevokeRelease(ctx, capability.TrustedActor{Subject: revoker.Subject, Roles: []string{capability.RoleRevoker}},
		capability.RevokeReleaseCommand{RevocationID: "revoke-base-1", ReleaseID: rel.ReleaseID, Reason: "test"})
	requireNoError(t, err, "revoke skill release")
	revoked, err := restarted.AuthorizeSkill(ctx, runtimeCaller(), rel.Manifest.Ref, "")
	requireNoError(t, err, "authorize revoked skill")
	if revoked.Allowed || revoked.Reason != contracts.AuthorizationReasonReleaseRevoked {
		t.Fatalf("revoked decision = %+v", revoked)
	}
}

func TestSkillIndependentApprovalAndSelfGrant(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-base-ind", Manifest: baseReleaseManifest(baseSkillManifest('c', '1')),
	})
	requireNoError(t, err, "register skill")
	if _, err := env.store.Grant(ctx, grantor, baseSkillGrant("g-before-review", rel, runtimeSubject, runtimeScope)); !errors.Is(err, capability.ErrIndependentApprovalRequired) {
		t.Fatalf("grant before review error = %v, want ErrIndependentApprovalRequired", err)
	}
	doubleRoleReviewer := capability.TrustedActor{Subject: reviewer.Subject, Roles: []string{capability.RoleReviewer, capability.RoleGrantor}}
	selfReviewer := capability.TrustedActor{Subject: registrar.Subject, Roles: []string{capability.RoleReviewer}}
	if _, err := env.store.RecordReview(ctx, selfReviewer, baseSkillReview("rev-base-self", rel)); !errors.Is(err, capability.ErrSelfReview) {
		t.Fatalf("self-review error = %v, want ErrSelfReview", err)
	}
	_, err = env.store.RecordReview(ctx, reviewer, baseSkillReview("rev-base-ind", rel))
	requireNoError(t, err, "review skill")
	if _, err := env.store.Grant(ctx, capability.TrustedActor{Subject: registrar.Subject, Roles: []string{capability.RoleGrantor}}, baseSkillGrant("g-registrant", rel, runtimeSubject, runtimeScope)); !errors.Is(err, capability.ErrGrantorNotIndependent) {
		t.Fatalf("registrant grant error = %v, want ErrGrantorNotIndependent", err)
	}
	if _, err := env.store.Grant(ctx, doubleRoleReviewer, baseSkillGrant("g-reviewer", rel, runtimeSubject, runtimeScope)); !errors.Is(err, capability.ErrGrantorNotIndependent) {
		t.Fatalf("reviewer grant error = %v, want ErrGrantorNotIndependent", err)
	}
	if _, err := env.store.Grant(ctx, capability.TrustedActor{Subject: "base:grantor", Roles: []string{capability.RoleGrantor}}, baseSkillGrant("g-self", rel, "base:grantor", runtimeScope)); !errors.Is(err, capability.ErrSelfGrant) {
		t.Fatalf("self-grant error = %v, want ErrSelfGrant", err)
	}
	if _, err := env.store.Grant(ctx, capability.TrustedActor{Subject: "base:grantor", Roles: []string{capability.RoleGrantor}}, baseSkillGrant("g-ok", rel, runtimeSubject, runtimeScope)); err != nil {
		t.Fatalf("independent grant failed: %v", err)
	}
	deniedCount := env.count("skill_grants")
	if deniedCount != 1 {
		t.Fatalf("skill_grants count = %d, want 1 (all refusals must write nothing)", deniedCount)
	}
}

func TestSkillDBGuardsRejectDirectBypass(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-base-db", Manifest: baseReleaseManifest(baseSkillManifest('d', '1')),
	})
	requireNoError(t, err, "register skill")
	beforeReview := `INSERT INTO capability.skill_grants
		(grant_id, subject_kind, subject, scope, server_id, version, skill_id, skill_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-before-review', 'actor', 'service:agent', 'scope-alpha', 'skill-local', 'v1', 'dev.skill', $1, '',
		 'base:grantor', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, beforeReview, rel.Manifest.Ref.Digest)
	if sqlState(err) != "23514" {
		t.Fatalf("direct skill grant without review error=%v, want 23514", err)
	}
	_, err = env.store.RecordReview(ctx, capability.TrustedActor{Subject: reviewer.Subject, Roles: []string{capability.RoleReviewer}},
		baseSkillReview("rev-base-db", rel))
	requireNoError(t, err, "review skill")
	_, err = env.ownerPool.Exec(ctx, `INSERT INTO capability.skill_reviews
		(review_id, release_id, release_digest, tool_digest, asset_digest, source_kind, owner,
		 reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('raw-skill-self-review', $1, $2, $2, $2, 'local', $3, $4, ARRAY['capability-reviewer'],
		 'approved', 'rule-v1', $2, now())`, rel.ReleaseID, rel.Manifest.Ref.Digest, rel.Manifest.Owner, registrar.Subject)
	if sqlState(err) != "23514" {
		t.Fatalf("direct skill self-review error=%v, want 23514", err)
	}
	badGrantors := []struct {
		name, actor, id string
	}{
		{"registrant", registrar.Subject, "raw-registrant"},
		{"reviewer", reviewer.Subject, "raw-reviewer"},
	}
	for _, tc := range badGrantors {
		_, err = env.ownerPool.Exec(ctx, `INSERT INTO capability.skill_grants
			(grant_id, subject_kind, subject, scope, server_id, version, skill_id, skill_digest, sub_key,
			 granted_by_actor, granted_by_roles, granted_at)
			VALUES ($1, 'actor', 'service:agent', 'scope-alpha', 'skill-local', 'v1', 'dev.skill', $2, '',
			 $3, ARRAY['capability-grantor'], now())`, tc.id, rel.Manifest.Ref.Digest, tc.actor)
		if sqlState(err) != "23514" {
			t.Fatalf("direct %s grant error=%v, want 23514", tc.name, err)
		}
	}
	_, err = env.store.Grant(ctx, capability.TrustedActor{Subject: grantor.Subject, Roles: []string{capability.RoleGrantor}},
		baseSkillGrant("g-base-db", rel, runtimeSubject, runtimeScope))
	requireNoError(t, err, "independent grant")
	if got := env.count("skill_grants"); got != 1 {
		t.Fatalf("skill_grants count = %d, want 1", got)
	}
}

func TestPureIncrementalV2UpgradeAndRollback(t *testing.T) {
	db := newTestDatabase(t)
	ctx := context.Background()
	migs, err := capability.Migrations()
	requireNoError(t, err, "list migrations")
	requireNoError(t, applyMigrationsThrough(ctx, db, migs, 2), "apply v2 schema")
	seedV2ToolFacts(t, ctx, db)
	beforeConstraints := schemaSignature(t, ctx, db, "v2")
	first, err := capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "upgrade v2 to v3")
	if first.PreviousVersion != 2 || first.Version != 3 || len(first.Applied) != 1 {
		t.Fatalf("upgrade result = %+v", first)
	}
	store, err := capability.Open(ctx, db.dsn)
	requireNoError(t, err, "open after upgrade")
	requireNoError(t, assertToolAuthorized(ctx, store), "tool authorization after upgrade")
	toolCounts := tableCounts(t, ctx, db, []string{"releases", "reviews", "grants", "revocations"})
	if toolCounts != [4]int{1, 1, 1, 0} {
		t.Fatalf("tool counts after upgrade = %v", toolCounts)
	}
	store.Close()
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback SQL")
	_, err = db.ownerPool.Exec(ctx, string(rollback))
	requireNoError(t, err, "rollback v3 to v2")
	var version int64
	requireNoError(t, db.ownerPool.QueryRow(ctx, `SELECT max(version) FROM capability.schema_migrations`).Scan(&version), "read rolled back version")
	if version != 2 {
		t.Fatalf("rolled back schema version = %d, want 2", version)
	}
	if got := schemaSignature(t, ctx, db, "v2"); got != beforeConstraints {
		t.Fatalf("v2 schema changed by upgrade/rollback:\nbefore=%s\nafter=%s", beforeConstraints, got)
	}
	if got := tableCounts(t, ctx, db, []string{"releases", "reviews", "grants", "revocations"}); got != [4]int{1, 1, 1, 0} {
		t.Fatalf("tool counts after rollback = %v", got)
	}
	again, err := capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "re-upgrade v2 to v3")
	if again.PreviousVersion != 2 || again.Version != 3 || len(again.Applied) != 1 {
		t.Fatalf("re-upgrade result = %+v", again)
	}
	reopened, err := capability.Open(ctx, db.dsn)
	requireNoError(t, err, "open after re-upgrade")
	t.Cleanup(reopened.Close)
	requireNoError(t, assertToolAuthorized(ctx, reopened), "tool authorization after re-upgrade")
}

func applyMigrationsThrough(ctx context.Context, db *testDatabase, migs []capability.Migration, through int64) error {
	_, err := db.ownerPool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS capability`)
	if err != nil {
		return err
	}
	_, err = db.ownerPool.Exec(ctx, `CREATE TABLE IF NOT EXISTS capability.schema_migrations (
		version bigint PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`)
	if err != nil {
		return err
	}
	for _, mig := range migs {
		if mig.Version > through {
			break
		}
		if err := pgx.BeginFunc(ctx, db.ownerPool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, mig.SQL); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO capability.schema_migrations (version, name) VALUES ($1, $2)`, mig.Version, mig.Name)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func seedV2ToolFacts(t *testing.T, ctx context.Context, db *testDatabase) {
	t.Helper()
	_, err := db.ownerPool.Exec(ctx, `INSERT INTO capability.releases
		(release_id, capability_type, capability_id, version, server_id, tool_name, tool_digest, release_digest,
		 source_kind, owner, display_alias, registered_by_actor, registered_by_roles, registered_at)
		VALUES ('rel-v2-read', 'tool', 'read_file', 'v1', 'builtin', 'read_file', 'sha256:tool-read-v1',
		 'sha256:release-read-v1', 'builtin', 'vera-agent', 'Read File', 'service:registrar',
		 ARRAY['capability-registrar'], '2026-12-16T09:00:00Z')`)
	requireNoError(t, err, "seed v2 release")
	_, err = db.ownerPool.Exec(ctx, `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor, reviewer_roles,
		 verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('rev-v2-read', 'rel-v2-read', 'sha256:release-read-v1', 'sha256:tool-read-v1', 'builtin',
		 'vera-agent', 'service:reviewer', ARRAY['capability-reviewer'], 'approved', 'rule-1', 'sha256:evidence-1',
		 '2026-12-16T09:00:00Z')`)
	requireNoError(t, err, "seed v2 review")
	_, err = db.ownerPool.Exec(ctx, `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('grant-v2-read', 'actor', 'service:agent', 'scope-alpha', 'builtin', 'v1', 'read_file',
		 'sha256:tool-read-v1', 'tool:read_file', 'service:grantor', ARRAY['capability-grantor'], '2026-12-16T09:00:00Z')`)
	requireNoError(t, err, "seed v2 grant")
}

func assertToolAuthorized(ctx context.Context, store *capability.Store) error {
	ref := contracts.CapabilityToolRef{ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "sha256:tool-read-v1"}
	dec, err := store.Authorize(ctx, contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"agent-runtime"}, Scope: "scope-alpha"}, ref, capability.ToolSubKey("read_file"))
	if err != nil {
		return err
	}
	if !dec.Allowed || dec.GrantID != "grant-v2-read" {
		return errors.New("v2 tool authorization no longer allowed after migration")
	}
	return nil
}

func schemaSignature(t *testing.T, ctx context.Context, db *testDatabase, label string) string {
	t.Helper()
	// Structure signature excludes the additive ledger row; upgrade+rollback must
	// leave the v2 constraints/triggers/functions and data identical.
	rows, err := db.ownerPool.Query(ctx, `SELECT 'constraint:' || conname || ':' || pg_get_constraintdef(oid)
		FROM pg_constraint WHERE connamespace = 'capability'::regnamespace
		UNION ALL
		SELECT 'trigger:' || tgname || ':' || tgrelid::regclass::text
		FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN (
			SELECT oid FROM pg_class WHERE relnamespace = 'capability'::regnamespace AND relkind = 'r'
			AND relname IN ('releases','reviews','grants','revocations'))
		UNION ALL
		SELECT 'table:' || table_name FROM information_schema.tables
		WHERE table_schema = 'capability' AND table_name IN ('releases','reviews','grants','revocations')
		ORDER BY 1`)
	requireNoError(t, err, "schema signature query")
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		requireNoError(t, rows.Scan(&line), "scan schema signature")
		lines = append(lines, line)
	}
	requireNoError(t, rows.Err(), "iterate schema signature")
	_ = label
	return strings.Join(lines, "\n")
}

func tableCounts(t *testing.T, ctx context.Context, db *testDatabase, tables []string) [4]int {
	t.Helper()
	var out [4]int
	for i, table := range tables {
		requireNoError(t, db.ownerPool.QueryRow(ctx, `SELECT count(*) FROM capability.`+table).Scan(&out[i]), "count "+table)
	}
	return out
}
