// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/jackc/pgx/v5"
)

func rollRawSkillInsert(ctx context.Context, tx pgx.Tx, releaseID string, manifest capability.ReleaseManifest) error {
	skill := manifest.Skill
	encoded, err := json.Marshal(skill)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO capability.skill_releases
		(release_id, skill_id, version, server_id, skill_digest, owner, supplier, source_uri, source_kind,
		 scan_rule_version, scan_verdict, scan_evidence_digest, skill_manifest, display_alias,
		 registered_by_actor, registered_by_roles, registered_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'local',$9,$10,$11,$12::jsonb,NULL,'roll:raw',
		 ARRAY['capability-registrar'],now())`,
		releaseID, skill.SkillID, skill.Version, manifest.Ref.ServerID, manifest.Ref.Digest,
		skill.Owner, skill.Supplier, skill.SourceURI, skill.Scan.RuleVersion, skill.Scan.Verdict,
		skill.Scan.EvidenceDigest, encoded)
	return err
}

func TestGovernanceDeniedAuditErrorNotSwallowed(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-roll-deny", Manifest: govSkillManifest("deny.skill", "v1", 'a'),
	})
	requireNoError(t, err, "register skill")
	auditFailure := errors.New("injected denial audit failure")
	env.audit.fail = auditFailure
	_, err = env.store.Grant(ctx, grantor, baseSkillGrant("g-roll-deny", rel, runtimeSubject, runtimeScope))
	if !errors.Is(err, capability.ErrIndependentApprovalRequired) || !errors.Is(err, auditFailure) {
		t.Fatalf("grant denial error=%v want joined approval + audit failure", err)
	}
	// Early role denial must also emit audit and propagate an audit error.
	_, err = env.store.RecordReview(ctx, capability.TrustedActor{Subject: "roll:wrong-role", Roles: []string{"agent-runtime"}},
		baseSkillReview("rev-roll-deny", rel))
	if !errors.Is(err, capability.ErrMissingRole) || !errors.Is(err, auditFailure) {
		t.Fatalf("role denial error=%v want joined MissingRole + audit failure", err)
	}
	if got := env.count("skill_grants"); got != 0 {
		t.Fatalf("skill_grants=%d want 0", got)
	}
	if got := env.count("skill_reviews"); got != 0 {
		t.Fatalf("skill_reviews=%d want 0", got)
	}
	env.audit.fail = nil
	_ = reviewer
}

func TestRollbackWaitsForInFlightWriterAndRefusesCommittedFact(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	manifest := govSkillManifest("roll.race", "v1", 'b')
	tx, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin writer tx")
	if err := rollRawSkillInsert(ctx, tx, "rel-roll-inflight", manifest); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback")
	errCh := make(chan error, 1)
	go func() {
		_, err := env.ownerPool.Exec(ctx, string(rollback))
		errCh <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			_ = tx.Rollback(ctx)
			t.Fatalf("rollback finished before writer commit: %v", err)
		default:
		}
		var waiting int
		if err := env.ownerPool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err == nil && waiting > 0 {
			blocked = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !blocked {
		_ = tx.Rollback(ctx)
		t.Fatal("rollback did not block on the in-flight skill writer")
	}
	requireNoError(t, tx.Commit(ctx), "commit in-flight skill fact")
	err = <-errCh
	if sqlState(err) != "2BP01" {
		t.Fatalf("rollback after committed writer error=%v want SQLSTATE 2BP01", err)
	}
	if got := env.count("skill_releases"); got != 1 {
		t.Fatalf("committed skill fact lost: skill_releases=%d want 1", got)
	}
	requireNoError(t, env.store.CheckSchema(ctx), "schema remains v3 after refused concurrent rollback")
}

func TestRollbackLockFirstBlocksWriterAndDrops(t *testing.T) {
	db := newTestDatabase(t)
	ctx := context.Background()
	_, err := capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "migrate v3")
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback")
	script := strings.Replace(string(rollback), "IN ACCESS EXCLUSIVE MODE;",
		"IN ACCESS EXCLUSIVE MODE;\nSELECT pg_sleep(0.6);", 1)
	if script == string(rollback) {
		t.Fatal("sleep injection point not found in rollback script")
	}
	rollbackErr := make(chan error, 1)
	go func() {
		_, err := db.ownerPool.Exec(ctx, script)
		rollbackErr <- err
	}()
	// Wait until the rollback transaction actually holds the exclusive lock.
	deadline := time.Now().Add(3 * time.Second)
	locked := false
	for time.Now().Before(deadline) {
		var held int
		if err := db.ownerPool.QueryRow(ctx, `SELECT count(*) FROM pg_locks l
			JOIN pg_class c ON c.oid = l.relation
			WHERE l.locktype = 'relation' AND l.granted
			  AND c.relname = 'skill_releases' AND c.relnamespace = 'capability'::regnamespace
			  AND l.mode = 'AccessExclusiveLock'`).Scan(&held); err == nil && held > 0 {
			locked = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !locked {
		t.Fatal("rollback never acquired exclusive skill table lock")
	}
	writerErr := make(chan error, 1)
	manifest := govSkillManifest("roll.blocked", "v1", 'c')
	go func() {
		tx, err := db.ownerPool.Begin(ctx)
		if err != nil {
			writerErr <- err
			return
		}
		if err := rollRawSkillInsert(ctx, tx, "rel-roll-blocked", manifest); err != nil {
			_ = tx.Rollback(ctx)
			writerErr <- err
			return
		}
		writerErr <- tx.Commit(ctx)
	}()
	select {
	case err := <-writerErr:
		t.Fatalf("writer was not blocked by rollback lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	requireNoError(t, <-rollbackErr, "rollback while writer blocked")
	if err := <-writerErr; err == nil {
		t.Fatal("writer committed a fact after rollback dropped the tables")
	}
	var table *string
	requireNoError(t, db.ownerPool.QueryRow(ctx, `SELECT to_regclass('capability.skill_releases')::text`).Scan(&table), "check skill table")
	if table != nil {
		t.Fatalf("skill_releases table still exists after rollback-first ordering")
	}
}

func TestRollbackAndReupgradeWithRealAppRole(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	env.seedAllowed()
	appRole, password := env.createAppRole()
	requireNoError(t, env.migrator.GrantAppRole(ctx, appRole), "grant app role on v3")
	appDSN := dsnWithUserPassword(t, env.dsn, appRole, password)
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback")
	_, err = env.ownerPool.Exec(ctx, string(rollback))
	requireNoError(t, err, "owner rollback on empty skill schema")
	appConn, err := pgx.Connect(ctx, appDSN)
	requireNoError(t, err, "connect app role on v2 schema")
	var releaseCount int
	requireNoError(t, appConn.QueryRow(ctx, `SELECT count(*) FROM capability.releases`).Scan(&releaseCount), "app role reads v2 releases")
	if releaseCount != 1 {
		t.Fatalf("app role v2 release count=%d want 1", releaseCount)
	}
	if _, err := appConn.Exec(ctx, `SELECT count(*) FROM capability.skill_releases`); err == nil {
		t.Fatal("skill_releases still queryable by app role after rollback")
	}
	requireNoError(t, appConn.Close(ctx), "close app role v2 conn")
	requireNoError(t, env.migrator.GrantAppRole(ctx, appRole), "grant app role on rolled-back v2 schema")
	_, err = capability.Migrate(ctx, env.dsn)
	requireNoError(t, err, "owner re-upgrade to v3")
	requireNoError(t, env.migrator.GrantAppRole(ctx, appRole), "grant app role on re-upgraded v3")
	appStore, err := capability.Open(ctx, appDSN, capability.WithAuditSink(env.audit))
	requireNoError(t, err, "app role Open on v3 schema")
	t.Cleanup(appStore.Close)
	dec, err := appStore.Authorize(ctx, runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "app role old tool authorize")
	if !dec.Allowed {
		t.Fatalf("app role tool authorize=%+v want allowed", dec)
	}
	registrar := capability.TrustedActor{Subject: "roll:app-registrar", Roles: []string{capability.RoleRegistrar}}
	_, err = appStore.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-roll-app-role", Manifest: govSkillManifest("approle.skill", "v1", 'd'),
	})
	requireNoError(t, err, "app role skill register/outbox after re-upgrade")
}

func rollRace2(ctx context.Context, first func() error, second func() error) [2]error {
	var wg sync.WaitGroup
	results := [2]error{}
	start := make(chan struct{})
	wg.Add(2)
	go func() { defer wg.Done(); <-start; results[0] = first() }()
	go func() { defer wg.Done(); <-start; results[1] = second() }()
	close(start)
	wg.Wait()
	return results
}

func rollOneSuccessOneConflict(t *testing.T, label string, results [2]error) {
	t.Helper()
	success, conflict := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, capability.ErrConflict):
			conflict++
		default:
			t.Fatalf("%s unexpected non-conflict error: %v", label, err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("%s success=%d conflict=%d results=%v want 1/1", label, success, conflict, results)
	}
}

func TestConcurrentReviewGrantRevocationConflicts(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, _, _ := baseIndependentActors()
	toolRel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-roll-tool-race", Manifest: govToolManifest("builtin", "v1", "race_tool"),
	})
	requireNoError(t, err, "register tool")
	skillRel := govRegisterSkill(t, env, "rel-roll-skill-race", govSkillManifest("race.skill", "v1", 'e'))
	// Review race: one shared review id, one tool target and one skill target.
	toolReview := defaultReviewCmd("roll-race-review", toolRel)
	skillReview := baseSkillReview("roll-race-review", skillRel)
	results := rollRace2(ctx,
		func() error { _, err := env.store.RecordReview(ctx, reviewer, toolReview); return err },
		func() error { _, err := env.store.RecordReview(ctx, reviewer, skillReview); return err },
	)
	rollOneSuccessOneConflict(t, "review", results)
	// Seed independent reviews, then race a shared grant id across tool/skill.
	_, err = env.store.RecordReview(ctx, reviewer, defaultReviewCmd("rev-roll-tool-g", toolRel))
	requireNoError(t, err, "tool review for grant race")
	_, err = env.store.RecordReview(ctx, reviewer, baseSkillReview("rev-roll-skill-g", skillRel))
	requireNoError(t, err, "skill review for grant race")
	raceGrantor := capability.TrustedActor{Subject: "roll:grantor", Roles: []string{capability.RoleGrantor}}
	toolGrant := capability.GrantCommand{GrantID: "roll-race-grant", SubjectKind: capability.SubjectActor, Subject: runtimeSubject,
		Scope: runtimeScope, Ref: toolRel.Manifest.Ref, SubKey: capability.ToolSubKey("race_tool")}
	skillGrant := capability.GrantCommand{GrantID: "roll-race-grant", SubjectKind: capability.SubjectActor, Subject: runtimeSubject,
		Scope: runtimeScope, Ref: skillRel.Manifest.Ref, SubKey: capability.SkillSubKey()}
	results = rollRace2(ctx,
		func() error { _, err := env.store.Grant(ctx, raceGrantor, toolGrant); return err },
		func() error { _, err := env.store.Grant(ctx, raceGrantor, skillGrant); return err },
	)
	rollOneSuccessOneConflict(t, "grant", results)
	// Seed separate grants, then race one revocation id across tool/skill grants.
	_, err = env.store.Grant(ctx, raceGrantor, capability.GrantCommand{GrantID: "roll-tool-grant-rv", SubjectKind: capability.SubjectActor,
		Subject: runtimeSubject, Scope: runtimeScope, Ref: toolRel.Manifest.Ref, SubKey: capability.ToolSubKey("race_tool")})
	requireNoError(t, err, "seed tool grant")
	_, err = env.store.Grant(ctx, capability.TrustedActor{Subject: "roll:grantor2", Roles: []string{capability.RoleGrantor}},
		baseSkillGrant("roll-skill-grant-rv", skillRel, runtimeSubject, runtimeScope))
	requireNoError(t, err, "seed skill grant")
	revoker := capability.TrustedActor{Subject: "roll:revoker", Roles: []string{capability.RoleRevoker}}
	results = rollRace2(ctx,
		func() error {
			_, err := env.store.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "roll-race-revoke", GrantID: "roll-tool-grant-rv", Reason: "race"})
			return err
		},
		func() error {
			_, err := env.store.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "roll-race-revoke", GrantID: "roll-skill-grant-rv", Reason: "race"})
			return err
		},
	)
	rollOneSuccessOneConflict(t, "revoke-grant", results)
	// Release revocation race with one shared revocation id.
	results = rollRace2(ctx,
		func() error {
			_, err := env.store.RevokeRelease(ctx, revoker, capability.RevokeReleaseCommand{RevocationID: "roll-race-revoke-rel", ReleaseID: toolRel.ReleaseID, Reason: "race"})
			return err
		},
		func() error {
			_, err := env.store.RevokeRelease(ctx, revoker, capability.RevokeReleaseCommand{RevocationID: "roll-race-revoke-rel", ReleaseID: skillRel.ReleaseID, Reason: "race"})
			return err
		},
	)
	rollOneSuccessOneConflict(t, "revoke-release", results)
	_ = reflect.DeepEqual
}
