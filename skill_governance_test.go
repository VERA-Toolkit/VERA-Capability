// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

func govSkillManifest(skillID, version string, fill byte) capability.ReleaseManifest {
	m := baseSkillManifest(fill, '1')
	m.SkillID = skillID
	m.Version = version
	return baseReleaseManifest(m)
}

func govRegisterSkill(t *testing.T, env *testEnv, releaseID string, manifest capability.ReleaseManifest) capability.Release {
	t.Helper()
	registrar, _, _, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(env.ctx(), registrar, capability.RegisterReleaseCommand{
		ReleaseID: contracts.ReleaseID(releaseID), Manifest: manifest,
	})
	requireNoError(t, err, "register skill "+releaseID)
	return rel
}

func govSeedApprovedSkill(t *testing.T, env *testEnv, releaseID, skillID, version string, fill byte) (capability.Release, capability.TrustedActor, capability.TrustedActor) {
	t.Helper()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(env.ctx(), registrar, capability.RegisterReleaseCommand{
		ReleaseID: contracts.ReleaseID(releaseID), Manifest: govSkillManifest(skillID, version, fill),
	})
	requireNoError(t, err, "register skill "+releaseID)
	_, err = env.store.RecordReview(env.ctx(), reviewer, baseSkillReview("rev-"+releaseID, rel))
	requireNoError(t, err, "review skill "+releaseID)
	return rel, reviewer, grantor
}

func govGrantSkill(t *testing.T, env *testEnv, rel capability.Release, grantID, subject, scope string) {
	t.Helper()
	_, _, grantor, _ := baseIndependentActors()
	_, err := env.store.Grant(env.ctx(), grantor, baseSkillGrant(grantID, rel, subject, scope))
	requireNoError(t, err, "grant "+grantID)
}

func govToolManifest(server, version, toolName string) capability.ReleaseManifest {
	m := defaultManifest()
	m.Ref = contracts.CapabilityToolRef{ServerID: server, Version: version, ToolName: toolName, Digest: "sha256:tool-" + toolName + "-" + version}
	m.CapabilityID = toolName
	m.ReleaseDigest = "sha256:release-" + toolName + "-" + version
	return m
}

func TestCrossTableReleaseCollisions(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, _, _, _ := baseIndependentActors()
	toolRel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-tool-1", Manifest: govToolManifest("builtin", "v1", "read_file")})
	requireNoError(t, err, "register tool")
	// skill cannot reuse the tool release id
	_, err = env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: toolRel.ReleaseID, Manifest: govSkillManifest("dev.skill", "v1", 'a')})
	if !errors.Is(err, capability.ErrConflict) {
		t.Fatalf("skill reuse of tool release_id error=%v want ErrConflict", err)
	}
	// skill cannot reuse the tool natural key (server_id, version, tool_name)
	colliding := govSkillManifest("read_file", "v1", 'b')
	colliding.Ref.ServerID = "builtin"
	_, err = env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-skill-collide", Manifest: colliding})
	if err == nil {
		t.Fatal("skill reuse of tool natural key must fail")
	}
	if got := env.count("skill_releases"); got != 0 {
		t.Fatalf("skill_releases count=%d want 0 after collisions", got)
	}
	// tool cannot reuse an existing skill release id or natural key
	skillRel := govRegisterSkill(t, env, "rel-skill-1", govSkillManifest("dev.skill", "v1", 'c'))
	_, err = env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: skillRel.ReleaseID, Manifest: govToolManifest("builtin", "v2", "other_tool")})
	if !errors.Is(err, capability.ErrConflict) {
		t.Fatalf("tool reuse of skill release_id error=%v want ErrConflict", err)
	}
	_, err = env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-tool-natural", Manifest: govToolManifest("skill-local", "v1", "dev.skill")})
	if err == nil {
		t.Fatal("tool reuse of skill natural key must fail")
	}
}

func TestCrossTableReviewGrantRevocationCollisions(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, grantor, revoker := baseIndependentActors()
	toolRel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-tool-x", Manifest: govToolManifest("builtin", "v1", "read_file")})
	requireNoError(t, err, "register tool")
	skillRel := govRegisterSkill(t, env, "rel-skill-x", govSkillManifest("dev.skill", "v1", 'd'))
	// review id collision in both directions
	_, err = env.store.RecordReview(ctx, reviewer, defaultReviewCmd("shared-review-id", toolRel))
	requireNoError(t, err, "tool review")
	if _, err := env.store.RecordReview(ctx, reviewer, baseSkillReview("shared-review-id", skillRel)); err == nil {
		t.Fatal("skill review id colliding with tool review must fail")
	}
	_, err = env.store.RecordReview(ctx, reviewer, baseSkillReview("rev-skill-own", skillRel))
	requireNoError(t, err, "skill review")
	if _, err := env.store.RecordReview(ctx, reviewer, defaultReviewCmd("rev-skill-own", toolRel)); err == nil {
		t.Fatal("tool review id colliding with skill review must fail")
	}
	// grant id collision in both directions
	_, err = env.store.Grant(ctx, grantor, defaultGrantCmd("shared-grant-id", toolRel))
	requireNoError(t, err, "tool grant")
	skillGrant := baseSkillGrant("shared-grant-id", skillRel, runtimeSubject, runtimeScope)
	if _, err := env.store.Grant(ctx, grantor, skillGrant); err == nil {
		t.Fatal("skill grant id colliding with tool grant must fail")
	}
	govGrantSkill(t, env, skillRel, "grant-skill-own", runtimeSubject, runtimeScope)
	toolGrant := defaultGrantCmd("grant-skill-own", toolRel)
	if _, err := env.store.Grant(ctx, grantor, toolGrant); err == nil {
		t.Fatal("tool grant id colliding with skill grant must fail")
	}
	// revocation id collision: tool revokes its grant, skill cannot reuse that id
	_, err = env.store.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "shared-revoke-id", GrantID: contracts.GrantID(toolGrant.GrantID), Reason: "tool revoke"})
	requireNoError(t, err, "tool revoke")
	if _, err := env.store.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "shared-revoke-id", GrantID: "grant-skill-own", Reason: "skill revoke"}); err == nil {
		t.Fatal("skill revocation id colliding with tool revocation must fail")
	}
}

func govRaceRegister(env *testEnv, releaseID string, manifest capability.ReleaseManifest, start <-chan struct{}) error {
	registrar, _, _, _ := baseIndependentActors()
	<-start
	_, err := env.store.RegisterRelease(context.Background(), registrar, capability.RegisterReleaseCommand{
		ReleaseID: contracts.ReleaseID(releaseID), Manifest: manifest,
	})
	return err
}

func TestConcurrentToolSkillRegisterOneWins(t *testing.T) {
	env := newTestEnv(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		results[0] = govRaceRegister(env, "race-id", govToolManifest("builtin", "v1", "race_tool"), start)
	}()
	go func() {
		defer wg.Done()
		results[1] = govRaceRegister(env, "race-id", govSkillManifest("race.skill", "v1", 'e'), start)
	}()
	close(start)
	wg.Wait()
	success := 0
	for _, err := range results {
		if err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("same release_id race success=%d results=%v want exactly one winner", success, results)
	}
	if env.count("releases")+env.count("skill_releases") != 1 {
		t.Fatalf("race left releases=%d skill_releases=%d want total 1", env.count("releases"), env.count("skill_releases"))
	}
	// natural key race with different release ids
	start2 := make(chan struct{})
	results2 := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		results2[0] = govRaceRegister(env, "race-nat-tool", govToolManifest("skill-local", "v9", "race.skill"), start2)
	}()
	go func() {
		defer wg.Done()
		results2[1] = govRaceRegister(env, "race-nat-skill", govSkillManifest("race.skill", "v9", 'f'), start2)
	}()
	close(start2)
	wg.Wait()
	success2 := 0
	for _, err := range results2 {
		if err == nil {
			success2++
		}
	}
	if success2 != 1 {
		t.Fatalf("same natural-key race success=%d results=%v want exactly one winner", success2, results2)
	}
}

func TestOldToolGovernanceBehaviorUnchanged(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel := env.registerDefault()
	replay, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "tool register replay")
	if replay.ReleaseID != rel.ReleaseID {
		t.Fatalf("tool replay release=%s want %s", replay.ReleaseID, rel.ReleaseID)
	}
	rev := env.recordReview(defaultReviewCmd("rev-tool-unchanged", rel))
	grant := env.grantDefault("grant-tool-unchanged", rel)
	dec := env.authorizeDefault()
	if !dec.Allowed || dec.GrantID != contracts.GrantID(grant.GrantID) || dec.ReviewID != contracts.ReviewID(rev.ReviewID) {
		t.Fatalf("tool authorize after skill additive change = %+v", dec)
	}
	_, err = env.store.Grant(ctx, capability.TrustedActor{Subject: "base:grantor", Roles: []string{capability.RoleGrantor}},
		capability.GrantCommand{GrantID: "grant-tool-collide", SubjectKind: capability.SubjectActor, Subject: "another:actor", Scope: "scope-other", Ref: rel.Manifest.Ref, SubKey: capability.ToolSubKey("read_file")})
	requireNoError(t, err, "second tool grant")
}

func TestUnifiedAuthorizeEntry(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseSeedGrantedSkill(t, env)
	dec, err := env.store.Authorize(ctx, runtimeCaller(), rel.Manifest.Ref, "")
	requireNoError(t, err, "unified skill authorize")
	if !dec.Allowed || dec.GrantID != "grant-base-1" || dec.ReviewID != "rev-base-1" {
		t.Fatalf("unified skill allow = %+v", dec)
	}
	skillDec, err := env.store.AuthorizeSkill(ctx, runtimeCaller(), rel.Manifest.Ref, "")
	requireNoError(t, err, "compat AuthorizeSkill")
	if skillDec != dec {
		t.Fatalf("AuthorizeSkill=%+v != Authorize=%+v", skillDec, dec)
	}
	cases := []struct {
		name   string
		caller contracts.TrustedCaller
		ref    contracts.CapabilityToolRef
	}{
		{"wrong scope", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: "other"}, rel.Manifest.Ref},
		{"wrong subject", contracts.TrustedCaller{Subject: "other", Roles: []string{"agent-runtime"}, Scope: runtimeScope}, rel.Manifest.Ref},
		{"wrong version", runtimeCaller(), contracts.CapabilityToolRef{ServerID: "skill-local", Version: "v2", ToolName: "dev.skill", Digest: rel.Manifest.Ref.Digest}},
		{"wrong digest", runtimeCaller(), contracts.CapabilityToolRef{ServerID: "skill-local", Version: "v1", ToolName: "dev.skill", Digest: baseDigest('9')}},
	}
	for _, tc := range cases {
		got, err := env.store.Authorize(ctx, tc.caller, tc.ref, "")
		requireNoError(t, err, "deny "+tc.name)
		if got.Allowed {
			t.Fatalf("%s unexpectedly allowed: %+v", tc.name, got)
		}
	}
	toolRel := env.registerDefault()
	toolDec, err := env.store.Authorize(ctx, runtimeCaller(), toolRel.Manifest.Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "tool authorize unchanged")
	if toolDec.Allowed {
		t.Fatal("tool without review/grant must stay denied")
	}
	toolEmpty, err := env.store.Authorize(ctx, runtimeCaller(), toolRel.Manifest.Ref, "")
	requireNoError(t, err, "tool empty subkey routes to skill")
	if toolEmpty.Allowed {
		t.Fatal("tool ref with empty subkey must not allow")
	}
}

func TestVisibleSkillCatalogFiltered(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	allowed, _, _ := govSeedApprovedSkill(t, env, "rel-vis-1", "vis.skill", "v1", '1')
	govGrantSkill(t, env, allowed, "grant-vis-1", runtimeSubject, runtimeScope)
	ungranted, _, _ := govSeedApprovedSkill(t, env, "rel-vis-2", "vis.skill", "v2", '2')
	otherScope, _, _ := govSeedApprovedSkill(t, env, "rel-vis-3", "vis.skill", "v3", '3')
	govGrantSkill(t, env, otherScope, "grant-vis-3", runtimeSubject, "scope-beta")
	revoked, _, _ := govSeedApprovedSkill(t, env, "rel-vis-4", "vis.skill", "v4", '4')
	govGrantSkill(t, env, revoked, "grant-vis-4", runtimeSubject, runtimeScope)
	_, _, _, revoker := baseIndependentActors()
	_, err := env.store.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "revoke-vis-4", GrantID: "grant-vis-4", Reason: "test"})
	requireNoError(t, err, "revoke visible grant")
	visible, err := env.store.ListVisibleSkills(ctx, runtimeCaller())
	requireNoError(t, err, "list visible skills")
	if len(visible) != 1 || visible[0].ReleaseID != allowed.ReleaseID || visible[0].ReviewID != "rev-rel-vis-1" || visible[0].GrantID != "grant-vis-1" {
		t.Fatalf("visible skills=%+v want only allowed release", visible)
	}
	_, foundUngranted, err := env.store.GetVisibleSkill(ctx, runtimeCaller(), ungranted.Manifest.Ref)
	requireNoError(t, err, "get ungranted visible")
	if foundUngranted {
		t.Fatal("ungranted approved skill must not be visible")
	}
	betaCaller := runtimeCaller()
	betaCaller.Scope = "scope-beta"
	betaVisible, err := env.store.ListVisibleSkills(ctx, betaCaller)
	requireNoError(t, err, "list beta visible")
	if len(betaVisible) != 1 || betaVisible[0].ReleaseID != otherScope.ReleaseID {
		t.Fatalf("beta visible=%+v want only otherScope release", betaVisible)
	}
	all, err := env.store.ListSkillReleases(ctx)
	requireNoError(t, err, "maintenance full catalog")
	if len(all) != 4 {
		t.Fatalf("maintenance full catalog len=%d want 4 (full catalog is not runtime visibility)", len(all))
	}
	if got := len(env.audit.Events()); got == 0 {
		t.Fatal("governance audit events missing after skill governance writes")
	}
}

func TestGetSkillReleaseExactDigest(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseSeedGrantedSkill(t, env)
	got, found, err := env.store.GetSkillRelease(ctx, rel.Manifest.Ref)
	requireNoError(t, err, "exact get")
	if !found || got.Manifest.ReleaseDigest != rel.Manifest.ReleaseDigest || got.Manifest.Ref != rel.Manifest.Ref {
		t.Fatalf("exact GetSkillRelease=%+v found=%v", got, found)
	}
	wrong := rel.Manifest.Ref
	wrong.Digest = baseDigest('7')
	if _, found, err := env.store.GetSkillRelease(ctx, wrong); err != nil || found {
		t.Fatalf("wrong digest lookup found=%v err=%v want not found no error", found, err)
	}
	missing := rel.Manifest.Ref
	missing.Digest = ""
	if _, _, err := env.store.GetSkillRelease(ctx, missing); !errors.Is(err, capability.ErrInvalidInput) {
		t.Fatalf("missing digest error=%v want ErrInvalidInput", err)
	}
}

func TestVisibleRequiresEffectiveApprovedReview(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	approved, reviewer, _ := govSeedApprovedSkill(t, env, "rel-vis-rej", "vis.rej", "v1", '4')
	govGrantSkill(t, env, approved, "grant-vis-rej", runtimeSubject, runtimeScope)
	visible, err := env.store.ListVisibleSkills(ctx, runtimeCaller())
	requireNoError(t, err, "visible before rejection")
	if len(visible) != 1 || visible[0].ReleaseID != approved.ReleaseID {
		t.Fatalf("visible before rejection=%+v", visible)
	}
	_, err = env.store.RecordReview(ctx, reviewer, capability.RecordReviewCommand{
		ReviewID: "rev-vis-rej-2", ReleaseID: approved.ReleaseID,
		ReleaseDigest: approved.Manifest.ReleaseDigest, ToolDigest: approved.Manifest.Ref.Digest,
		AssetDigest: &approved.Manifest.ReleaseDigest, Verdict: capability.VerdictRejected,
		RuleVersion: "skill-review-v1", EvidenceDigest: baseDigest('a'),
		SupersedesReviewID: ptrReview("rev-rel-vis-rej"),
	})
	requireNoError(t, err, "record rejecting review")
	visible, err = env.store.ListVisibleSkills(ctx, runtimeCaller())
	requireNoError(t, err, "visible after rejection")
	if len(visible) != 0 {
		t.Fatalf("rejected release must not be visible: %+v", visible)
	}
	// Expired approval is not visible either.
	expired, reviewer2, _ := govSeedApprovedSkill(t, env, "rel-vis-exp", "vis.exp", "v1", '5')
	govGrantSkill(t, env, expired, "grant-vis-exp", runtimeSubject, runtimeScope)
	past := env.clock.Now().Add(-time.Hour)
	_, err = env.store.RecordReview(ctx, reviewer2, capability.RecordReviewCommand{
		ReviewID: "rev-vis-exp-2", ReleaseID: expired.ReleaseID,
		ReleaseDigest: expired.Manifest.ReleaseDigest, ToolDigest: expired.Manifest.Ref.Digest,
		AssetDigest: &expired.Manifest.ReleaseDigest, Verdict: capability.VerdictApproved,
		RuleVersion: "skill-review-v1", EvidenceDigest: baseDigest('b'),
		SupersedesReviewID: ptrReview("rev-rel-vis-exp"), ValidUntil: &past,
	})
	requireNoError(t, err, "record expired approval")
	visible, err = env.store.ListVisibleSkills(ctx, runtimeCaller())
	requireNoError(t, err, "visible after expiry")
	if len(visible) != 0 {
		t.Fatalf("expired release must not be visible: %+v", visible)
	}
	// The other rejected/expired release was not visible before either.
	_ = reviewer
}

func ptrReview(id string) *contracts.ReviewID {
	value := contracts.ReviewID(id)
	return &value
}

func TestGrantSubjectScopeBounds(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, grantor := govSeedApprovedSkill(t, env, "rel-bounds", "bounds.skill", "v1", '3')
	longSubject := strings.Repeat("s", capability.MaxSkillSubjectBytes+1)
	if _, err := env.store.Grant(ctx, grantor, baseSkillGrant("g-long-subject", rel, longSubject, runtimeScope)); !errors.Is(err, capability.ErrInvalidInput) {
		t.Fatalf("overlong subject error=%v want ErrInvalidInput", err)
	}
	longScope := strings.Repeat("c", capability.MaxSkillScopeBytes+1)
	if _, err := env.store.Grant(ctx, grantor, baseSkillGrant("g-long-scope", rel, runtimeSubject, longScope)); !errors.Is(err, capability.ErrInvalidInput) {
		t.Fatalf("overlong scope error=%v want ErrInvalidInput", err)
	}
	maxSubject := strings.Repeat("s", capability.MaxSkillSubjectBytes)
	maxScope := strings.Repeat("c", capability.MaxSkillScopeBytes)
	if _, err := env.store.Grant(ctx, grantor, baseSkillGrant("g-boundary", rel, maxSubject, maxScope)); err != nil {
		t.Fatalf("boundary subject/scope grant failed: %v", err)
	}
}

func TestGovernanceRequiresAuditSink(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseSeedGrantedSkill(t, env)
	noSink, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now))
	requireNoError(t, err, "open store without sink")
	t.Cleanup(noSink.Close)
	registrar, reviewer, grantor, revoker := baseIndependentActors()
	_, err = noSink.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-nosink", Manifest: govSkillManifest("nosink.skill", "v1", '5')})
	if !errors.Is(err, capability.ErrAuditSinkRequired) {
		t.Fatalf("skill register without sink error=%v want ErrAuditSinkRequired", err)
	}
	beforeReleases := env.count("skill_releases")
	if _, err := noSink.RecordReview(ctx, reviewer, baseSkillReview("rev-nosink-2", rel)); !errors.Is(err, capability.ErrAuditSinkRequired) {
		t.Fatalf("skill review without sink error=%v want ErrAuditSinkRequired", err)
	}
	if _, err := noSink.Grant(ctx, grantor, baseSkillGrant("g-nosink", rel, runtimeSubject, runtimeScope)); !errors.Is(err, capability.ErrAuditSinkRequired) {
		t.Fatalf("skill grant without sink error=%v want ErrAuditSinkRequired", err)
	}
	if _, err := noSink.RevokeRelease(ctx, revoker, capability.RevokeReleaseCommand{RevocationID: "rv-nosink", ReleaseID: rel.ReleaseID, Reason: "x"}); !errors.Is(err, capability.ErrAuditSinkRequired) {
		t.Fatalf("skill revoke without sink error=%v want ErrAuditSinkRequired", err)
	}
	if _, err := noSink.RevokeGrant(ctx, revoker, capability.RevokeGrantCommand{RevocationID: "rg-nosink", GrantID: "grant-base-1", Reason: "x"}); !errors.Is(err, capability.ErrAuditSinkRequired) {
		t.Fatalf("skill grant revoke without sink error=%v want ErrAuditSinkRequired", err)
	}
	if got := env.count("skill_releases"); got != beforeReleases {
		t.Fatalf("skill_releases changed on no-sink refusals: %d -> %d", beforeReleases, got)
	}
	if _, err := noSink.RegisterRelease(ctx, registrar, defaultRegisterCmd()); err != nil {
		t.Fatalf("old tool register without skill audit sink must still work: %v", err)
	}
}

func TestGovernanceDeniedAttemptsAudited(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	registrar, reviewer, grantor, _ := baseIndependentActors()
	rel, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-denied-audit", Manifest: govSkillManifest("denied.skill", "v1", '2'),
	})
	requireNoError(t, err, "register denied audit release")
	if _, err := env.store.Grant(ctx, grantor, baseSkillGrant("g-denied-audit", rel, runtimeSubject, runtimeScope)); !errors.Is(err, capability.ErrIndependentApprovalRequired) {
		t.Fatalf("grant before review error=%v want ErrIndependentApprovalRequired", err)
	}
	self := capability.TrustedActor{Subject: registrar.Subject, Roles: []string{capability.RoleReviewer}}
	if _, err := env.store.RecordReview(ctx, self, baseSkillReview("rev-denied-audit", rel)); !errors.Is(err, capability.ErrSelfReview) {
		t.Fatalf("self review error=%v want ErrSelfReview", err)
	}
	if _, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{
		ReleaseID: "rel-denied-audit", Manifest: govSkillManifest("denied.skill", "v1", '3'),
	}); !errors.Is(err, capability.ErrConflict) {
		t.Fatalf("conflicting register error=%v want ErrConflict", err)
	}
	seen := map[string]bool{}
	for _, event := range env.audit.Events() {
		if event.Outcome == "denied" {
			seen[event.Event] = true
			if strings.Contains(event.TargetID, "BODY") || strings.Contains(event.Reason, "BODY") {
				t.Fatalf("denied audit event leaked body: %+v", event)
			}
		}
	}
	for _, want := range []string{"skill_grant_denied", "skill_review_denied", "skill_release_denied"} {
		if !seen[want] {
			t.Fatalf("missing denied governance audit %q; events=%+v", want, env.audit.Events())
		}
	}
	// The failed attempt must not add any grant or review fact.
	if got := env.count("skill_grants"); got != 0 {
		t.Fatalf("skill_grants=%d after denied attempts want 0", got)
	}
	_ = reviewer
}

func TestAuditFaultInjectionRestartIdempotentDelivery(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	_, _, _, _ = baseSeedGrantedSkill(t, env)
	if got := env.count("skill_audit_outbox"); got < 3 {
		t.Fatalf("outbox rows=%d want at least register/review/grant", got)
	}
	if got := env.count("skill_audit_delivered"); got != env.count("skill_audit_outbox") {
		t.Fatalf("delivered=%d != outbox=%d after successful delivery", got, env.count("skill_audit_outbox"))
	}
	eventsBefore := len(env.audit.Events())
	env.audit.fail = errors.New("injected sink outage")
	registrar, _, _, _ := baseIndependentActors()
	_, err := env.store.RegisterRelease(ctx, registrar, capability.RegisterReleaseCommand{ReleaseID: "rel-fault", Manifest: govSkillManifest("fault.skill", "v1", '6')})
	if !errors.Is(err, capability.ErrAuditDeliveryPending) {
		t.Fatalf("faulted register error=%v want ErrAuditDeliveryPending", err)
	}
	if got := env.count("skill_releases"); got < 2 {
		t.Fatalf("fact not committed with pending audit intent: skill_releases=%d", got)
	}
	pending := env.count("skill_audit_outbox") - env.count("skill_audit_delivered")
	if pending != 1 {
		t.Fatalf("pending audit intents=%d want 1", pending)
	}
	env.audit.fail = nil
	restarted, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now), capability.WithAuditSink(env.audit))
	requireNoError(t, err, "restart store")
	t.Cleanup(restarted.Close)
	requireNoError(t, restarted.FlushSkillAudit(ctx), "first flush after restart")
	eventsAfter := env.audit.Events()
	if len(eventsAfter) != eventsBefore+1 {
		t.Fatalf("events after flush=%d want %d", len(eventsAfter), eventsBefore+1)
	}
	last := eventsAfter[len(eventsAfter)-1]
	if last.Event != "skill_release_registered" || last.TargetID != "rel-fault" || last.EventID == "" || last.OccurredAt.IsZero() {
		t.Fatalf("delivered fault event=%+v", last)
	}
	requireNoError(t, restarted.FlushSkillAudit(ctx), "second flush")
	if got := len(env.audit.Events()); got != len(eventsAfter) {
		t.Fatalf("second flush duplicated events: got=%d want=%d", got, len(eventsAfter))
	}
	encoded, _ := json.Marshal(eventsAfter)
	if strings.Contains(string(encoded), "SKILL_BODY") || strings.Contains(string(encoded), "BODY_MARKER") {
		t.Fatalf("audit event leaked body: %s", encoded)
	}
}

func TestDirectSQLErrorsDigestSourceOwner(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseIndependentActors()
	registered, err := env.store.RegisterRelease(ctx, rel, capability.RegisterReleaseCommand{ReleaseID: "rel-direct", Manifest: govSkillManifest("direct.skill", "v1", '7')})
	requireNoError(t, err, "register skill")
	digest := registered.Manifest.Ref.Digest
	cases := []struct {
		name string
		sql  string
		args []any
		code string
	}{
		{"wrong digest", `INSERT INTO capability.skill_reviews (review_id, release_id, release_digest, tool_digest, asset_digest, source_kind, owner, reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at) VALUES ('raw-bad-digest', $1, $2, $2, $2, 'local', 'dept:qa', 'base:reviewer', ARRAY['capability-reviewer'], 'approved', 'rule-v1', $2, now())`, []any{registered.ReleaseID, baseDigest('8')}, "23514"},
		{"wrong source_kind", `INSERT INTO capability.skill_reviews (review_id, release_id, release_digest, tool_digest, asset_digest, source_kind, owner, reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at) VALUES ('raw-bad-source', $1, $2, $2, $2, 'remote', 'dept:qa', 'base:reviewer', ARRAY['capability-reviewer'], 'approved', 'rule-v1', $2, now())`, []any{registered.ReleaseID, digest}, "23514"},
		{"wrong owner", `INSERT INTO capability.skill_reviews (review_id, release_id, release_digest, tool_digest, asset_digest, source_kind, owner, reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at) VALUES ('raw-bad-owner', $1, $2, $2, $2, 'local', 'dept:other', 'base:reviewer', ARRAY['capability-reviewer'], 'approved', 'rule-v1', $2, now())`, []any{registered.ReleaseID, digest}, "23514"},
	}
	for _, tc := range cases {
		_, err := env.ownerPool.Exec(ctx, tc.sql, tc.args...)
		if sqlState(err) != tc.code {
			t.Fatalf("direct SQL %s error=%v want SQLSTATE %s", tc.name, err, tc.code)
		}
	}
	// subject/scope DB bounds
	_, err = env.store.RecordReview(ctx, capability.TrustedActor{Subject: "base:reviewer", Roles: []string{capability.RoleReviewer}}, baseSkillReview("rev-direct", registered))
	requireNoError(t, err, "review direct")
	_, err = env.ownerPool.Exec(ctx, `INSERT INTO capability.skill_grants
		(grant_id, subject_kind, subject, scope, server_id, version, skill_id, skill_digest, sub_key, granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-long-subject', 'actor', $1, 'scope-alpha', 'skill-local', 'v1', 'direct.skill', $2, '', 'base:grantor', ARRAY['capability-grantor'], now())`,
		strings.Repeat("s", capability.MaxSkillSubjectBytes+1), digest)
	if sqlState(err) != "23514" {
		t.Fatalf("direct overlong subject error=%v want 23514", err)
	}
}

func TestRollbackRefusesNonEmptySkillFacts(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	env.seedAllowed()
	_, _, _, _ = baseSeedGrantedSkill(t, env)
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback")
	_, err = env.ownerPool.Exec(ctx, string(rollback))
	if sqlState(err) != "2BP01" {
		t.Fatalf("non-empty rollback error=%v want SQLSTATE 2BP01", err)
	}
	if got := env.count("skill_releases"); got != 1 {
		t.Fatalf("skill_releases after refused rollback=%d want 1", got)
	}
	if got := env.count("skill_audit_outbox"); got < 3 {
		t.Fatalf("outbox after refused rollback=%d want >=3", got)
	}
	requireNoError(t, env.store.CheckSchema(ctx), "schema remains v3 after refused rollback")
	dec, err := env.store.Authorize(ctx, runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "tool authorize remains after refused rollback")
	if !dec.Allowed {
		t.Fatalf("tool authorize after refused rollback = %+v want allowed", dec)
	}
}

func TestEmptyRollbackOldToolGrantAppRoleAndReupgrade(t *testing.T) {
	ctx := context.Background()
	// Use a fresh v2 database to have an empty skill schema after upgrade.
	db := newTestDatabase(t)
	migs, err := capability.Migrations()
	requireNoError(t, err, "list migrations")
	requireNoError(t, applyMigrationsThrough(ctx, db, migs, 2), "apply v2")
	seedV2ToolFacts(t, ctx, db)
	before := schemaSignature(t, ctx, db, "v2")
	_, err = capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "upgrade v3")
	rollback, err := os.ReadFile("rollback/0003_skill_support_rollback.sql")
	requireNoError(t, err, "read rollback")
	_, err = db.ownerPool.Exec(ctx, string(rollback))
	requireNoError(t, err, "empty rollback")
	if got := schemaSignature(t, ctx, db, "v2"); got != before {
		t.Fatalf("v2 schema differs after empty rollback:\nbefore=%s\nafter=%s", before, got)
	}
	migrator, err := capability.NewMigrator(db.dsn)
	requireNoError(t, err, "new migrator")
	appRole := "gov_app_" + randomHex(6)
	_, err = db.ownerPool.Exec(ctx, `CREATE ROLE `+pgx.Identifier{appRole}.Sanitize()+` LOGIN PASSWORD 'gov_dev_only'`)
	requireNoError(t, err, "create app role")
	t.Cleanup(func() {
		_, _ = db.ownerPool.Exec(context.Background(), `DROP ROLE IF EXISTS `+pgx.Identifier{appRole}.Sanitize())
	})
	requireNoError(t, migrator.GrantAppRole(ctx, appRole), "GrantAppRole on rolled-back v2 schema")
	_, err = capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "re-upgrade to v3")
	requireNoError(t, migrator.GrantAppRole(ctx, appRole), "GrantAppRole on re-upgraded v3 schema")
	reopened, err := capability.Open(ctx, db.dsn)
	requireNoError(t, err, "open after re-upgrade")
	t.Cleanup(reopened.Close)
	requireNoError(t, assertToolAuthorized(ctx, reopened), "old tool authorize after re-upgrade")
}

func TestFeatureOffRetainsSkillData(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, _, _, _ := baseSeedGrantedSkill(t, env)
	env.seedAllowed()
	// Feature off: a fresh store without any skill wiring; data stays readable
	// and old tool authorization still works through the unified entry.
	offStore, err := capability.Open(ctx, env.dsn, capability.WithAuditSink(env.audit))
	requireNoError(t, err, "open feature-off store")
	t.Cleanup(offStore.Close)
	all, err := offStore.ListSkillReleases(ctx)
	requireNoError(t, err, "list skill releases feature off")
	if len(all) != 1 || all[0].ReleaseID != rel.ReleaseID {
		t.Fatalf("skill data not retained with feature off: %+v", all)
	}
	visible, err := offStore.ListVisibleSkills(ctx, runtimeCaller())
	requireNoError(t, err, "visible with feature off")
	if len(visible) != 1 {
		t.Fatalf("visible skill count with feature off=%d want 1", len(visible))
	}
	toolDec, err := offStore.Authorize(ctx, runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "old tool authorize with feature off")
	if !toolDec.Allowed {
		t.Fatalf("old tool authorize with feature off = %+v want allowed", toolDec)
	}
}
