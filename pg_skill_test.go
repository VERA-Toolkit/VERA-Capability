// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"strings"
	"testing"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	skillAssetName = "release-notes"
	skillAssetVer  = "v1"
	skillBodyHash  = "sha256:skill-body-v1"
)

func skillManifest() capability.ReleaseManifest {
	return capability.ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "department", Version: skillAssetVer, ToolName: skillAssetName, Digest: skillBodyHash,
		},
		ReleaseDigest:  "sha256:release-skill-v1",
		CapabilityType: capability.CapabilityTypeSkill,
		CapabilityID:   skillAssetName,
		SourceKind:     capability.SourceKindDepartment,
		Owner:          "dept:platform",
	}
}

func skillRegisterCmd() capability.RegisterReleaseCommand {
	return capability.RegisterReleaseCommand{ReleaseID: "rel-skill-v1", Manifest: skillManifest()}
}

func skillRef() capability.CapabilityRef {
	return capability.CapabilityRef{
		Type: capability.CapabilityTypeSkill, ID: skillAssetName, Version: skillAssetVer, Digest: skillBodyHash,
	}
}

func skillGrantCmd(id string, rel capability.Release) capability.GrantCommand {
	ref := rel.Manifest.Ref
	return capability.GrantCommand{
		GrantID:     contracts.GrantID(id),
		SubjectKind: capability.SubjectActor,
		Subject:     runtimeSubject,
		Scope:       runtimeScope,
		Ref:         ref,
		SubKey:      capability.SkillSubKey(ref.ToolName),
	}
}

// openSkillStore opens a second pool against the same temporary database with
// the additive skill type flag set as requested.
func openSkillStore(t *testing.T, env *testEnv, enabled bool) *capability.Store {
	t.Helper()
	store, err := capability.Open(env.ctx(), env.dsn,
		capability.WithClock(env.clock.Now), capability.WithSkillType(enabled))
	requireNoError(t, err, "Open with skill flag")
	t.Cleanup(store.Close)
	return store
}

// checkCapabilityDecision asserts the neutral decision fields against the
// expected reason, bound identifiers and echoed ref/subKey.
func checkCapabilityDecision(t *testing.T, dec capability.CapabilityDecision, allowed bool,
	reason contracts.AuthorizationReason, wantRelease, wantReview, wantGrant string,
	wantRef capability.CapabilityRef, wantSubKey string) {
	t.Helper()
	if dec.Allowed != allowed {
		t.Fatalf("decision.Allowed = %v, want %v (decision %+v)", dec.Allowed, allowed, dec)
	}
	if dec.Reason != reason {
		t.Fatalf("decision.Reason = %q, want %q (decision %+v)", dec.Reason, reason, dec)
	}
	if !dec.Reason.Valid() {
		t.Fatalf("decision.Reason %q is not in the closed vocabulary", dec.Reason)
	}
	if string(dec.ReleaseID) != wantRelease {
		t.Fatalf("decision.ReleaseID = %q, want %q", dec.ReleaseID, wantRelease)
	}
	if string(dec.ReviewID) != wantReview {
		t.Fatalf("decision.ReviewID = %q, want %q", dec.ReviewID, wantReview)
	}
	if string(dec.GrantID) != wantGrant {
		t.Fatalf("decision.GrantID = %q, want %q", dec.GrantID, wantGrant)
	}
	if dec.Ref != wantRef {
		t.Fatalf("decision.Ref = %+v, want %+v", dec.Ref, wantRef)
	}
	if dec.SubKey != wantSubKey {
		t.Fatalf("decision.SubKey = %q, want %q", dec.SubKey, wantSubKey)
	}
	if !dec.ObservedAt.Equal(testBaseTime) {
		t.Fatalf("decision.ObservedAt = %v, want %v", dec.ObservedAt, testBaseTime)
	}
}

// TestCapabilityPGSkillTypeFlagOff proves the default (flag off) behavior is
// the unchanged tool-only slice: skill commands are rejected with the legacy
// message, tool governance and authorization still pass, and the neutral port
// refuses skill references fail-closed while agreeing with the tool port.
func TestCapabilityPGSkillTypeFlagOff(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()

	_, err := env.store.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireErrorIs(t, err, capability.ErrInvalidInput, "RegisterRelease skill flag off")
	if !strings.Contains(err.Error(), `capability_type must be "tool"`) {
		t.Fatalf("flag-off skill error = %q, want legacy tool-only message", err.Error())
	}
	assertFactCounts(t, env, 0, 0, 0, 0)

	rel, rev, gr := env.seedAllowed()
	dec := env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed,
		string(rel.ReleaseID), string(rev.ReviewID), string(gr.GrantID))

	toolRef := capability.CapabilityRefFromToolRef(defaultManifest().Ref)
	neutralDec, err := env.store.AuthorizeCapability(ctx, runtimeCaller(), toolRef, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "AuthorizeCapability tool flag off")
	checkCapabilityDecision(t, neutralDec, true, contracts.AuthorizationReasonAllowed,
		string(rel.ReleaseID), string(rev.ReviewID), string(gr.GrantID), toolRef, capability.ToolSubKey("read_file"))

	skDec, err := env.store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), capability.SkillSubKey(skillAssetName))
	requireNoError(t, err, "AuthorizeCapability skill flag off")
	checkCapabilityDecision(t, skDec, false, contracts.AuthorizationReasonInputInvalid,
		"", "", "", skillRef(), capability.SkillSubKey(skillAssetName))
	assertFactCounts(t, env, 1, 1, 1, 0)
}

// TestCapabilityPGSkillLifecycle proves the flag-on skill path on the same
// authority facts: registration is not availability (review/grant required),
// the skill release is unreachable through the legacy tool port, a skill grant
// requires the skill sub_key, the neutral port authorizes it, and revocation
// takes effect on the next decision.
func TestCapabilityPGSkillLifecycle(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	store := openSkillStore(t, env, true)

	rel, err := store.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease skill flag on")
	if rel.Manifest.CapabilityType != capability.CapabilityTypeSkill || rel.Manifest.SourceKind != capability.SourceKindDepartment {
		t.Fatalf("skill release manifest = %+v", rel.Manifest)
	}
	assertFactCounts(t, env, 1, 0, 0, 0)

	subKey := capability.SkillSubKey(skillAssetName)

	// Registered but not reviewed, not granted: denied at review_missing.
	dec, err := store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability before review")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing,
		string(rel.ReleaseID), "", "", skillRef(), subKey)

	// The legacy tool port must not resolve a skill release even when the
	// caller spells the skill's storage columns as a tool ref.
	legacyRef := contracts.CapabilityToolRef{
		ServerID: "department", Version: skillAssetVer, ToolName: skillAssetName, Digest: skillBodyHash,
	}
	legacyDec, err := store.Authorize(ctx, runtimeCaller(), legacyRef, capability.ToolSubKey(skillAssetName))
	requireNoError(t, err, "legacy Authorize on skill release")
	checkDecision(t, legacyDec, false, contracts.AuthorizationReasonReleaseUnknown, "", "", "")

	rev, err := store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-skill-1", rel))
	requireNoError(t, err, "RecordReview skill")
	if rev.SourceKind != capability.SourceKindDepartment {
		t.Fatalf("skill review source_kind = %q", rev.SourceKind)
	}

	// Reviewed but not granted: denied at grant_missing.
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability before grant")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing,
		string(rel.ReleaseID), string(rev.ReviewID), "", skillRef(), subKey)

	// A grant for a skill release with the tool prefix is refused and appends
	// nothing.
	wrongGrant := skillGrantCmd("grant-skill-wrong", rel)
	wrongGrant.SubKey = capability.ToolSubKey(skillAssetName)
	_, err = store.Grant(ctx, grantorActor, wrongGrant)
	requireErrorIs(t, err, capability.ErrInvalidInput, "Grant skill release with tool sub_key")
	assertFactCounts(t, env, 1, 1, 0, 0)

	gr, err := store.Grant(ctx, grantorActor, skillGrantCmd("grant-skill-1", rel))
	requireNoError(t, err, "Grant skill")
	if gr.SubKey != subKey {
		t.Fatalf("skill grant sub_key = %q, want %q", gr.SubKey, subKey)
	}

	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability allowed")
	checkCapabilityDecision(t, dec, true, contracts.AuthorizationReasonAllowed,
		string(rel.ReleaseID), string(rev.ReviewID), string(gr.GrantID), skillRef(), subKey)

	// The neutral port keeps tool parity in the same flag-on store.
	toolRel := env.registerDefault()
	toolRev := env.recordReview(defaultReviewCmd("rev-read-1", toolRel))
	toolGr := env.grantDefault("grant-read-1", toolRel)
	toolRef := capability.CapabilityRefFromToolRef(toolRel.Manifest.Ref)
	neutralTool, err := store.AuthorizeCapability(ctx, runtimeCaller(), toolRef, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "AuthorizeCapability tool flag on")
	checkCapabilityDecision(t, neutralTool, true, contracts.AuthorizationReasonAllowed,
		string(toolRel.ReleaseID), string(toolRev.ReviewID), string(toolGr.GrantID),
		toolRef, capability.ToolSubKey("read_file"))

	// Soft revocation takes effect on the next decision.
	_, err = store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "revoke-skill-release-1",
		ReleaseID:    rel.ReleaseID,
		Reason:       "superseded skill release",
	})
	requireNoError(t, err, "RevokeRelease skill")
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability after revoke")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked,
		string(rel.ReleaseID), "", "", skillRef(), subKey)

	// The neutral asset shape reports the revoked lifecycle state.
	revokedAsset := capability.SkillAsset{
		Name: skillAssetName, Version: skillAssetVer, BodyDigest: skillBodyHash,
		Source: capability.SkillSourceDepartment, Lifecycle: capability.LifecycleRevoked,
	}
	requireNoError(t, revokedAsset.Validate(), "revoked SkillAsset.Validate")
	if revokedAsset.State() != capability.LifecycleRevoked || revokedAsset.Ref() != skillRef() {
		t.Fatalf("revoked skill asset = %+v", revokedAsset)
	}
	assertFactCounts(t, env, 2, 2, 2, 1)
}

// TestCapabilityPGSkillRejectionsAndSchemaGuards proves flag-on validation
// rejections, the flag-off fail-closed behavior on existing skill rows, and
// the additive migration's database-level second-line constraints and trigger.
func TestCapabilityPGSkillRejectionsAndSchemaGuards(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	store := openSkillStore(t, env, true)

	rejections := []struct {
		name   string
		mutate func(*capability.RegisterReleaseCommand)
	}{
		{"missing version", func(c *capability.RegisterReleaseCommand) {
			c.Manifest.Ref.Version = ""
		}},
		{"unknown type", func(c *capability.RegisterReleaseCommand) {
			c.Manifest.CapabilityType = "mcp"
		}},
		{"skill with builtin source", func(c *capability.RegisterReleaseCommand) {
			c.Manifest.SourceKind = capability.SourceKindBuiltin
		}},
		{"tool with department source", func(c *capability.RegisterReleaseCommand) {
			c.Manifest = defaultManifest()
			c.Manifest.SourceKind = capability.SourceKindDepartment
		}},
		{"skill blank body digest", func(c *capability.RegisterReleaseCommand) {
			c.Manifest.Ref.Digest = " "
		}},
	}
	for _, tc := range rejections {
		cmd := skillRegisterCmd()
		tc.mutate(&cmd)
		_, err := store.RegisterRelease(ctx, registrarActor, cmd)
		requireErrorIs(t, err, capability.ErrInvalidInput, "RegisterRelease "+tc.name)
	}
	assertFactCounts(t, env, 0, 0, 0, 0)

	rel, err := store.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease skill")
	rev, err := store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-skill-1", rel))
	requireNoError(t, err, "RecordReview skill")
	if rev.SourceKind != capability.SourceKindDepartment || rev.AssetDigest != nil {
		t.Fatalf("skill review = %+v", rev)
	}

	// Flag-off store fails closed on existing skill rows.
	_, err = env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-skill-2", rel))
	requireErrorIs(t, err, capability.ErrInvalidInput, "flag-off RecordReview on skill release")
	_, err = env.store.Grant(ctx, grantorActor, skillGrantCmd("grant-skill-1", rel))
	requireErrorIs(t, err, capability.ErrInvalidInput, "flag-off Grant skill sub_key")
	if !strings.Contains(err.Error(), `sub_key must equal "tool:release-notes"`) {
		t.Fatalf("flag-off skill grant error = %q, want legacy tool-only message", err.Error())
	}
	assertFactCounts(t, env, 1, 1, 0, 0)

	// Database-level second line: the relaxed checks still pin the pairing
	// and the per-type sub_key prefix.
	rawBadSource := `INSERT INTO capability.releases
		(release_id, capability_type, capability_id, version, server_id, tool_name, tool_digest,
		 release_digest, source_kind, owner, registered_by_actor, registered_by_roles, registered_at)
		VALUES ('raw-skill-bad-source', 'skill', 'bad-skill', 'v1', 'department', 'bad-skill',
		 'sha256:bad', 'sha256:release-bad', 'builtin', 'dept:platform',
		 'service:registrar', ARRAY['capability-registrar'], now())`
	_, err = env.ownerPool.Exec(ctx, rawBadSource)
	requireSQLState(t, err, "23514")

	rawWrongPrefix := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-skill-wrong-prefix', 'actor', 'service:agent', 'scope-alpha', 'department', 'v1',
		 'release-notes', 'sha256:skill-body-v1', 'tool:release-notes',
		 'service:grantor', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, rawWrongPrefix)
	requireSQLState(t, err, "23514")

	rawUnknownPrefix := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-skill-unknown-prefix', 'actor', 'service:agent', 'scope-alpha', 'department', 'v1',
		 'release-notes', 'sha256:skill-body-v1', 'asset:release-notes',
		 'service:grantor', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, rawUnknownPrefix)
	requireSQLState(t, err, "23514")
	assertFactCounts(t, env, 1, 1, 0, 0)
}

// TestCapabilityPGSkillReviewReplayRespectsFlag proves the skill type flag is
// checked before the idempotent replay lookup in RecordReview: a review row
// recorded while the flag was on is refused by a flag-off store instead of
// being returned on replay, while tool review replay works unchanged.
func TestCapabilityPGSkillReviewReplayRespectsFlag(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	skillStore := openSkillStore(t, env, true)

	rel, err := skillStore.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease skill flag on")
	revCmd := defaultReviewCmd("rev-skill-replay", rel)
	if _, err := skillStore.RecordReview(ctx, reviewerActor, revCmd); err != nil {
		t.Fatalf("RecordReview skill flag on: %v", err)
	}

	// Same request through the default (flag-off) store: refused before the
	// replay branch could return the stored row.
	_, err = env.store.RecordReview(ctx, reviewerActor, revCmd)
	requireErrorIs(t, err, capability.ErrInvalidInput, "flag-off RecordReview replay on skill release")
	assertFactCounts(t, env, 1, 1, 0, 0)

	// Tool review replay is unaffected on the flag-off store.
	toolRel := env.registerDefault()
	toolCmd := defaultReviewCmd("rev-tool-replay", toolRel)
	toolRev, err := env.store.RecordReview(ctx, reviewerActor, toolCmd)
	requireNoError(t, err, "RecordReview tool")
	replayed, err := env.store.RecordReview(ctx, reviewerActor, toolCmd)
	requireNoError(t, err, "RecordReview tool replay")
	if replayed.ReviewID != toolRev.ReviewID || replayed.ReviewSeq != toolRev.ReviewSeq {
		t.Fatalf("tool replay = %+v, want %+v", replayed, toolRev)
	}
	assertFactCounts(t, env, 2, 2, 0, 0)
}

// TestCapabilityPGListSkillReleases proves the read-only skill release query:
// deterministic ordering, derived active/revoked lifecycle, tool releases
// excluded, and the skill-type flag gate (flag off refuses with input error).
func TestCapabilityPGListSkillReleases(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	store := openSkillStore(t, env, true)

	empty, err := store.ListSkillReleases(ctx)
	requireNoError(t, err, "ListSkillReleases empty")
	if len(empty) != 0 {
		t.Fatalf("empty ListSkillReleases = %+v, want no rows", empty)
	}

	// Tool releases are never part of the skill listing.
	env.registerDefault()
	relV1, err := store.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease skill v1")
	v2Manifest := skillManifest()
	v2Manifest.Ref.Version = "v2"
	v2Manifest.Ref.Digest = "sha256:skill-body-v2"
	v2Manifest.ReleaseDigest = "sha256:release-skill-v2"
	relV2, err := store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-skill-v2",
		Manifest:  v2Manifest,
	})
	requireNoError(t, err, "RegisterRelease skill v2")
	if _, err := store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "revoke-skill-v2",
		ReleaseID:    relV2.ReleaseID,
		Reason:       "superseded in listing test",
	}); err != nil {
		t.Fatalf("RevokeRelease skill v2: %v", err)
	}
	assets, err := store.ListSkillReleases(ctx)
	requireNoError(t, err, "ListSkillReleases")
	if len(assets) != 2 {
		t.Fatalf("ListSkillReleases = %+v, want two skill rows", assets)
	}
	if assets[0].Name != skillAssetName || assets[0].Version != skillAssetVer ||
		assets[0].BodyDigest != skillBodyHash || assets[0].Source != capability.SkillSourceDepartment ||
		assets[0].Lifecycle != capability.LifecycleActive {
		t.Fatalf("assets[0] = %+v, want active v1 department skill", assets[0])
	}
	if assets[1].Version != "v2" || assets[1].BodyDigest != "sha256:skill-body-v2" ||
		assets[1].Lifecycle != capability.LifecycleRevoked {
		t.Fatalf("assets[1] = %+v, want revoked v2 skill", assets[1])
	}
	if assets[0].Ref() != skillRef() {
		t.Fatalf("assets[0].Ref() = %+v, want %+v", assets[0].Ref(), skillRef())
	}
	_ = relV1

	// The default flag-off store refuses the skill-only read path.
	_, err = env.store.ListSkillReleases(ctx)
	requireErrorIs(t, err, capability.ErrInvalidInput, "flag-off ListSkillReleases")
}

// TestCapabilityPGSkillRestartPersistence proves the skill governance facts
// survive a process restart: after closing every connection pool, freshly
// opened authority instances still read the persisted release, review and
// grant (authorization allowed); after a soft revocation a fresh instance
// refuses the release (release_revoked) and the read-only listing reports the
// revoked lifecycle. Nothing is cached in process between the instances.
func TestCapabilityPGSkillRestartPersistence(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	open := func() (*capability.Store, func()) {
		store, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now), capability.WithSkillType(true))
		requireNoError(t, err, "Open fresh skill store")
		return store, store.Close
	}

	first, closeFirst := open()
	rel, err := first.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease skill")
	rev, err := first.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-restart-1", rel))
	requireNoError(t, err, "RecordReview skill")
	subKey := capability.SkillSubKey(skillAssetName)
	grantCmd := skillGrantCmd("grant-restart-1", rel)
	_, err = first.Grant(ctx, grantorActor, grantCmd)
	requireNoError(t, err, "Grant skill")
	// Restart #1: close every pool of the first instance; a new authority
	// instance on the same database must see the committed facts.
	closeFirst()
	second, closeSecond := open()
	dec, err := second.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability after restart")
	checkCapabilityDecision(t, dec, true, contracts.AuthorizationReasonAllowed,
		string(rel.ReleaseID), string(rev.ReviewID), "grant-restart-1", skillRef(), subKey)

	// Soft revocation, then restart #2: the revocation is durable and the
	// next decision after the restart refuses the release.
	_, err = second.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "revoke-restart-1", ReleaseID: rel.ReleaseID, Reason: "revoked before restart",
	})
	requireNoError(t, err, "RevokeRelease skill")
	closeSecond()
	third, closeThird := open()
	defer closeThird()
	dec, err = third.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability after revoke + restart")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked,
		string(rel.ReleaseID), "", "", skillRef(), subKey)
	assets, err := third.ListSkillReleases(ctx)
	requireNoError(t, err, "ListSkillReleases after restart")
	if len(assets) != 1 || assets[0].Name != skillAssetName || assets[0].Lifecycle != capability.LifecycleRevoked {
		t.Fatalf("ListSkillReleases after restart = %+v, want one revoked skill", assets)
	}
}

// TestCapabilityPGSkillAuthorizationRefusals pins the skill authorization
// refusal arms on the real authority: an unknown skill release
// (release_unknown), a reviewed release without a grant (grant_missing), a
// grant for another scope or subject (grant_missing), a new version without its
// own grant (no inheritance), a rejected review (review_rejected) and the
// self-review role gate.
func TestCapabilityPGSkillAuthorizationRefusals(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	store := openSkillStore(t, env, true)
	subKey := capability.SkillSubKey(skillAssetName)

	// R1: an unregistered (skill, id, version) is unknown.
	unknown := skillRef()
	unknown.Version = "v9"
	dec, err := store.AuthorizeCapability(ctx, runtimeCaller(), unknown, subKey)
	requireNoError(t, err, "AuthorizeCapability unknown skill")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonReleaseUnknown, "", "", "", unknown, subKey)

	// R2: registered + reviewed, no grant -> grant_missing.
	relV1, err := store.RegisterRelease(ctx, registrarActor, skillRegisterCmd())
	requireNoError(t, err, "RegisterRelease v1")
	revV1, err := store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-refusal-v1", relV1))
	requireNoError(t, err, "RecordReview v1")
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability no grant")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing,
		string(relV1.ReleaseID), string(revV1.ReviewID), "", skillRef(), subKey)

	// Grant for the scope and role -> allowed; a different scope or subject
	// is refused with grant_missing.
	_, err = store.Grant(ctx, grantorActor, skillGrantCmd("grant-refusal-v1", relV1))
	requireNoError(t, err, "Grant v1")
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability granted")
	checkCapabilityDecision(t, dec, true, contracts.AuthorizationReasonAllowed,
		string(relV1.ReleaseID), string(revV1.ReviewID), "grant-refusal-v1", skillRef(), subKey)

	wrongScope := runtimeCaller()
	wrongScope.Scope = "scope-other"
	dec, err = store.AuthorizeCapability(ctx, wrongScope, skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability wrong scope")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing,
		string(relV1.ReleaseID), string(revV1.ReviewID), "", skillRef(), subKey)

	wrongSubject := runtimeCaller()
	wrongSubject.Subject = "service:other"
	dec, err = store.AuthorizeCapability(ctx, wrongSubject, skillRef(), subKey)
	requireNoError(t, err, "AuthorizeCapability wrong subject")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing,
		string(relV1.ReleaseID), string(revV1.ReviewID), "", skillRef(), subKey)

	// R4: a new version with its own review but no new grant does not inherit
	// the v1 grant.
	v2Manifest := skillManifest()
	v2Manifest.Ref.Version = "v2"
	v2Manifest.Ref.Digest = "sha256:skill-body-v2"
	v2Manifest.ReleaseDigest = "sha256:release-skill-v2"
	relV2, err := store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-skill-refusal-v2", Manifest: v2Manifest,
	})
	requireNoError(t, err, "RegisterRelease v2")
	_, err = store.RecordReview(ctx, reviewerActor, capability.RecordReviewCommand{
		ReviewID: "rev-refusal-v2", ReleaseID: relV2.ReleaseID,
		ReleaseDigest: v2Manifest.ReleaseDigest, ToolDigest: v2Manifest.Ref.Digest,
		Verdict: capability.VerdictApproved, RuleVersion: "skill-review-v1", EvidenceDigest: "sha256:evidence-v2",
	})
	requireNoError(t, err, "RecordReview v2")
	refV2 := skillRef()
	refV2.Version = "v2"
	refV2.Digest = "sha256:skill-body-v2"
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), refV2, subKey)
	requireNoError(t, err, "AuthorizeCapability v2 no grant")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing,
		string(relV2.ReleaseID), "rev-refusal-v2", "", refV2, subKey)

	// R6: a rejected review refuses the release (review_rejected).
	v3Manifest := skillManifest()
	v3Manifest.Ref.Version = "v3"
	v3Manifest.Ref.Digest = "sha256:skill-body-v3"
	v3Manifest.ReleaseDigest = "sha256:release-skill-v3"
	relV3, err := store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-skill-refusal-v3", Manifest: v3Manifest,
	})
	requireNoError(t, err, "RegisterRelease v3")
	_, err = store.RecordReview(ctx, reviewerActor, capability.RecordReviewCommand{
		ReviewID: "rev-refusal-v3", ReleaseID: relV3.ReleaseID,
		ReleaseDigest: v3Manifest.ReleaseDigest, ToolDigest: v3Manifest.Ref.Digest,
		Verdict: capability.VerdictRejected, RuleVersion: "skill-review-v1", EvidenceDigest: "sha256:evidence-v3",
	})
	requireNoError(t, err, "RecordReview v3 rejected")
	refV3 := skillRef()
	refV3.Version = "v3"
	refV3.Digest = "sha256:skill-body-v3"
	dec, err = store.AuthorizeCapability(ctx, runtimeCaller(), refV3, subKey)
	requireNoError(t, err, "AuthorizeCapability v3 rejected review")
	checkCapabilityDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected,
		string(relV3.ReleaseID), "rev-refusal-v3", "", refV3, subKey)

	// R6 role gate: the registrar cannot review its own release even when the
	// actor carries the reviewer role under the same subject.
	selfReviewer := capability.TrustedActor{Subject: registrarActor.Subject, Roles: []string{capability.RoleReviewer}}
	_, err = store.RecordReview(ctx, selfReviewer, defaultReviewCmd("rev-self-review", relV1))
	requireErrorIs(t, err, capability.ErrSelfReview, "self-review refused")
}
