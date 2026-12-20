// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestCapabilityPGAuthorityLifecycle(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()

	rel, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "RegisterRelease")
	if rel.ReleaseID != "rel-read-v1" || rel.Manifest != defaultManifest() {
		t.Fatalf("registered release = %+v", rel)
	}
	if !rel.RegisteredAt.Equal(testBaseTime) {
		t.Fatalf("RegisteredAt = %v, want injected clock %v", rel.RegisteredAt, testBaseTime)
	}
	if rel.RegisteredByActor != registrarActor.Subject || !reflect.DeepEqual(rel.RegisteredByRoles, []string{capability.RoleRegistrar}) {
		t.Fatalf("registrar evidence = %q %v", rel.RegisteredByActor, rel.RegisteredByRoles)
	}

	// No ReviewRecord yet: release is known, nothing else is bound.
	dec := env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-read-v1", "", "")
	if dec.Ref != defaultManifest().Ref || dec.SubKey != "tool:read_file" {
		t.Fatalf("deny must bind exact ref/sub_key: %+v", dec)
	}
	if !dec.ObservedAt.Equal(testBaseTime) {
		t.Fatalf("ObservedAt = %v, want %v", dec.ObservedAt, testBaseTime)
	}

	rev, err := env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-read-1", rel))
	requireNoError(t, err, "RecordReview")
	if rev.ReviewSeq != 1 || rev.ReviewID != "rev-read-1" || rev.ReleaseID != "rel-read-v1" {
		t.Fatalf("review receipt = %+v", rev)
	}
	if rev.SourceKind != capability.SourceKindBuiltin || rev.Owner != "vera-agent" {
		t.Fatalf("review must copy source_kind/owner from release: %+v", rev)
	}
	if rev.ReviewerActor != reviewerActor.Subject || !reflect.DeepEqual(rev.ReviewerRoles, []string{capability.RoleReviewer}) {
		t.Fatalf("reviewer evidence = %q %v", rev.ReviewerActor, rev.ReviewerRoles)
	}
	if rev.AssetDigest != nil || rev.AssetSnapshotRef != nil || rev.SupplierRef != nil ||
		rev.TransportKind != nil || rev.CredentialRef != nil || rev.Conditions != nil {
		t.Fatalf("builtin F4 fields must be nil/NULL, got %+v", rev)
	}
	if rev.ValidUntil != nil || rev.SupersedesReviewID != nil {
		t.Fatalf("optional review fields must be nil, got %+v", rev)
	}

	// Approved without any matching Grant.
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-v1", "rev-read-1", "")

	gr, err := env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-1", rel))
	requireNoError(t, err, "Grant")
	if gr.GrantID != "grant-read-1" || gr.Subject != runtimeSubject || gr.Scope != runtimeScope ||
		gr.Ref != defaultManifest().Ref || gr.SubKey != "tool:read_file" {
		t.Fatalf("grant receipt = %+v", gr)
	}

	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")
	if dec.GrantID == "" || dec.ReleaseID == "" || dec.ReviewID == "" {
		t.Fatalf("allow must bind all three matched IDs: %+v", dec)
	}
	if !dec.ObservedAt.Equal(testBaseTime) || dec.Ref != defaultManifest().Ref || dec.SubKey != "tool:read_file" {
		t.Fatalf("allow binding = %+v", dec)
	}

	// Close and reopen the store: durable facts, same decision.
	env.store.Close()
	reopened, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now))
	requireNoError(t, err, "reopen store")
	t.Cleanup(reopened.Close)
	env.store = reopened
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")

	// Re-running the registration seed later (advanced clock) returns the
	// original row with its original generated timestamp and adds no rows.
	env.clock.Advance(3 * time.Hour)
	again, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "idempotent RegisterRelease")
	if !reflect.DeepEqual(again, rel) {
		t.Fatalf("replayed release differs from original receipt:\n got %+v\nwant %+v", again, rel)
	}
	if got := env.count("releases"); got != 1 {
		t.Fatalf("releases after replay = %d, want 1", got)
	}
	if got := env.count("reviews"); got != 1 {
		t.Fatalf("reviews = %d, want 1", got)
	}
	if got := env.count("grants"); got != 1 {
		t.Fatalf("grants = %d, want 1", got)
	}
	if got := env.count("revocations"); got != 0 {
		t.Fatalf("revocations = %d, want 0", got)
	}

	// Authorize is read-only: repeated calls change no fact rows.
	for i := 0; i < 3; i++ {
		dec = env.authorizeDefault()
		checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")
	}
	if env.count("releases") != 1 || env.count("reviews") != 1 || env.count("grants") != 1 || env.count("revocations") != 0 {
		t.Fatalf("Authorize must not write facts")
	}
}

func TestCapabilityPGNewVersionNoInheritance(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	oldRel, _, _ := env.seedAllowed()
	if dec := env.authorizeDefault(); !dec.Allowed {
		t.Fatalf("old version should be allowed after seeding: %+v", dec)
	}

	// New version of the same tool: new review and new grant required.
	v2Manifest := defaultManifest()
	v2Manifest.Ref.Version = "v2"
	v2Manifest.Ref.Digest = "sha256:tool-read-v2"
	v2Manifest.ReleaseDigest = "sha256:release-read-v2"
	v2Ref := v2Manifest.Ref
	v2Rel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-read-v2", Manifest: v2Manifest,
	})
	requireNoError(t, err, "register v2")

	// Old review and old grant do not match the new ref.
	dec := env.mustAuthorize(runtimeCaller(), v2Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-read-v2", "", "")

	// Only a new review: still no new grant.
	v2ReviewCmd := defaultReviewCmd("rev-read-v2", v2Rel)
	_, err = env.store.RecordReview(ctx, reviewerActor, v2ReviewCmd)
	requireNoError(t, err, "review v2")
	dec = env.mustAuthorize(runtimeCaller(), v2Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-v2", "rev-read-v2", "")

	// Wrong scope / subject never match the new grant below. (The grant names
	// the actor as subject, so holding or not holding agent-runtime is not the
	// discriminator here; role-subject matching is covered by the role test.)
	v2GrantCmd := defaultGrantCmd("grant-read-v2", v2Rel)
	_, err = env.store.Grant(ctx, grantorActor, v2GrantCmd)
	requireNoError(t, err, "grant v2")
	dec = env.mustAuthorize(runtimeCaller(), v2Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v2", "rev-read-v2", "grant-read-v2")

	for name, caller := range map[string]contracts.TrustedCaller{
		"wrong-scope": {Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: "scope-beta"},
		"wrong-user":  {Subject: "service:other", Roles: []string{"agent-runtime"}, Scope: runtimeScope},
	} {
		t.Run(name, func(t *testing.T) {
			dec, err := env.authorize(caller, v2Ref, capability.ToolSubKey("read_file"))
			requireNoError(t, err, name)
			checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-v2", "rev-read-v2", "")
		})
	}

	// The old version keeps working through its own facts, never the new ones.
	dec = env.mustAuthorize(runtimeCaller(), oldRel.Manifest.Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")

	// Alias-only change: still a new Release with its own ref/version; old
	// review and old grant do not transfer. Here the new grant exists first.
	aliasManifest := defaultManifest()
	aliasManifest.Ref.Version = "v1-alias"
	aliasManifest.DisplayAlias = "Read File (renamed)"
	aliasManifest.ReleaseDigest = "sha256:release-read-v1-alias"
	aliasRef := aliasManifest.Ref
	aliasRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-read-alias", Manifest: aliasManifest,
	})
	requireNoError(t, err, "register alias release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-alias", aliasRel))
	requireNoError(t, err, "grant alias release")

	dec = env.mustAuthorize(runtimeCaller(), aliasRef, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-read-alias", "", "")

	_, err = env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-read-alias", aliasRel))
	requireNoError(t, err, "review alias release")
	dec = env.mustAuthorize(runtimeCaller(), aliasRef, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-alias", "rev-read-alias", "grant-read-alias")

	// The old display alias is still Release data, not an authorization key:
	// using it as tool_name or sub_key cannot reach any grant.
	aliasAsName := oldRel.Manifest.Ref
	aliasAsName.ToolName = "Read File"
	dec = env.mustAuthorize(runtimeCaller(), aliasAsName, "tool:Read File")
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseUnknown, "", "", "")

	if got := env.count("releases"); got != 3 {
		t.Fatalf("releases = %d, want 3", got)
	}
	if got := env.count("reviews"); got != 3 {
		t.Fatalf("reviews = %d, want 3", got)
	}
	if got := env.count("grants"); got != 3 {
		t.Fatalf("grants = %d, want 3", got)
	}
}

func TestCapabilityPGFailClosed(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	env.seedAllowed()
	ref := defaultManifest().Ref
	subKey := capability.ToolSubKey("read_file")

	unknownRefs := map[string]contracts.CapabilityToolRef{
		"unknown-version": func() contracts.CapabilityToolRef { r := ref; r.Version = "v9"; return r }(),
		"wrong-digest":    func() contracts.CapabilityToolRef { r := ref; r.Digest = "sha256:tool-read-wrong"; return r }(),
		"unknown-server":  func() contracts.CapabilityToolRef { r := ref; r.ServerID = "mcp"; return r }(),
		"unknown-tool":    func() contracts.CapabilityToolRef { r := ref; r.ToolName = "write_file"; return r }(),
	}
	for name, r := range unknownRefs {
		dec, err := env.authorize(runtimeCaller(), r, capability.ToolSubKey(r.ToolName))
		requireNoError(t, err, name)
		checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseUnknown, "", "", "")
		if dec.Ref != r {
			t.Fatalf("%s: deny decision must bind the requested ref, got %+v", name, dec.Ref)
		}
	}

	zero := contracts.AuthorizationDecision{}
	invalidCases := []struct {
		name   string
		caller contracts.TrustedCaller
		ref    contracts.CapabilityToolRef
		subKey string
	}{
		{"empty-caller", contracts.TrustedCaller{}, ref, subKey},
		{"blank-subject", contracts.TrustedCaller{Subject: "  ", Roles: []string{"agent-runtime"}, Scope: runtimeScope}, ref, subKey},
		{"blank-scope", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: " "}, ref, subKey},
		{"no-roles", contracts.TrustedCaller{Subject: runtimeSubject, Scope: runtimeScope}, ref, subKey},
		{"blank-role", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime", " "}, Scope: runtimeScope}, ref, subKey},
		{"empty-ref", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: runtimeScope}, contracts.CapabilityToolRef{}, "tool:"},
		{"ref-missing-digest", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: runtimeScope}, contracts.CapabilityToolRef{ServerID: "builtin", Version: "v1", ToolName: "read_file"}, subKey},
		{"ref-blank-server", contracts.TrustedCaller{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: runtimeScope}, contracts.CapabilityToolRef{ServerID: " ", Version: "v1", ToolName: "read_file", Digest: ref.Digest}, subKey},
		{"subkey-empty", runtimeCaller(), ref, ""},
		{"subkey-wildcard", runtimeCaller(), ref, "*"},
		{"subkey-alias", runtimeCaller(), ref, "tool:Read File"},
		{"subkey-other-tool", runtimeCaller(), ref, "tool:write_file"},
		{"subkey-prefix-only", runtimeCaller(), ref, "tool:"},
		{"subkey-trailing-space", runtimeCaller(), ref, subKey + " "},
	}
	for _, tc := range invalidCases {
		dec, err := env.authorize(tc.caller, tc.ref, tc.subKey)
		requireNoError(t, err, tc.name+" (input_invalid is a deterministic refusal, not an unavailable error)")
		checkDecision(t, dec, false, contracts.AuthorizationReasonInputInvalid, "", "", "")
		if dec.Ref != tc.ref || dec.SubKey != tc.subKey {
			t.Fatalf("%s: input_invalid must bind the requested ref/sub_key, got ref=%+v sub_key=%q", tc.name, dec.Ref, dec.SubKey)
		}
		if !dec.ObservedAt.Equal(env.clock.Now()) {
			t.Fatalf("%s: ObservedAt = %v, want %v", tc.name, dec.ObservedAt, env.clock.Now())
		}
	}

	// Caller with wrong role/scope is a normal grant_missing deny bound to the
	// already determined Release and Review.
	for _, caller := range []contracts.TrustedCaller{
		{Subject: runtimeSubject, Roles: []string{"agent-runtime"}, Scope: "scope-beta"},
		{Subject: runtimeSubject, Roles: []string{"agent-runtime", "extra"}, Scope: runtimeScope},
	} {
		dec, err := env.authorize(caller, ref, subKey)
		requireNoError(t, err, "wrong caller")
		if caller.Scope == runtimeScope {
			// Extra role does not remove the matching agent-runtime role.
			checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")
			continue
		}
		checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-v1", "rev-read-1", "")
	}

	// Canceled context: error wins, decision is zero (unavailable, never allow).
	canceled, cancel := context.WithCancel(ctxBackground())
	cancel()
	dec, err := env.store.Authorize(canceled, runtimeCaller(), ref, subKey)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Authorize error = %v, want context.Canceled", err)
	}
	if dec != zero {
		t.Fatalf("Authorize with canceled context returned non-zero decision %+v", dec)
	}

	// Closed store / broken connection: error wins, zero decision.
	broken, err := capability.Open(env.ctx(), env.dsn, capability.WithClock(env.clock.Now))
	requireNoError(t, err, "open second store")
	broken.Close()
	dec, err = broken.Authorize(env.ctx(), runtimeCaller(), ref, subKey)
	if err == nil {
		t.Fatalf("Authorize on closed store returned nil error (decision %+v)", dec)
	}
	if dec != zero {
		t.Fatalf("Authorize on closed store returned non-zero decision %+v", dec)
	}

	// A storage/query failure (table missing) is an error, never an allow.
	_, err = env.ownerPool.Exec(env.ctx(), `ALTER TABLE capability.grants RENAME TO grants_offline`)
	requireNoError(t, err, "rename grants table")
	dec, err = env.store.Authorize(env.ctx(), runtimeCaller(), ref, subKey)
	if err == nil {
		t.Fatalf("Authorize with missing grants table returned nil error")
	}
	if dec != zero {
		t.Fatalf("Authorize with missing grants table returned non-zero decision %+v", dec)
	}
	_, err = env.ownerPool.Exec(env.ctx(), `ALTER TABLE capability.grants_offline RENAME TO grants`)
	requireNoError(t, err, "restore grants table")

	// The healthy store still works afterwards (failure did not corrupt state).
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")

	// A nil error allow must always carry all three IDs. This is asserted for
	// every allowed decision in checkDecision; assert the concrete shape here.
	if !dec.Allowed || dec.GrantID == "" || dec.ReleaseID == "" || dec.ReviewID == "" {
		t.Fatalf("allow decision is missing matched IDs: %+v", dec)
	}

	// Stored review facts that violate write-side invariants are reported as
	// an error (zero decision), never as an allow. A superuser can only create
	// such rows by disabling the guard triggers; emulate that here and restore
	// the triggers and rows afterwards.
	corruptManifest := defaultManifest()
	corruptManifest.Ref.Version = "v-corrupt"
	corruptManifest.Ref.Digest = "sha256:tool-read-corrupt"
	corruptManifest.ReleaseDigest = "sha256:release-read-corrupt"
	corruptRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-corrupt", Manifest: corruptManifest,
	})
	requireNoError(t, err, "register corrupt-probe release")
	_, err = env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-corrupt-ok", corruptRel))
	requireNoError(t, err, "review corrupt-probe release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-corrupt", corruptRel))
	requireNoError(t, err, "grant corrupt-probe release")
	corruptRef := corruptManifest.Ref
	dec, err = env.authorize(runtimeCaller(), corruptRef, subKey)
	requireNoError(t, err, "authorize corrupt-probe release before tamper")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-corrupt", "rev-corrupt-ok", "grant-corrupt")

	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews DISABLE TRIGGER USER`)
	requireNoError(t, err, "disable review triggers for corruption probe")
	const rawSelfReviewHigher = `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('rev-corrupt-self', 'rel-corrupt', 'sha256:release-read-corrupt', 'sha256:tool-read-corrupt',
		 'builtin', 'vera-agent', 'service:registrar', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-corrupt', now())`
	_, err = env.ownerPool.Exec(ctx, rawSelfReviewHigher)
	requireNoError(t, err, "insert corrupt self-review with triggers disabled")
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews ENABLE TRIGGER USER`)
	requireNoError(t, err, "re-enable review triggers")
	dec, err = env.authorize(runtimeCaller(), corruptRef, subKey)
	if err == nil || dec != zero {
		t.Fatalf("self-reviewed effective review: expected error + zero decision, got dec=%+v err=%v", dec, err)
	}

	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews DISABLE TRIGGER USER`)
	requireNoError(t, err, "disable review triggers for first cleanup")
	_, err = env.ownerPool.Exec(ctx, `DELETE FROM capability.reviews WHERE review_id = 'rev-corrupt-self'`)
	requireNoError(t, err, "delete corrupt probe review")
	const rawWrongDigestHigher = `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('rev-corrupt-digest', 'rel-corrupt', 'sha256:release-wrong', 'sha256:tool-read-corrupt',
		 'builtin', 'vera-agent', 'service:other-reviewer', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-corrupt', now())`
	_, err = env.ownerPool.Exec(ctx, rawWrongDigestHigher)
	requireNoError(t, err, "insert corrupt digest-review with triggers disabled")
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews ENABLE TRIGGER USER`)
	requireNoError(t, err, "re-enable review triggers after digest probe")
	dec, err = env.authorize(runtimeCaller(), corruptRef, subKey)
	if err == nil || dec != zero {
		t.Fatalf("digest-mismatched effective review: expected error + zero decision, got dec=%+v err=%v", dec, err)
	}
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews DISABLE TRIGGER USER`)
	requireNoError(t, err, "disable review triggers for final cleanup")
	_, err = env.ownerPool.Exec(ctx, `DELETE FROM capability.reviews WHERE review_id = 'rev-corrupt-digest'`)
	requireNoError(t, err, "delete corrupt digest review")
	_, err = env.ownerPool.Exec(ctx, `ALTER TABLE capability.reviews ENABLE TRIGGER USER`)
	requireNoError(t, err, "re-enable review triggers after cleanup")
	dec, err = env.authorize(runtimeCaller(), corruptRef, subKey)
	requireNoError(t, err, "authorize corrupt-probe release after restore")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-corrupt", "rev-corrupt-ok", "grant-corrupt")
}

func ctxBackground() context.Context { return context.Background() }

func TestCapabilityPGMigrationAndSchemaCheck(t *testing.T) {
	db := newTestDatabase(t)
	ctx := context.Background()

	// Fresh database without the capability schema: Open fails closed.
	_, err := capability.Open(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaMissing, "Open before migration")

	first, err := capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "first Migrate")
	if first.PreviousVersion != 0 || first.Version != capability.SchemaVersion || len(first.Applied) != 3 {
		t.Fatalf("first MigrationResult = %+v", first)
	}
	if first.Applied[0].Version != 1 || first.Applied[0].Name != "capability_schema" ||
		first.Applied[1].Version != 2 || first.Applied[1].Name != "builtin_review_f4_null" ||
		first.Applied[2].Version != 3 || first.Applied[2].Name != "skill_support" {
		t.Fatalf("first applied migrations = %+v", first.Applied)
	}
	second, err := capability.Migrate(ctx, db.dsn)
	requireNoError(t, err, "second Migrate")
	if second.PreviousVersion != capability.SchemaVersion || second.Version != capability.SchemaVersion || len(second.Applied) != 0 {
		t.Fatalf("second MigrationResult = %+v", second)
	}

	// Only the capability schema exists; the module never touches agent tables.
	var agentSchemas int
	requireNoError(t, db.ownerPool.QueryRow(ctx, `SELECT count(*) FROM information_schema.schemata WHERE schema_name = 'agent'`).Scan(&agentSchemas), "count agent schemas")
	if agentSchemas != 0 {
		t.Fatalf("migration created an agent schema unexpectedly")
	}
	rows, err := db.ownerPool.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = 'capability' ORDER BY table_name`)
	requireNoError(t, err, "list capability tables")
	var tables []string
	for rows.Next() {
		var name string
		requireNoError(t, rows.Scan(&name), "scan table name")
		tables = append(tables, name)
	}
	requireNoError(t, rows.Err(), "list capability tables")
	rows.Close()
	wantTables := []string{"grants", "releases", "reviews", "revocations", "schema_migrations",
		"skill_audit_delivered", "skill_audit_outbox", "skill_grants", "skill_releases", "skill_reviews", "skill_revocations"}
	if !reflect.DeepEqual(tables, wantTables) {
		t.Fatalf("capability tables = %v, want %v", tables, wantTables)
	}

	store, err := capability.Open(ctx, db.dsn)
	requireNoError(t, err, "Open after migration")
	requireNoError(t, store.CheckSchema(ctx), "CheckSchema after migration")
	store.Close()

	// A ledger ahead of the binary is a version mismatch, not a silent start.
	_, err = db.ownerPool.Exec(ctx, `INSERT INTO capability.schema_migrations (version, name) VALUES (999, 'from-the-future')`)
	requireNoError(t, err, "insert future ledger row")
	_, err = capability.Open(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaVersionMismatch, "Open with future ledger row")
	_, err = capability.Migrate(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaVersionMismatch, "Migrate with future ledger row")
	_, err = db.ownerPool.Exec(ctx, `DELETE FROM capability.schema_migrations WHERE version = 999`)
	requireNoError(t, err, "remove future ledger row")

	// A ledger row with the right max version but a wrong name is a mismatch.
	_, err = db.ownerPool.Exec(ctx, `UPDATE capability.schema_migrations SET name = 'renamed' WHERE version = 1`)
	requireNoError(t, err, "rename ledger row")
	_, err = capability.Open(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaVersionMismatch, "Open with renamed ledger row")
	_, err = db.ownerPool.Exec(ctx, `UPDATE capability.schema_migrations SET name = 'capability_schema' WHERE version = 1`)
	requireNoError(t, err, "restore ledger row name")

	// A missing fact table is ErrSchemaMissing even when the ledger is current.
	_, err = db.ownerPool.Exec(ctx, `ALTER TABLE capability.grants RENAME TO grants_missing_probe`)
	requireNoError(t, err, "hide grants table")
	_, err = capability.Open(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaMissing, "Open with missing grants table")
	_, err = db.ownerPool.Exec(ctx, `ALTER TABLE capability.grants_missing_probe RENAME TO grants`)
	requireNoError(t, err, "restore grants table")

	// A ledger that lost the applied migration is also a mismatch.
	_, err = db.ownerPool.Exec(ctx, `DELETE FROM capability.schema_migrations WHERE version = 1`)
	requireNoError(t, err, "delete applied ledger row")
	_, err = capability.Open(ctx, db.dsn)
	requireErrorIs(t, err, capability.ErrSchemaVersionMismatch, "Open with empty ledger")
}

func TestCapabilityPGMigrationSerializes(t *testing.T) {
	db := newTestDatabase(t)
	ctx := context.Background()
	const workers = 2
	errs := make([]error, workers)
	results := make([]capability.MigrationResult, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = capability.Migrate(ctx, db.dsn)
		}(i)
	}
	close(start)
	wg.Wait()
	migrations, err := capability.Migrations()
	requireNoError(t, err, "Migrations")
	appliedTotal := 0
	for i := 0; i < workers; i++ {
		requireNoError(t, errs[i], "concurrent Migrate")
		if results[i].Version != capability.SchemaVersion {
			t.Fatalf("worker %d final version = %d, want %d", i, results[i].Version, capability.SchemaVersion)
		}
		appliedTotal += len(results[i].Applied)
	}
	if appliedTotal != len(migrations) {
		t.Fatalf("total applied migrations across concurrent migrators = %d, want %d", appliedTotal, len(migrations))
	}
	var ledgerRows int
	requireNoError(t, db.ownerPool.QueryRow(ctx, `SELECT count(*) FROM capability.schema_migrations`).Scan(&ledgerRows), "count ledger rows")
	if ledgerRows != len(migrations) {
		t.Fatalf("ledger rows = %d, want %d", ledgerRows, len(migrations))
	}

	// Migration files are ordered and end at SchemaVersion.
	if len(migrations) == 0 || migrations[len(migrations)-1].Version != capability.SchemaVersion {
		t.Fatalf("embedded migrations = %d entries, last version unexpected", len(migrations))
	}
	for i := 1; i < len(migrations); i++ {
		if migrations[i].Version <= migrations[i-1].Version || migrations[i].Version <= 0 {
			t.Fatalf("migration versions are not strictly increasing: %+v", migrations)
		}
	}
	if !strings.Contains(migrations[0].SQL, "CREATE TABLE capability.releases") {
		t.Fatalf("migration 1 does not contain the releases DDL")
	}
}
