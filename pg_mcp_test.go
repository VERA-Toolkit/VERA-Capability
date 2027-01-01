// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	mcpTestServerID       = "searchsvc"
	mcpTestVersion        = "v1"
	mcpTestSnapshotDigest = "sha256:mcp-snapshot-v1"
	mcpTestReleaseID      = "rel-mcp-v1"
	mcpTestOwner          = "team:platform"
)

func newMCPTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db := newTestDatabase(t)
	ctx := context.Background()
	if _, err := capability.Migrate(ctx, db.dsn); err != nil {
		t.Fatalf("migrate temporary database: %v", err)
	}
	clock := newTestClock(testBaseTime)
	store, err := capability.Open(ctx, db.dsn,
		capability.WithClock(clock.Now),
		capability.WithSkillType(true),
		capability.WithMCPType(true))
	if err != nil {
		t.Fatalf("open mcp store: %v", err)
	}
	t.Cleanup(store.Close)
	migrator, err := capability.NewMigrator(db.dsn)
	if err != nil {
		t.Fatalf("new migrator: %v", err)
	}
	return &testEnv{testDatabase: db, t: t, clock: clock, store: store, migrator: migrator}
}

func mcpTwoTools() []capability.MCPToolSpec {
	return []capability.MCPToolSpec{
		{ToolName: "search", ToolDigest: "sha256:tool-search-v1"},
		{ToolName: "index_doc", ToolDigest: "sha256:tool-index-v1"},
	}
}

func mcpRegisterCmd(releaseID, version string, tools []capability.MCPToolSpec) capability.RegisterMCPServerReleaseCommand {
	return capability.RegisterMCPServerReleaseCommand{
		ReleaseID:     contracts.ReleaseID(releaseID),
		ServerID:      mcpTestServerID,
		Version:       version,
		ReleaseDigest: mcpTestSnapshotDigest,
		SourceKind:    capability.SourceKindOperations,
		Owner:         mcpTestOwner,
		DisplayAlias:  "Search Suite",
		Tools:         tools,
	}
}

func (e *testEnv) mcpReviewTool(rel capability.Release, reviewID string) capability.ReviewRecord {
	e.t.Helper()
	snapshot := "snapshot://mcp/" + rel.Manifest.Ref.ServerID + "/" + rel.Manifest.Ref.Version
	transport := "http"
	assetDigest := "sha256:asset-" + rel.Manifest.Ref.ToolName
	credential := "credential-ref:" + rel.Manifest.Ref.ServerID
	rec, err := e.store.RecordReview(e.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID:         contracts.ReviewID(reviewID),
		ReleaseID:        rel.ReleaseID,
		ReleaseDigest:    rel.Manifest.ReleaseDigest,
		ToolDigest:       rel.Manifest.Ref.Digest,
		Verdict:          capability.VerdictApproved,
		RuleVersion:      "mcp-review-v1",
		EvidenceDigest:   "sha256:evidence-" + rel.Manifest.Ref.ToolName,
		AssetDigest:      &assetDigest,
		AssetSnapshotRef: &snapshot,
		TransportKind:    &transport,
		CredentialRef:    &credential,
	})
	if err != nil {
		e.t.Fatalf("review mcp release %s: %v", rel.ReleaseID, err)
	}
	return rec
}

func (e *testEnv) mcpReviewToolWith(rel capability.Release, reviewID string, verdict capability.ReviewVerdict, validUntil *time.Time, supersedes *contracts.ReviewID) capability.ReviewRecord {
	e.t.Helper()
	snapshot := "snapshot://mcp/" + rel.Manifest.Ref.ServerID + "/" + rel.Manifest.Ref.Version
	transport := "http"
	assetDigest := "sha256:asset-" + rel.Manifest.Ref.ToolName
	credential := "credential-ref:" + rel.Manifest.Ref.ServerID
	rec, err := e.store.RecordReview(e.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID: contracts.ReviewID(reviewID), ReleaseID: rel.ReleaseID,
		ReleaseDigest: rel.Manifest.ReleaseDigest, ToolDigest: rel.Manifest.Ref.Digest,
		Verdict: verdict, RuleVersion: "mcp-review-v1",
		EvidenceDigest: "sha256:evidence-" + rel.Manifest.Ref.ToolName,
		AssetDigest:    &assetDigest, AssetSnapshotRef: &snapshot,
		TransportKind: &transport, CredentialRef: &credential,
		ValidUntil: validUntil, SupersedesReviewID: supersedes,
	})
	if err != nil {
		e.t.Fatalf("review mcp release %s (%s): %v", rel.ReleaseID, reviewID, err)
	}
	return rec
}

func (e *testEnv) mcpGrantTool(rel capability.Release, grantID string) capability.Grant {
	e.t.Helper()
	cmd := capability.GrantCommand{
		GrantID:     contracts.GrantID(grantID),
		SubjectKind: capability.SubjectRole,
		Subject:     "agent-runtime",
		Scope:       runtimeScope,
		Ref:         rel.Manifest.Ref,
		SubKey:      capability.MCPSubKey(rel.Manifest.Ref.ToolName),
	}
	grant, err := e.store.Grant(e.ctx(), independentGrantor, cmd)
	if err != nil {
		e.t.Fatalf("grant mcp tool %s: %v", rel.ReleaseID, err)
	}
	return grant
}

func mcpReceiptByTool(t *testing.T, receipt capability.MCPServerRelease) map[string]capability.Release {
	t.Helper()
	out := make(map[string]capability.Release, len(receipt.Releases))
	for _, rel := range receipt.Releases {
		out[rel.Manifest.Ref.ToolName] = rel
	}
	return out
}

func TestCapabilityPGMCPRegisterExpandsPerToolReleases(t *testing.T) {
	env := newMCPTestEnv(t)
	before := env.count("releases")

	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "register mcp server release")
	if len(receipt.Releases) != 2 {
		t.Fatalf("receipt.Releases = %d, want 2", len(receipt.Releases))
	}
	if receipt.Releases[0].Manifest.Ref.ToolName != "index_doc" || receipt.Releases[1].Manifest.Ref.ToolName != "search" {
		t.Fatalf("receipt releases not ordered by tool name: %+v", receipt.Releases)
	}
	if receipt.ServerID != mcpTestServerID || receipt.Version != mcpTestVersion ||
		receipt.ReleaseDigest != mcpTestSnapshotDigest || receipt.SourceKind != capability.SourceKindOperations {
		t.Fatalf("receipt header = %+v", receipt)
	}
	for _, rel := range receipt.Releases {
		tool := rel.Manifest.Ref.ToolName
		if rel.ReleaseID != contracts.ReleaseID(mcpTestReleaseID+":"+tool) {
			t.Fatalf("derived release id = %q, want %s:%s", rel.ReleaseID, mcpTestReleaseID, tool)
		}
		if rel.Manifest.CapabilityType != capability.CapabilityTypeMCP ||
			rel.Manifest.CapabilityID != capability.MCPCapabilityID(mcpTestServerID, tool) ||
			rel.Manifest.SourceKind != capability.SourceKindOperations ||
			rel.Manifest.Owner != mcpTestOwner ||
			rel.Manifest.ReleaseDigest != mcpTestSnapshotDigest ||
			rel.Manifest.Ref.Version != mcpTestVersion ||
			rel.Manifest.Ref.ServerID != mcpTestServerID ||
			rel.Manifest.DisplayAlias != "Search Suite" ||
			rel.RegisteredByActor != registrarActor.Subject {
			t.Fatalf("unexpected manifest for %s: %+v", tool, rel)
		}
		if rel.Manifest.Ref.Digest == "" {
			t.Fatalf("tool digest missing for %s", tool)
		}
	}
	if got := env.count("releases"); got != before+2 {
		t.Fatalf("releases count = %d, want %d", got, before+2)
	}

	// Identical replay returns the original rows and appends nothing.
	replay, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "replay mcp server release")
	if !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("replay receipt differs:\nfirst=%+v\nreplay=%+v", receipt, replay)
	}
	if got := env.count("releases"); got != before+2 {
		t.Fatalf("releases after replay = %d, want %d", got, before+2)
	}

	// Same release id with a different request field is a conflict.
	changed := mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools())
	changed.ReleaseDigest = "sha256:other-snapshot"
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, changed)
	requireErrorIs(t, err, capability.ErrConflict, "same release id with different fields")

	// Same natural keys with a different release id is a conflict.
	otherID := mcpRegisterCmd("rel-mcp-other-v1", mcpTestVersion, mcpTwoTools())
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, otherID)
	requireErrorIs(t, err, capability.ErrConflict, "natural key collision")
	if got := env.count("releases"); got != before+2 {
		t.Fatalf("releases after conflicts = %d, want %d", got, before+2)
	}

	// Qualified name over 64 bytes is refused without appending rows.
	longCmd := mcpRegisterCmd("rel-mcp-long-v1", "v2", []capability.MCPToolSpec{
		{ToolName: strings.Repeat("b", 30), ToolDigest: "sha256:tool-v1"},
	})
	longCmd.ServerID = strings.Repeat("a", 30)
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, longCmd)
	requireErrorIs(t, err, capability.ErrInvalidInput, "over-long qualified name")

	// Supplier source kind is accepted and shares the same expansion shape.
	supplier := mcpRegisterCmd("rel-mcp-v3", "v3", []capability.MCPToolSpec{
		{ToolName: "lookup", ToolDigest: "sha256:tool-lookup-v3"},
	})
	supplier.SourceKind = capability.SourceKindSupplier
	supplierReceipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, supplier)
	requireNoError(t, err, "register supplier mcp release")
	if supplierReceipt.Releases[0].Manifest.SourceKind != capability.SourceKindSupplier {
		t.Fatalf("supplier source kind = %q", supplierReceipt.Releases[0].Manifest.SourceKind)
	}

	// Raw SQL: unpaired source kind and wrong capability id shape are refused.
	_, err = env.ownerPool.Exec(env.ctx(), `INSERT INTO capability.releases
		(release_id, capability_type, capability_id, version, server_id, tool_name, tool_digest,
		 release_digest, source_kind, owner, registered_by_actor, registered_by_roles, registered_at)
		VALUES ('raw-mcp-bad-source', 'mcp', 'searchsvc:raw', 'v9', 'searchsvc', 'raw',
		 'sha256:tool', 'sha256:rel', 'department', 'team:platform', 'service:registrar',
		 ARRAY['capability-registrar'], now())`)
	requireSQLState(t, err, "23514")

	_, err = env.ownerPool.Exec(env.ctx(), `INSERT INTO capability.releases
		(release_id, capability_type, capability_id, version, server_id, tool_name, tool_digest,
		 release_digest, source_kind, owner, registered_by_actor, registered_by_roles, registered_at)
		VALUES ('raw-mcp-bad-id', 'mcp', 'raw', 'v9', 'searchsvc', 'raw',
		 'sha256:tool', 'sha256:rel', 'operations', 'team:platform', 'service:registrar',
		 ARRAY['capability-registrar'], now())`)
	requireSQLState(t, err, "23514")

	// Raw SQL: the grant guard binds the sub_key prefix to the release type.
	_, err = env.ownerPool.Exec(env.ctx(), `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest,
		 sub_key, granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-grant-wrong-subkey', 'role', 'agent-runtime', 'scope-alpha', 'searchsvc', 'v1',
		 'search', 'sha256:tool-search-v1', 'mcp:other', 'service:grantor',
		 ARRAY['capability-grantor'], now())`)
	requireSQLState(t, err, "23514")

	// Raw SQL: an MCP review must bind a reviewed snapshot reference.
	_, err = env.ownerPool.Exec(env.ctx(), `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner,
		 reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('raw-review-nosnap', $1, $2, $3, 'operations', $4, 'service:reviewer',
		 ARRAY['capability-reviewer'], 'approved', 'mcp-review-v1', 'sha256:evidence-raw', now())`,
		string(receipt.Releases[1].ReleaseID), mcpTestSnapshotDigest, "sha256:tool-search-v1", mcpTestOwner)
	requireSQLState(t, err, "23514")
}

func TestCapabilityPGMCPReviewGrantAuthorizeExactTool(t *testing.T) {
	env := newMCPTestEnv(t)
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "register mcp server release")
	byTool := mcpReceiptByTool(t, receipt)
	searchRel, indexRel := byTool["search"], byTool["index_doc"]

	// Review requires the reviewed snapshot reference; F4 fields are persisted.
	searchReview := env.mcpReviewTool(searchRel, "review-mcp-search-v1")
	if searchReview.AssetSnapshotRef == nil || *searchReview.AssetSnapshotRef == "" {
		t.Fatalf("mcp review snapshot ref not stored: %+v", searchReview)
	}
	if searchReview.TransportKind == nil || searchReview.CredentialRef == nil || searchReview.AssetDigest == nil {
		t.Fatalf("mcp review F4 fields not stored: %+v", searchReview)
	}
	reviewCount := env.count("reviews")
	again, err := env.store.RecordReview(env.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID:         "review-mcp-search-v1",
		ReleaseID:        searchRel.ReleaseID,
		ReleaseDigest:    searchRel.Manifest.ReleaseDigest,
		ToolDigest:       searchRel.Manifest.Ref.Digest,
		Verdict:          capability.VerdictApproved,
		RuleVersion:      "mcp-review-v1",
		EvidenceDigest:   "sha256:evidence-" + searchRel.Manifest.Ref.ToolName,
		AssetDigest:      searchReview.AssetDigest,
		AssetSnapshotRef: searchReview.AssetSnapshotRef,
		TransportKind:    searchReview.TransportKind,
		CredentialRef:    searchReview.CredentialRef,
	})
	requireNoError(t, err, "replay mcp review")
	if !reflect.DeepEqual(searchReview, again) || env.count("reviews") != reviewCount {
		t.Fatalf("mcp review replay changed facts: %+v vs %+v (count %d)", searchReview, again, env.count("reviews"))
	}

	// Missing snapshot reference is refused before appending.
	_, err = env.store.RecordReview(env.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID: "review-mcp-nosnap", ReleaseID: indexRel.ReleaseID,
		ReleaseDigest: indexRel.Manifest.ReleaseDigest, ToolDigest: indexRel.Manifest.Ref.Digest,
		Verdict: capability.VerdictApproved, RuleVersion: "mcp-review-v1",
		EvidenceDigest: "sha256:evidence-index",
	})
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp review without asset_snapshot_ref")
	if env.count("reviews") != reviewCount {
		t.Fatalf("reviews count changed after refused review")
	}

	// Self-review: an actor holding both roles that also registered is refused.
	both := capability.TrustedActor{Subject: registrarActor.Subject,
		Roles: []string{capability.RoleRegistrar, capability.RoleReviewer}}
	_, err = env.store.RecordReview(env.ctx(), both, capability.RecordReviewCommand{
		ReviewID: "review-mcp-self", ReleaseID: searchRel.ReleaseID,
		ReleaseDigest: searchRel.Manifest.ReleaseDigest, ToolDigest: searchRel.Manifest.Ref.Digest,
		Verdict: capability.VerdictApproved, RuleVersion: "mcp-review-v1", EvidenceDigest: "sha256:self",
		AssetSnapshotRef: searchReview.AssetSnapshotRef,
	})
	requireErrorIs(t, err, capability.ErrSelfReview, "mcp self review")

	env.mcpReviewTool(indexRel, "review-mcp-index-v1")

	// Grant the exact (server_id, version, tool_name) triple for search only.
	grant := env.mcpGrantTool(searchRel, "grant-mcp-search-v1")
	if grant.SubKey != capability.MCPSubKey("search") {
		t.Fatalf("grant sub_key = %q", grant.SubKey)
	}

	dec, err := env.store.Authorize(env.ctx(), runtimeCaller(), searchRel.Manifest.Ref, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize granted mcp tool")
	if !dec.Allowed || dec.GrantID != grant.GrantID || dec.ReleaseID != searchRel.ReleaseID || dec.ReviewID != searchReview.ReviewID {
		t.Fatalf("authorize granted mcp tool decision = %+v", dec)
	}

	// The ungranted tool of the same server/version is denied with grant_missing.
	dec, err = env.store.Authorize(env.ctx(), runtimeCaller(), indexRel.Manifest.Ref, capability.MCPSubKey("index_doc"))
	requireNoError(t, err, "authorize ungranted mcp tool")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonGrantMissing {
		t.Fatalf("ungranted tool decision = %+v, want grant_missing", dec)
	}

	// Wrong digest is release_unknown; tool sub_key on an mcp row is input invalid.
	wrongDigest := searchRel.Manifest.Ref
	wrongDigest.Digest = "sha256:wrong"
	dec, err = env.store.Authorize(env.ctx(), runtimeCaller(), wrongDigest, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize wrong digest")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonReleaseUnknown {
		t.Fatalf("wrong digest decision = %+v, want release_unknown", dec)
	}
	dec, err = env.store.Authorize(env.ctx(), runtimeCaller(), searchRel.Manifest.Ref, capability.ToolSubKey("search"))
	requireNoError(t, err, "authorize mcp row with tool sub_key")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonReleaseUnknown {
		t.Fatalf("tool sub_key on mcp row decision = %+v, want release_unknown (no tool release)", dec)
	}

	// The neutral type-routed port authorizes the same exact tool.
	capRef := capability.CapabilityRef{
		Type: capability.CapabilityTypeMCP, ID: capability.MCPCapabilityID(mcpTestServerID, "search"),
		Version: mcpTestVersion, Digest: searchRel.Manifest.Ref.Digest,
	}
	capDec, err := env.store.AuthorizeCapability(env.ctx(), runtimeCaller(), capRef, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize capability mcp")
	if !capDec.Allowed || capDec.GrantID != grant.GrantID {
		t.Fatalf("neutral mcp decision = %+v", capDec)
	}
	badCapDec, err := env.store.AuthorizeCapability(env.ctx(), runtimeCaller(), capRef, capability.ToolSubKey("search"))
	requireNoError(t, err, "authorize capability mcp wrong sub_key")
	if badCapDec.Allowed || badCapDec.Reason != contracts.AuthorizationReasonInputInvalid {
		t.Fatalf("neutral mcp wrong sub_key decision = %+v", badCapDec)
	}

	// A new server version never inherits the previous grant.
	v2Receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd("rel-mcp-v2", "v2", mcpTwoTools()))
	requireNoError(t, err, "register mcp v2")
	v2 := mcpReceiptByTool(t, v2Receipt)["search"]
	env.mcpReviewTool(v2, "review-mcp-search-v2")
	dec, err = env.store.Authorize(env.ctx(), runtimeCaller(), v2.Manifest.Ref, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize mcp v2")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonGrantMissing {
		t.Fatalf("v2 decision = %+v, want grant_missing (no inherited grant)", dec)
	}

	// Listing shows all four rows (v1 + v2 tools) with derived active lifecycle.
	listed, err := env.store.ListMCPReleases(env.ctx())
	requireNoError(t, err, "list mcp releases")
	if len(listed) != 4 {
		t.Fatalf("listed mcp releases = %d, want 4", len(listed))
	}
	for _, row := range listed {
		if row.Lifecycle != capability.LifecycleActive {
			t.Fatalf("listed row lifecycle = %q, want active", row.Lifecycle)
		}
	}
}

func TestCapabilityPGMCPRevokeVersionBlocksAllTools(t *testing.T) {
	env := newMCPTestEnv(t)
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "register mcp server release")
	byTool := mcpReceiptByTool(t, receipt)
	searchRel, indexRel := byTool["search"], byTool["index_doc"]
	env.mcpReviewTool(searchRel, "review-mcp-search-v1")
	env.mcpReviewTool(indexRel, "review-mcp-index-v1")
	env.mcpGrantTool(searchRel, "grant-mcp-search-v1")
	env.mcpGrantTool(indexRel, "grant-mcp-index-v1")

	for _, rel := range []capability.Release{searchRel, indexRel} {
		dec, err := env.store.Authorize(env.ctx(), runtimeCaller(), rel.Manifest.Ref,
			capability.MCPSubKey(rel.Manifest.Ref.ToolName))
		requireNoError(t, err, "authorize before revoke")
		if !dec.Allowed {
			t.Fatalf("tool %s not allowed before revoke: %+v", rel.ReleaseID, dec)
		}
	}

	revocations, err := env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-mcp-v1", ServerID: mcpTestServerID, Version: mcpTestVersion,
			Reason: "withdraw server version",
		})
	requireNoError(t, err, "revoke mcp server version")
	if len(revocations) != 2 {
		t.Fatalf("version revocations = %d, want 2", len(revocations))
	}
	if revocations[0].TargetID != string(indexRel.ReleaseID) || revocations[1].TargetID != string(searchRel.ReleaseID) {
		t.Fatalf("revocation order/targets = %+v", revocations)
	}
	for _, rv := range revocations {
		if rv.TargetKind != capability.RevokeTargetRelease || rv.Actor != revokerActor.Subject ||
			rv.RevocationID != contracts.RevocationID("rev-mcp-v1:"+strings.TrimPrefix(rv.TargetID, mcpTestReleaseID+":")) {
			t.Fatalf("unexpected revocation row: %+v", rv)
		}
	}
	if got := env.count("revocations"); got != 2 {
		t.Fatalf("revocations count = %d, want 2", got)
	}

	for _, rel := range []capability.Release{searchRel, indexRel} {
		dec, err := env.store.Authorize(env.ctx(), runtimeCaller(), rel.Manifest.Ref,
			capability.MCPSubKey(rel.Manifest.Ref.ToolName))
		requireNoError(t, err, "authorize after revoke")
		if dec.Allowed || dec.Reason != contracts.AuthorizationReasonReleaseRevoked {
			t.Fatalf("revoked tool %s decision = %+v, want release_revoked", rel.ReleaseID, dec)
		}
		capRef := capability.CapabilityRef{
			Type: capability.CapabilityTypeMCP, ID: rel.Manifest.CapabilityID,
			Version: rel.Manifest.Ref.Version, Digest: rel.Manifest.Ref.Digest,
		}
		capDec, err := env.store.AuthorizeCapability(env.ctx(), runtimeCaller(), capRef,
			capability.MCPSubKey(rel.Manifest.Ref.ToolName))
		requireNoError(t, err, "authorize capability after revoke")
		if capDec.Allowed || capDec.Reason != contracts.AuthorizationReasonReleaseRevoked {
			t.Fatalf("neutral revoked tool %s decision = %+v", rel.ReleaseID, capDec)
		}
	}

	// Replay is idempotent and appends nothing.
	replay, err := env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-mcp-v1", ServerID: mcpTestServerID, Version: mcpTestVersion,
			Reason: "withdraw server version",
		})
	requireNoError(t, err, "replay revoke mcp server version")
	if !reflect.DeepEqual(revocations, replay) || env.count("revocations") != 2 {
		t.Fatalf("revocation replay changed facts: %+v vs %+v", revocations, replay)
	}

	// Same revocation id with different reason conflicts.
	_, err = env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-mcp-v1", ServerID: mcpTestServerID, Version: mcpTestVersion,
			Reason: "different reason",
		})
	requireErrorIs(t, err, capability.ErrConflict, "revocation id with different reason")

	// A different revocation id for an already revoked version returns AlreadyRevoked.
	_, err = env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-mcp-other", ServerID: mcpTestServerID, Version: mcpTestVersion,
			Reason: "second attempt",
		})
	requireErrorIs(t, err, capability.ErrAlreadyRevoked, "second revocation id for revoked version")
	var already *capability.AlreadyRevokedError
	if !errors.As(err, &already) {
		t.Fatalf("error = %v, want *AlreadyRevokedError", err)
	}

	// Listing derives revoked lifecycle for both tools.
	listed, err := env.store.ListMCPReleases(env.ctx())
	requireNoError(t, err, "list revoked mcp releases")
	if len(listed) != 2 {
		t.Fatalf("listed = %d, want 2", len(listed))
	}
	for _, row := range listed {
		if row.Lifecycle != capability.LifecycleRevoked {
			t.Fatalf("listed lifecycle = %q, want revoked", row.Lifecycle)
		}
	}

	// Server-version revocation refuses a non-MCP server and unknown versions.
	toolCmd := defaultRegisterCmd()
	toolCmd.ReleaseID = "rel-tool-v9"
	toolCmd.Manifest.Ref.Version = "v9"
	_, err = env.store.RegisterRelease(env.ctx(), registrarActor, toolCmd)
	requireNoError(t, err, "register tool release v9")
	_, err = env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-tool-version", ServerID: "builtin", Version: "v9", Reason: "not mcp",
		})
	requireErrorIs(t, err, capability.ErrInvalidInput, "server-version revoke on non-mcp release")
	_, err = env.store.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-missing", ServerID: "searchsvc", Version: "v404", Reason: "missing",
		})
	requireErrorIs(t, err, capability.ErrReleaseNotFound, "server-version revoke on unknown version")

	// Facts survive a restart on a fresh store handle.
	reopened, err := capability.Open(env.ctx(), env.dsn,
		capability.WithClock(env.clock.Now),
		capability.WithSkillType(true),
		capability.WithMCPType(true))
	requireNoError(t, err, "reopen store after revoke")
	t.Cleanup(reopened.Close)
	dec, err := reopened.Authorize(env.ctx(), runtimeCaller(), searchRel.Manifest.Ref, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize after restart")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonReleaseRevoked {
		t.Fatalf("after restart decision = %+v, want release_revoked", dec)
	}
}

func TestCapabilityPGMCPRegisterRejectsConflictingToolSets(t *testing.T) {
	env := newMCPTestEnv(t)
	base := mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools())
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, base)
	requireNoError(t, err, "register base mcp server release")
	before := env.count("releases")

	// Full overlap with identical fields remains an idempotent replay.
	replay, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, base)
	requireNoError(t, err, "full overlap replay")
	if !reflect.DeepEqual(receipt, replay) || env.count("releases") != before {
		t.Fatalf("full overlap replay changed facts: %+v vs %+v", receipt, replay)
	}

	// Case 1: same ReleaseID with a disjoint tool subset and a different
	// digest must conflict instead of mixing rows under the same release.
	disjointSameID := mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, []capability.MCPToolSpec{
		{ToolName: "ping", ToolDigest: "sha256:tool-ping-v1"},
	})
	disjointSameID.ReleaseDigest = "sha256:mcp-snapshot-v2"
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, disjointSameID)
	requireErrorIs(t, err, capability.ErrConflict, "same release id with disjoint tool subset")
	if got := env.count("releases"); got != before {
		t.Fatalf("releases after disjoint same-id conflict = %d, want %d", got, before)
	}

	// Case 2: same (server_id, version) with a different ReleaseID and a
	// disjoint tool subset must also conflict.
	disjointOtherID := mcpRegisterCmd("rel-mcp-other-set", mcpTestVersion, []capability.MCPToolSpec{
		{ToolName: "ping", ToolDigest: "sha256:tool-ping-v1"},
	})
	disjointOtherID.ReleaseDigest = "sha256:mcp-snapshot-v2"
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, disjointOtherID)
	requireErrorIs(t, err, capability.ErrConflict, "different release id with disjoint tool subset on same server version")
	if got := env.count("releases"); got != before {
		t.Fatalf("releases after disjoint other-id conflict = %d, want %d", got, before)
	}

	// Case 3: a strict subset under the same ReleaseID conflicts as well, and
	// a same ReleaseID borrowed by another server/version conflicts on prefix.
	subset := mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, []capability.MCPToolSpec{
		{ToolName: "search", ToolDigest: "sha256:tool-search-v1"},
	})
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, subset)
	requireErrorIs(t, err, capability.ErrConflict, "same release id with strict tool subset")
	prefixBorrowed := mcpRegisterCmd(mcpTestReleaseID, "v9", []capability.MCPToolSpec{
		{ToolName: "other_tool", ToolDigest: "sha256:tool-other-v9"},
	})
	prefixBorrowed.ServerID = "othersvc"
	_, err = env.store.RegisterMCPServerRelease(env.ctx(), registrarActor, prefixBorrowed)
	requireErrorIs(t, err, capability.ErrConflict, "release id prefix borrowed by another server version")
	if got := env.count("releases"); got != before {
		t.Fatalf("releases after subset/prefix conflicts = %d, want %d", got, before)
	}
}

func TestCapabilityPGMCPFlagOffParity(t *testing.T) {
	env := newMCPTestEnv(t)
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "register mcp server release")
	searchRel := mcpReceiptByTool(t, receipt)["search"]
	env.mcpReviewTool(searchRel, "review-mcp-search-v1")
	env.mcpGrantTool(searchRel, "grant-mcp-search-v1")

	// A second handle without the MCP flag behaves like the tool/skill-only slice.
	flagOff, err := capability.Open(env.ctx(), env.dsn,
		capability.WithClock(env.clock.Now),
		capability.WithSkillType(true))
	requireNoError(t, err, "open flag-off store")
	t.Cleanup(flagOff.Close)

	_, err = flagOff.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd("rel-mcp-v2-off", "v2", mcpTwoTools()))
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp register with flag off")

	dec, err := flagOff.Authorize(env.ctx(), runtimeCaller(), searchRel.Manifest.Ref, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize mcp with flag off")
	if dec.Allowed || dec.Reason != contracts.AuthorizationReasonInputInvalid {
		t.Fatalf("flag-off authorize decision = %+v, want capability_input_invalid", dec)
	}
	capRef := capability.CapabilityRef{
		Type: capability.CapabilityTypeMCP, ID: searchRel.Manifest.CapabilityID,
		Version: searchRel.Manifest.Ref.Version, Digest: searchRel.Manifest.Ref.Digest,
	}
	capDec, err := flagOff.AuthorizeCapability(env.ctx(), runtimeCaller(), capRef, capability.MCPSubKey("search"))
	requireNoError(t, err, "authorize capability mcp with flag off")
	if capDec.Allowed || capDec.Reason != contracts.AuthorizationReasonInputInvalid {
		t.Fatalf("flag-off neutral decision = %+v, want capability_input_invalid", capDec)
	}
	_, err = flagOff.ListMCPReleases(env.ctx())
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp list with flag off")
	_, err = flagOff.RevokeMCPServerVersion(env.ctx(), revokerActor,
		capability.RevokeMCPServerVersionCommand{
			RevocationID: "rev-off", ServerID: mcpTestServerID, Version: mcpTestVersion, Reason: "off",
		})
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp revoke with flag off")
	_, err = flagOff.Grant(env.ctx(), independentGrantor, capability.GrantCommand{
		GrantID: "grant-mcp-off", SubjectKind: capability.SubjectRole, Subject: "agent-runtime",
		Scope: runtimeScope, Ref: searchRel.Manifest.Ref, SubKey: capability.MCPSubKey("search"),
	})
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp grant with flag off")
	grantsBefore := env.count("grants")
	_, err = flagOff.Grant(env.ctx(), independentGrantor, capability.GrantCommand{
		GrantID: "grant-mcp-off-tool-subkey", SubjectKind: capability.SubjectRole, Subject: "agent-runtime",
		Scope: runtimeScope, Ref: searchRel.Manifest.Ref, SubKey: capability.ToolSubKey("search"),
	})
	requireErrorIs(t, err, capability.ErrInvalidInput, "tool sub_key grant on existing mcp release with flag off")
	if got := env.count("grants"); got != grantsBefore {
		t.Fatalf("grants count changed after flag-off type gate: got %d want %d", got, grantsBefore)
	}
	_, err = flagOff.RecordReview(env.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID: "review-off-replay", ReleaseID: searchRel.ReleaseID,
		ReleaseDigest: searchRel.Manifest.ReleaseDigest, ToolDigest: searchRel.Manifest.Ref.Digest,
		Verdict: capability.VerdictApproved, RuleVersion: "mcp-review-v1",
		EvidenceDigest: "sha256:evidence-off", AssetSnapshotRef: strPtr("snapshot://off"),
	})
	requireErrorIs(t, err, capability.ErrInvalidInput, "mcp review with flag off")

	// Legacy tool flow on the flag-off handle is unchanged.
	rel, err := flagOff.RegisterRelease(env.ctx(), registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "tool register with mcp flag off")
	_, err = flagOff.RecordReview(env.ctx(), reviewerActor, defaultReviewCmd("review-tool-off", rel))
	requireNoError(t, err, "tool review with mcp flag off")
	_, err = flagOff.Grant(env.ctx(), independentGrantor, defaultGrantCmd("grant-tool-off", rel))
	requireNoError(t, err, "tool grant with mcp flag off")
	toolDec, err := flagOff.Authorize(env.ctx(), runtimeCaller(), rel.Manifest.Ref,
		capability.ToolSubKey(rel.Manifest.Ref.ToolName))
	requireNoError(t, err, "tool authorize with mcp flag off")
	if !toolDec.Allowed {
		t.Fatalf("tool authorize with mcp flag off denied: %+v", toolDec)
	}
}

func TestCapabilityPGMCPReleaseReviewStatesProjection(t *testing.T) {
	env := newMCPTestEnv(t)
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, mcpTwoTools()))
	requireNoError(t, err, "register mcp server release")
	byTool := mcpReceiptByTool(t, receipt)
	searchRel, indexRel := byTool["search"], byTool["index_doc"]

	// Both tools start without any review.
	states, err := env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list review states before review")
	if len(states) != 2 {
		t.Fatalf("review states = %d, want 2", len(states))
	}
	for _, rec := range states {
		if rec.Lifecycle != capability.LifecycleActive || rec.ReviewState != capability.MCPReviewStateMissing || rec.ReviewID != "" {
			t.Fatalf("unreviewed state = %+v, want active/missing", rec)
		}
		if rec.SnapshotDigest != mcpTestSnapshotDigest || rec.SnapshotDigest != rec.ReleaseDigest {
			t.Fatalf("snapshot digest = %q release digest = %q, want %q", rec.SnapshotDigest, rec.ReleaseDigest, mcpTestSnapshotDigest)
		}
	}

	// Approve search, reject index_doc; the projection reports newest review per tool.
	searchReview := env.mcpReviewTool(searchRel, "review-mcp-search-v1")
	_, err = env.store.RecordReview(env.ctx(), reviewerActor, capability.RecordReviewCommand{
		ReviewID: "review-mcp-index-reject", ReleaseID: indexRel.ReleaseID,
		ReleaseDigest: indexRel.Manifest.ReleaseDigest, ToolDigest: indexRel.Manifest.Ref.Digest,
		Verdict: capability.VerdictRejected, RuleVersion: "mcp-review-v1",
		EvidenceDigest: "sha256:reject-index", AssetSnapshotRef: strPtr("snapshot://mcp/index/reject"),
	})
	requireNoError(t, err, "reject index review")
	states, err = env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list review states after review")
	if len(states) != 2 {
		t.Fatalf("review states = %d, want 2", len(states))
	}
	for _, rec := range states {
		switch rec.ToolName {
		case "search":
			if rec.ReviewState != capability.MCPReviewStateApproved || rec.ReviewID != searchReview.ReviewID || rec.ReviewVerdict != string(capability.VerdictApproved) {
				t.Fatalf("search state = %+v, want approved with review id", rec)
			}
			if rec.ReviewReleaseDigest != searchRel.Manifest.ReleaseDigest || rec.ReviewToolDigest != searchRel.Manifest.Ref.Digest {
				t.Fatalf("search review digests = %+v", rec)
			}
		case "index_doc":
			if rec.ReviewState != capability.MCPReviewStateRejected || rec.ReviewVerdict != string(capability.VerdictRejected) {
				t.Fatalf("index state = %+v, want rejected", rec)
			}
		default:
			t.Fatalf("unexpected tool %q", rec.ToolName)
		}
	}

	// Revoke the version: lifecycle derives revoked while review state is unchanged.
	_, err = env.store.RevokeMCPServerVersion(env.ctx(), revokerActor, capability.RevokeMCPServerVersionCommand{
		RevocationID: "rev-mcp-review-states", ServerID: mcpTestServerID, Version: mcpTestVersion, Reason: "withdraw",
	})
	requireNoError(t, err, "revoke server version")
	states, err = env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list review states after revoke")
	for _, rec := range states {
		if rec.Lifecycle != capability.LifecycleRevoked {
			t.Fatalf("post-revoke lifecycle = %q, want revoked", rec.Lifecycle)
		}
		if rec.ToolName == "search" && rec.ReviewState != capability.MCPReviewStateApproved {
			t.Fatalf("post-revoke search review state = %q, want approved", rec.ReviewState)
		}
	}
}

func TestCapabilityPGMCPReviewStatesFlagAndMissingReview(t *testing.T) {
	env := newMCPTestEnv(t)
	flagOff, err := capability.Open(env.ctx(), env.dsn, capability.WithClock(env.clock.Now), capability.WithSkillType(true))
	requireNoError(t, err, "open flag-off store")
	t.Cleanup(flagOff.Close)
	_, err = flagOff.ListMCPReleaseReviewStates(env.ctx())
	requireErrorIs(t, err, capability.ErrInvalidInput, "review state listing with flag off")
}

func TestCapabilityPGMCPReviewStatesSupersedeAndClockExpiry(t *testing.T) {
	env := newMCPTestEnv(t)
	receipt, err := env.store.RegisterMCPServerRelease(env.ctx(), registrarActor,
		mcpRegisterCmd(mcpTestReleaseID, mcpTestVersion, []capability.MCPToolSpec{{ToolName: "search", ToolDigest: "sha256:tool-search-v1"}}))
	requireNoError(t, err, "register mcp server release")
	release := mcpReceiptByTool(t, receipt)["search"]

	firstValidUntil := env.clock.Now().Add(time.Hour)
	first := env.mcpReviewToolWith(release, "review-mcp-supersede-1", capability.VerdictApproved, &firstValidUntil, nil)
	states, err := env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list states after first review")
	if len(states) != 1 || states[0].ReviewState != capability.MCPReviewStateApproved || states[0].ReviewID != first.ReviewID {
		t.Fatalf("states after first review = %+v", states)
	}

	env.clock.Advance(2 * time.Hour)
	states, err = env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list states after clock expiry")
	if len(states) != 1 || states[0].ReviewState != capability.MCPReviewStateExpired || states[0].ReviewID != first.ReviewID {
		t.Fatalf("states after expiry = %+v, want expired", states)
	}

	secondValidUntil := env.clock.Now().Add(time.Hour)
	second := env.mcpReviewToolWith(release, "review-mcp-supersede-2", capability.VerdictRejected, &secondValidUntil, &first.ReviewID)
	states, err = env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list states after superseding rejected review")
	if len(states) != 1 || states[0].ReviewState != capability.MCPReviewStateRejected || states[0].ReviewID != second.ReviewID {
		t.Fatalf("states after supersede = %+v, want latest rejected", states)
	}

	thirdValidUntil := env.clock.Now().Add(time.Hour)
	third := env.mcpReviewToolWith(release, "review-mcp-supersede-3", capability.VerdictApproved, &thirdValidUntil, &second.ReviewID)
	states, err = env.store.ListMCPReleaseReviewStates(env.ctx())
	requireNoError(t, err, "list states after superseding approved review")
	if len(states) != 1 || states[0].ReviewState != capability.MCPReviewStateApproved || states[0].ReviewID != third.ReviewID {
		t.Fatalf("states after renewed approval = %+v", states)
	}
}
