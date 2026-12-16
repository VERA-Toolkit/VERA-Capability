// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"database/sql"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func strPtr(s string) *string { return &s }

func TestCapabilityPGReviewSeqOrder(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel := env.registerDefault()

	t0 := testBaseTime
	t1 := t0.Add(time.Hour)
	t2 := t0.Add(2 * time.Hour)

	// seq 1: approved, reviewed_at = T2 (later wall clock).
	env.clock.Set(t2)
	rev1 := env.recordReview(defaultReviewCmd("rev-seq-1", rel))
	if rev1.ReviewSeq != 1 || !rev1.ReviewedAt.Equal(t2) {
		t.Fatalf("first review = seq %d reviewed_at %v", rev1.ReviewSeq, rev1.ReviewedAt)
	}
	env.grantDefault("grant-seq-1", rel)
	dec := env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-seq-1", "grant-seq-1")

	// seq 2: rejected, reviewed_at rolled back to T1 < T2. Append order wins.
	env.clock.Set(t1)
	cmd2 := defaultReviewCmd("rev-seq-2", rel)
	cmd2.Verdict = capability.VerdictRejected
	rev2 := env.recordReview(cmd2)
	if rev2.ReviewSeq != 2 || !rev2.ReviewedAt.Equal(t1) || rev2.ReviewedAt.After(rev1.ReviewedAt) {
		t.Fatalf("second review = seq %d reviewed_at %v, want seq 2 at %v", rev2.ReviewSeq, rev2.ReviewedAt, t1)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-v1", "rev-seq-2", "")

	// seq 3: approved at an even earlier wall clock (T0 - 1h); it becomes effective.
	env.clock.Set(t0.Add(-time.Hour))
	rev3 := env.recordReview(defaultReviewCmd("rev-seq-3", rel))
	if rev3.ReviewSeq != 3 {
		t.Fatalf("third review seq = %d, want 3", rev3.ReviewSeq)
	}
	if rev3.ReviewedAt.After(rev2.ReviewedAt) || rev3.ReviewedAt.After(rev1.ReviewedAt) {
		t.Fatalf("reviewed_at of seq 3 should be earliest: %v", rev3.ReviewedAt)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-seq-3", "grant-seq-1")

	// Same wall clock (T1) for seq 4 rejected and seq 5 approved: seq decides.
	env.clock.Set(t1)
	cmd4 := defaultReviewCmd("rev-seq-4", rel)
	cmd4.Verdict = capability.VerdictRejected
	rev4 := env.recordReview(cmd4)
	if rev4.ReviewSeq != 4 || !rev4.ReviewedAt.Equal(rev2.ReviewedAt) {
		t.Fatalf("seq 4 = %+v, want same reviewed_at as seq 2", rev4)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-v1", "rev-seq-4", "")

	rev5 := env.recordReview(defaultReviewCmd("rev-seq-5", rel))
	if rev5.ReviewSeq != 5 || !rev5.ReviewedAt.Equal(rev4.ReviewedAt) {
		t.Fatalf("seq 5 = %+v, want same reviewed_at as seq 4", rev5)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-seq-5", "grant-seq-1")

	// Old rows are preserved exactly; only append happened.
	assertFactCounts(t, env, 1, 5, 1, 0)

	// Concurrent appends on a second release: review_seq is distinct and
	// strictly increasing; the maximum seq row is the effective review.
	concManifest := defaultManifest()
	concManifest.Ref.Version = "v-conc"
	concManifest.Ref.Digest = "sha256:tool-read-conc"
	concManifest.ReleaseDigest = "sha256:release-read-conc"
	concRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-read-conc", Manifest: concManifest,
	})
	requireNoError(t, err, "register concurrent release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-conc", concRel))
	requireNoError(t, err, "grant concurrent release")

	const workers = 8
	type outcome struct {
		rec capability.ReviewRecord
		err error
	}
	outcomes := make(chan outcome, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			cmd := defaultReviewCmd(fmt.Sprintf("rev-conc-%02d", i), concRel)
			if i%2 == 1 {
				cmd.Verdict = capability.VerdictRejected
			}
			rec, err := env.store.RecordReview(ctx, reviewerActor, cmd)
			outcomes <- outcome{rec: rec, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(outcomes)

	seqs := make([]int64, 0, workers)
	for o := range outcomes {
		requireNoError(t, o.err, "concurrent RecordReview")
		seqs = append(seqs, o.rec.ReviewSeq)
	}
	slices.Sort(seqs)
	if len(seqs) != workers {
		t.Fatalf("got %d receipts, want %d", len(seqs), workers)
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] <= seqs[i-1] {
			t.Fatalf("concurrent review_seq values are not strictly increasing: %v", seqs)
		}
	}
	if seqs[0] <= rev5.ReviewSeq {
		t.Fatalf("new reviews must continue after the existing max seq %d, got %v", rev5.ReviewSeq, seqs)
	}

	var latestID, latestVerdict string
	err = env.ownerPool.QueryRow(ctx, `SELECT review_id, verdict FROM capability.reviews
		WHERE release_id = $1 ORDER BY review_seq DESC LIMIT 1`, string(concRel.ReleaseID)).Scan(&latestID, &latestVerdict)
	requireNoError(t, err, "read effective concurrent review")
	dec, err = env.authorize(runtimeCaller(), concManifest.Ref, capability.ToolSubKey("read_file"))
	requireNoError(t, err, "authorize concurrent release")
	if latestVerdict == string(capability.VerdictApproved) {
		checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-conc", latestID, "grant-read-conc")
	} else {
		checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-conc", latestID, "")
	}
	assertFactCounts(t, env, 2, 5+workers, 2, 0)
}

func TestCapabilityPGReviewBindingAndExpiry(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, rev1, gr := env.seedAllowed()
	_ = gr
	t0 := testBaseTime

	// Digest binding and unknown release.
	mismatches := []struct {
		name string
		mut  func(*capability.RecordReviewCommand)
		want error
	}{
		{"release-digest", func(c *capability.RecordReviewCommand) { c.ReleaseDigest = "sha256:release-wrong" }, capability.ErrDigestMismatch},
		{"tool-digest", func(c *capability.RecordReviewCommand) { c.ToolDigest = "sha256:tool-wrong" }, capability.ErrDigestMismatch},
		{"unknown-release", func(c *capability.RecordReviewCommand) { c.ReleaseID = "rel-missing" }, capability.ErrReleaseNotFound},
		{"empty-verdict", func(c *capability.RecordReviewCommand) { c.Verdict = "" }, capability.ErrInvalidInput},
		{"bad-verdict", func(c *capability.RecordReviewCommand) { c.Verdict = "maybe" }, capability.ErrInvalidInput},
		{"empty-rule-version", func(c *capability.RecordReviewCommand) { c.RuleVersion = " " }, capability.ErrInvalidInput},
		{"empty-evidence", func(c *capability.RecordReviewCommand) { c.EvidenceDigest = "" }, capability.ErrInvalidInput},
		{"blank-review-id", func(c *capability.RecordReviewCommand) { c.ReviewID = " " }, capability.ErrInvalidInput},
		{"blank-release-id", func(c *capability.RecordReviewCommand) { c.ReleaseID = " " }, capability.ErrInvalidInput},
	}
	for i, tc := range mismatches {
		cmd := defaultReviewCmd(fmt.Sprintf("rev-bad-%02d", i), rel)
		tc.mut(&cmd)
		_, err := env.store.RecordReview(ctx, reviewerActor, cmd)
		requireErrorIs(t, err, tc.want, "review binding "+tc.name)
	}
	assertFactCounts(t, env, 1, 1, 1, 0)

	// F4 metadata columns are explicitly NULL for builtin reviews: populating
	// them is rejected rather than silently dropped or fabricated.
	f4Cases := []struct {
		name string
		mut  func(*capability.RecordReviewCommand)
	}{
		{"asset_digest", func(c *capability.RecordReviewCommand) { c.AssetDigest = strPtr("sha256:asset") }},
		{"asset_snapshot_ref", func(c *capability.RecordReviewCommand) { c.AssetSnapshotRef = strPtr("snapshot:1") }},
		{"supplier_ref", func(c *capability.RecordReviewCommand) { c.SupplierRef = strPtr("supplier:1") }},
		{"transport_kind", func(c *capability.RecordReviewCommand) { c.TransportKind = strPtr("stdio") }},
		{"credential_ref", func(c *capability.RecordReviewCommand) { c.CredentialRef = strPtr("credential:1") }},
		{"conditions", func(c *capability.RecordReviewCommand) { c.Conditions = strPtr("only after 17:00") }},
	}
	for i, tc := range f4Cases {
		cmd := defaultReviewCmd(fmt.Sprintf("rev-f4-%02d", i), rel)
		tc.mut(&cmd)
		_, err := env.store.RecordReview(ctx, reviewerActor, cmd)
		requireErrorIs(t, err, capability.ErrF4NotApplicable, "builtin F4 field "+tc.name)
	}
	var asset, snapshotRef, supplier, transport, credential, conditions sql.NullString
	err := env.ownerPool.QueryRow(ctx, `SELECT asset_digest, asset_snapshot_ref, supplier_ref, transport_kind,
		credential_ref, conditions FROM capability.reviews WHERE review_id = 'rev-read-1'`).
		Scan(&asset, &snapshotRef, &supplier, &transport, &credential, &conditions)
	requireNoError(t, err, "read review F4 columns")
	if asset.Valid || snapshotRef.Valid || supplier.Valid || transport.Valid || credential.Valid || conditions.Valid {
		t.Fatalf("builtin F4 columns must be SQL NULL: %+v %+v %+v %+v %+v %+v", asset, snapshotRef, supplier, transport, credential, conditions)
	}
	// The database CHECK (migration 0002) rejects a direct INSERT that tries
	// to populate an F4 column on a builtin review.
	rawF4 := `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, supplier_ref,
		 reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('raw-f4-builtin', 'rel-read-v1', 'sha256:release-read-v1', 'sha256:tool-read-v1',
		 'builtin', 'vera-agent', 'supplier:raw', 'service:someone-else',
		 ARRAY['capability-reviewer'], 'approved', 'rule-1', 'sha256:evidence-raw', now())`
	_, err = env.ownerPool.Exec(ctx, rawF4)
	requireSQLState(t, err, "23514")
	assertFactCounts(t, env, 1, 1, 1, 0)

	// Supersedes must name an earlier review of the same release.
	missing := contracts.ReviewID("rev-missing")
	cmdMissing := defaultReviewCmd("rev-bad-super-1", rel)
	cmdMissing.SupersedesReviewID = &missing
	_, err = env.store.RecordReview(ctx, reviewerActor, cmdMissing)
	requireErrorIs(t, err, capability.ErrSupersedesInvalid, "supersedes missing review")

	otherManifest := defaultManifest()
	otherManifest.Ref.Version = "v-other"
	otherManifest.Ref.Digest = "sha256:tool-read-other"
	otherManifest.ReleaseDigest = "sha256:release-read-other"
	otherRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-other", Manifest: otherManifest,
	})
	requireNoError(t, err, "register other release")
	otherReview := env.recordReview(defaultReviewCmd("rev-other-1", otherRel))
	if otherReview.ReviewSeq <= rev1.ReviewSeq {
		t.Fatalf("other review seq = %d, want greater than %d", otherReview.ReviewSeq, rev1.ReviewSeq)
	}
	cross := contracts.ReviewID("rev-other-1")
	cmdCross := defaultReviewCmd("rev-bad-super-2", rel)
	cmdCross.SupersedesReviewID = &cross
	_, err = env.store.RecordReview(ctx, reviewerActor, cmdCross)
	requireErrorIs(t, err, capability.ErrSupersedesInvalid, "supersedes review of another release")
	// Self-supersedes is rejected before any write.
	selfCmd := defaultReviewCmd("rev-bad-super-3", rel)
	selfID := selfCmd.ReviewID
	selfCmd.SupersedesReviewID = &selfID
	_, err = env.store.RecordReview(ctx, reviewerActor, selfCmd)
	requireErrorIs(t, err, capability.ErrSupersedesInvalid, "self-supersedes")
	assertFactCounts(t, env, 2, 2, 1, 0)

	// The DB trigger also rejects a direct cross-release supersedes link.
	rawCross := `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, supersedes_review_id, reviewed_at)
		VALUES ('raw-cross-supersedes', 'rel-other', 'sha256:release-read-other', 'sha256:tool-read-other',
		 'builtin', 'vera-agent', 'service:someone', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-raw', 'rev-read-1', now())`
	_, err = env.ownerPool.Exec(ctx, rawCross)
	requireSQLState(t, err, "23514")

	// Valid supersedes chain with valid_until = t0 + 1h.
	until1 := t0.Add(time.Hour)
	super1 := contracts.ReviewID("rev-read-1")
	cmd2 := defaultReviewCmd("rev-read-2", rel)
	cmd2.ValidUntil = &until1
	cmd2.SupersedesReviewID = &super1
	env.clock.Set(t0)
	rev2 := env.recordReview(cmd2)
	if rev2.ReviewSeq <= otherReview.ReviewSeq || rev2.ValidUntil == nil || !rev2.ValidUntil.Equal(until1) ||
		rev2.SupersedesReviewID == nil || *rev2.SupersedesReviewID != "rev-read-1" {
		t.Fatalf("review 2 = %+v", rev2)
	}

	// Replay of the same review ID/fields later returns the original receipt
	// including original review_seq/reviewed_at and valid_until.
	env.clock.Set(t0.Add(10 * time.Hour))
	rev2Replay, err := env.store.RecordReview(ctx, reviewerActor, cmd2)
	requireNoError(t, err, "replay review 2")
	if rev2Replay.ReviewSeq != rev2.ReviewSeq || !rev2Replay.ReviewedAt.Equal(rev2.ReviewedAt) || !rev2Replay.ValidUntil.Equal(*rev2.ValidUntil) {
		t.Fatalf("review replay changed generated fields: %+v vs %+v", rev2Replay, rev2)
	}

	// Before valid_until: allowed; boundary now == valid_until: expired (half-open).
	env.clock.Set(t0.Add(59 * time.Minute))
	dec := env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-2", "grant-read-1")

	env.clock.Set(until1)
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewExpired, "rel-read-v1", "rev-read-2", "")
	if !dec.ObservedAt.Equal(until1) {
		t.Fatalf("expired at boundary: ObservedAt = %v, want %v", dec.ObservedAt, until1)
	}

	env.clock.Set(t0.Add(2 * time.Hour))
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewExpired, "rel-read-v1", "rev-read-2", "")

	// The older approved review (rev-read-1) still exists as a row, but the
	// latest seq row is expired, so it does not become effective again.
	var oldStillThere int
	err = env.ownerPool.QueryRow(ctx, `SELECT count(*) FROM capability.reviews WHERE review_id = 'rev-read-1' AND verdict = 'approved'`).Scan(&oldStillThere)
	requireNoError(t, err, "old approved review still exists")
	if oldStillThere != 1 {
		t.Fatalf("old approved review row disappeared")
	}
	old := env.factText("reviews")

	// Append a new approved review superseding the expired one: only this new
	// fact restores access (clock rolled back to before its valid_until).
	until2 := t0.Add(5 * time.Hour)
	super2 := contracts.ReviewID("rev-read-2")
	cmd3 := defaultReviewCmd("rev-read-3", rel)
	cmd3.ValidUntil = &until2
	cmd3.SupersedesReviewID = &super2
	rev3 := env.recordReview(cmd3)
	if rev3.ReviewSeq <= rev2.ReviewSeq {
		t.Fatalf("review 3 seq = %d, want greater than review 2 seq %d", rev3.ReviewSeq, rev2.ReviewSeq)
	}
	env.clock.Set(t0.Add(2 * time.Hour))
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-3", "grant-read-1")
	env.clock.Set(until2)
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewExpired, "rel-read-v1", "rev-read-3", "")

	// A later rejected review blocks even though an approved review exists.
	super3 := contracts.ReviewID("rev-read-3")
	cmd4 := defaultReviewCmd("rev-read-4", rel)
	cmd4.Verdict = capability.VerdictRejected
	cmd4.SupersedesReviewID = &super3
	rev4 := env.recordReview(cmd4)
	if rev4.ReviewSeq <= rev3.ReviewSeq {
		t.Fatalf("review 4 seq = %d, want greater than review 3 seq %d", rev4.ReviewSeq, rev3.ReviewSeq)
	}
	env.clock.Set(t0.Add(3 * time.Hour))
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-v1", "rev-read-4", "")

	// A final approved review supersedes the rejection and has no expiry.
	super4 := contracts.ReviewID("rev-read-4")
	cmd5 := defaultReviewCmd("rev-read-5", rel)
	cmd5.SupersedesReviewID = &super4
	rev5 := env.recordReview(cmd5)
	if rev5.ReviewSeq <= rev4.ReviewSeq || rev5.ValidUntil != nil {
		t.Fatalf("review 5 = %+v", rev5)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-5", "grant-read-1")

	// Every earlier row is unchanged after the supersedes chain.
	after := env.factText("reviews")
	if !containsAllLines(after, old) {
		t.Fatalf("old review rows were modified by supersedes appends")
	}

	// Different digest on the new release means old review is not applicable:
	// already shown via grant_missing/review_missing in the inheritance test.
	if dec.ReviewID != "rev-read-5" {
		t.Fatalf("effective review = %q, want rev-read-5", dec.ReviewID)
	}
	assertFactCounts(t, env, 2, 6, 1, 0)
}
