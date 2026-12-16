// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type raceOutcome[T any] struct {
	value T
	err   error
}

// runConcurrently starts n goroutines behind one start barrier and returns
// each call's outcome at its own index. It never calls t.Fatal from a
// goroutine; callers assert on the returned slice.
func runConcurrently[T any](n int, call func(i int) (T, error)) []raceOutcome[T] {
	outcomes := make([]raceOutcome[T], n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			outcomes[i].value, outcomes[i].err = call(i)
		}(i)
	}
	close(start)
	wg.Wait()
	return outcomes
}

func TestCapabilityPGConcurrentSameRequestIdempotency(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	const workers = 8

	// M1 regression: the same RegisterRelease request fired concurrently must
	// be idempotent for every caller (one row, identical original receipts),
	// never a spurious ErrConflict. Repeated over many fresh releases so the
	// precheck-after-concurrent-commit interleaving is exercised repeatedly.
	const sameRequestRounds = 24
	for round := 0; round < sameRequestRounds; round++ {
		manifest := defaultManifest()
		version := fmt.Sprintf("v-race-%02d", round)
		manifest.Ref.Version = version
		manifest.Ref.Digest = "sha256:tool-" + version
		manifest.ReleaseDigest = "sha256:release-" + version
		manifest.DisplayAlias = "Read File " + version
		cmd := capability.RegisterReleaseCommand{
			ReleaseID: contracts.ReleaseID("rel-" + version), Manifest: manifest,
		}
		outcomes := runConcurrently(workers, func(int) (capability.Release, error) {
			return env.store.RegisterRelease(ctx, registrarActor, cmd)
		})
		var first capability.Release
		for i, o := range outcomes {
			if o.err != nil {
				t.Fatalf("round %d worker %d: concurrent identical RegisterRelease returned error: %v", round, i, o.err)
			}
			if i == 0 {
				first = o.value
				continue
			}
			if !reflect.DeepEqual(first, o.value) {
				t.Fatalf("round %d worker %d: receipt differs from original:\n got %+v\nwant %+v", round, i, o.value, first)
			}
		}
		if first.ReleaseID != cmd.ReleaseID || first.Manifest != manifest {
			t.Fatalf("round %d: unexpected winning receipt %+v", round, first)
		}
	}
	if got := env.count("releases"); got != sameRequestRounds {
		t.Fatalf("releases after same-request races = %d, want %d", got, sameRequestRounds)
	}

	// Same natural key, different ReleaseIDs, concurrently: exactly one winner
	// and every loser gets ErrConflict with no extra rows.
	const naturalKeyRounds = 4
	for round := 0; round < naturalKeyRounds; round++ {
		manifest := defaultManifest()
		version := fmt.Sprintf("v-natural-%02d", round)
		manifest.Ref.Version = version
		manifest.Ref.Digest = "sha256:tool-" + version
		manifest.ReleaseDigest = "sha256:release-" + version
		outcomes := runConcurrently(workers, func(i int) (capability.Release, error) {
			return env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
				ReleaseID: contracts.ReleaseID(fmt.Sprintf("rel-%s-id-%02d", version, i)),
				Manifest:  manifest,
			})
		})
		successes := 0
		var winner capability.Release
		for i, o := range outcomes {
			if o.err == nil {
				successes++
				winner = o.value
				continue
			}
			if !errors.Is(o.err, capability.ErrConflict) {
				t.Fatalf("round %d worker %d: error = %v, want ErrConflict", round, i, o.err)
			}
		}
		if successes != 1 {
			t.Fatalf("round %d: %d concurrent different-ID registrations succeeded, want exactly 1", round, successes)
		}
		if winner.Manifest != manifest {
			t.Fatalf("round %d: winner manifest differs from request: %+v", round, winner.Manifest)
		}
		var rows int
		err := env.ownerPool.QueryRow(ctx, `SELECT count(*) FROM capability.releases
			WHERE server_id = $1 AND version = $2 AND tool_name = $3`,
			manifest.Ref.ServerID, manifest.Ref.Version, manifest.Ref.ToolName).Scan(&rows)
		requireNoError(t, err, "count natural-key rows")
		if rows != 1 {
			t.Fatalf("round %d: natural-key rows = %d, want 1", round, rows)
		}
	}
	if got := env.count("releases"); got != sameRequestRounds+naturalKeyRounds {
		t.Fatalf("releases after natural-key races = %d, want %d", got, sameRequestRounds+naturalKeyRounds)
	}

	// Concurrent identical RecordReview, Grant, RevokeGrant and RevokeRelease
	// calls: all callers get the original receipt, exactly one row is appended.
	manifest := defaultManifest()
	manifest.Ref.Version = "v-idem"
	manifest.Ref.Digest = "sha256:tool-idem"
	manifest.ReleaseDigest = "sha256:release-idem"
	rel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-idem", Manifest: manifest,
	})
	requireNoError(t, err, "register idempotency release")

	revCmd := defaultReviewCmd("rev-idem-1", rel)
	revOutcomes := runConcurrently(workers, func(int) (capability.ReviewRecord, error) {
		return env.store.RecordReview(ctx, reviewerActor, revCmd)
	})
	for i, o := range revOutcomes {
		requireNoError(t, o.err, fmt.Sprintf("concurrent identical RecordReview worker %d", i))
		if !reflect.DeepEqual(o.value, revOutcomes[0].value) {
			t.Fatalf("RecordReview worker %d receipt differs: %+v vs %+v", i, o.value, revOutcomes[0].value)
		}
	}

	grantCmd := defaultGrantCmd("grant-idem-1", rel)
	grantOutcomes := runConcurrently(workers, func(int) (capability.Grant, error) {
		return env.store.Grant(ctx, grantorActor, grantCmd)
	})
	for i, o := range grantOutcomes {
		requireNoError(t, o.err, fmt.Sprintf("concurrent identical Grant worker %d", i))
		if !reflect.DeepEqual(o.value, grantOutcomes[0].value) {
			t.Fatalf("Grant worker %d receipt differs: %+v vs %+v", i, o.value, grantOutcomes[0].value)
		}
	}

	revokeGrantCmd := capability.RevokeGrantCommand{
		RevocationID: "rev-idem-grant", GrantID: grantCmd.GrantID, Reason: "concurrent identical revoke grant",
	}
	rvGrantOutcomes := runConcurrently(workers, func(int) (capability.Revocation, error) {
		return env.store.RevokeGrant(ctx, revokerActor, revokeGrantCmd)
	})
	for i, o := range rvGrantOutcomes {
		requireNoError(t, o.err, fmt.Sprintf("concurrent identical RevokeGrant worker %d", i))
		if !reflect.DeepEqual(o.value, rvGrantOutcomes[0].value) {
			t.Fatalf("RevokeGrant worker %d receipt differs: %+v vs %+v", i, o.value, rvGrantOutcomes[0].value)
		}
	}

	revokeReleaseCmd := capability.RevokeReleaseCommand{
		RevocationID: "rev-idem-release", ReleaseID: rel.ReleaseID, Reason: "concurrent identical revoke release",
	}
	rvReleaseOutcomes := runConcurrently(workers, func(int) (capability.Revocation, error) {
		return env.store.RevokeRelease(ctx, revokerActor, revokeReleaseCmd)
	})
	for i, o := range rvReleaseOutcomes {
		requireNoError(t, o.err, fmt.Sprintf("concurrent identical RevokeRelease worker %d", i))
		if !reflect.DeepEqual(o.value, rvReleaseOutcomes[0].value) {
			t.Fatalf("RevokeRelease worker %d receipt differs: %+v vs %+v", i, o.value, rvReleaseOutcomes[0].value)
		}
	}
	if got := env.count("reviews"); got != 1 {
		t.Fatalf("reviews after concurrent identical appends = %d, want 1", got)
	}
	if got := env.count("grants"); got != 1 {
		t.Fatalf("grants after concurrent identical appends = %d, want 1", got)
	}
	if got := env.count("revocations"); got != 2 {
		t.Fatalf("revocations after concurrent identical appends = %d, want 2", got)
	}

	// Different revocation IDs racing for the same Grant: exactly one appends;
	// every loser gets *AlreadyRevokedError carrying that winner's ID.
	dupManifest := defaultManifest()
	dupManifest.Ref.Version = "v-dupid"
	dupManifest.Ref.Digest = "sha256:tool-dupid"
	dupManifest.ReleaseDigest = "sha256:release-dupid"
	dupRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-dupid", Manifest: dupManifest,
	})
	requireNoError(t, err, "register duplicate-revoke release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-dupid", dupRel))
	requireNoError(t, err, "grant duplicate-revoke release")

	dupOutcomes := runConcurrently(workers, func(i int) (capability.Revocation, error) {
		return env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
			RevocationID: contracts.RevocationID(fmt.Sprintf("rev-dupid-%02d", i)),
			GrantID:      "grant-dupid",
			Reason:       "race distinct revocation id for same target",
		})
	})
	successes := 0
	var winnerID contracts.RevocationID
	var existingIDs []contracts.RevocationID
	for i, o := range dupOutcomes {
		if o.err == nil {
			successes++
			winnerID = o.value.RevocationID
			continue
		}
		if !errors.Is(o.err, capability.ErrAlreadyRevoked) {
			t.Fatalf("worker %d: error = %v, want ErrAlreadyRevoked", i, o.err)
		}
		var already *capability.AlreadyRevokedError
		if !errors.As(o.err, &already) {
			t.Fatalf("worker %d: error is not *AlreadyRevokedError: %v", i, o.err)
		}
		if already.TargetKind != capability.RevokeTargetGrant || already.TargetID != "grant-dupid" {
			t.Fatalf("worker %d: unexpected AlreadyRevokedError target: %+v", i, already)
		}
		existingIDs = append(existingIDs, already.RevocationID)
	}
	if successes != 1 {
		t.Fatalf("%d concurrent distinct revocation IDs succeeded for one target, want exactly 1", successes)
	}
	for _, id := range existingIDs {
		if id != winnerID {
			t.Fatalf("loser reported existing RevocationID %q, want winner %q", id, winnerID)
		}
	}
	var targetRows int
	err = env.ownerPool.QueryRow(ctx, `SELECT count(*) FROM capability.revocations
		WHERE target_kind = 'grant' AND target_id = 'grant-dupid'`).Scan(&targetRows)
	requireNoError(t, err, "count duplicate-target revocations")
	if targetRows != 1 {
		t.Fatalf("revocation rows for grant-dupid = %d, want 1", targetRows)
	}
	if got := env.count("revocations"); got != 3 {
		t.Fatalf("total revocations = %d, want 3", got)
	}
}

// TestCapabilityPGReviewAppendSerialization deterministically checks the
// ordering point: a RecordReview transaction blocks on the per-Release
// advisory lock before inserting its row and before allocating a review_seq.
// While another transaction holds that lock, no review row appears AND the
// identity sequence state (last_value, is_called) is unchanged, so moving the
// lock after the INSERT/nextval also fails this test. After the holder commits
// (releasing the lock), the waiting append completes and the next append
// receives a higher review_seq.
func TestCapabilityPGReviewAppendSerialization(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	manifest := defaultManifest()
	manifest.Ref.Version = "v-lock"
	manifest.Ref.Digest = "sha256:tool-lock"
	manifest.ReleaseDigest = "sha256:release-lock"
	rel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-lock", Manifest: manifest,
	})
	requireNoError(t, err, "register lock release")
	firstReview := env.recordReview(defaultReviewCmd("rev-lock-first", rel))
	readSequenceState := func() (int64, bool) {
		var lastValue int64
		var isCalled bool
		err := env.ownerPool.QueryRow(ctx,
			`SELECT last_value, is_called FROM capability.reviews_review_seq_seq`).Scan(&lastValue, &isCalled)
		requireNoError(t, err, "read review identity sequence state")
		return lastValue, isCalled
	}
	beforeLast, beforeCalled := readSequenceState()

	tx, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin lock-holder transaction")
	defer func() { _ = tx.Rollback(ctx) }()
	const lockSQL = `SELECT pg_advisory_xact_lock(hashtextextended('capability.review:' || $1, 0))`
	_, err = tx.Exec(ctx, lockSQL, string(rel.ReleaseID))
	requireNoError(t, err, "hold the per-release review append lock")

	submitted := make(chan raceOutcome[capability.ReviewRecord], 1)
	go func() {
		rec, err := env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-lock-waiting", rel))
		submitted <- raceOutcome[capability.ReviewRecord]{value: rec, err: err}
	}()

	// Wait until the RecordReview backend is visibly blocked on an advisory
	// lock, then confirm no row was inserted and no review_seq was allocated
	// while the lock holder is open.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		err := env.ownerPool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database()
			  AND wait_event_type = 'Lock' AND wait_event = 'advisory'`).Scan(&waiting)
		requireNoError(t, err, "inspect advisory lock waiters")
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("RecordReview did not block on the per-release advisory lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := env.count("reviews"); got != 1 {
		t.Fatalf("committed reviews while waiter blocked = %d, want 1 (only rev-lock-first)", got)
	}
	blockedLast, blockedCalled := readSequenceState()
	if blockedLast != beforeLast || blockedCalled != beforeCalled {
		t.Fatalf("review identity sequence advanced while RecordReview was blocked on the advisory lock: (last_value=%d,is_called=%t) -> (last_value=%d,is_called=%t); the lock must be acquired before any sequence allocation",
			beforeLast, beforeCalled, blockedLast, blockedCalled)
	}

	requireNoError(t, tx.Commit(ctx), "commit lock holder")
	var waiting raceOutcome[capability.ReviewRecord]
	select {
	case waiting = <-submitted:
	case <-time.After(10 * time.Second):
		t.Fatalf("waiting RecordReview did not complete after the lock holder committed")
	}
	requireNoError(t, waiting.err, "waiting RecordReview")
	if waiting.value.ReviewSeq <= firstReview.ReviewSeq {
		t.Fatalf("waiting review seq = %d, want > first review seq %d", waiting.value.ReviewSeq, firstReview.ReviewSeq)
	}

	// The next append runs only after the waiting RecordReview returned (that
	// is, after its commit) and must receive a strictly higher review_seq.
	third := env.recordReview(defaultReviewCmd("rev-lock-after", rel))
	if third.ReviewSeq <= waiting.value.ReviewSeq {
		t.Fatalf("review appended after commit has seq %d, want > %d", third.ReviewSeq, waiting.value.ReviewSeq)
	}
	dec := env.mustAuthorize(runtimeCaller(), manifest.Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-lock", "rev-lock-after", "")
}

// TestCapabilityPGReviewEffectiveSeqNotCommitOrder deterministically checks
// that the effective review is the greatest review_seq, not the most recently
// committed row. Two raw transactions insert explicit identity values: the
// low-seq row commits only after the high-seq row already committed.
// Authorize must follow the high-seq row both before and after the late
// low-seq commit (no regression to a late-committing lower seq).
func TestCapabilityPGReviewEffectiveSeqNotCommitOrder(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel := env.registerDefault()
	env.grantDefault("grant-order-1", rel)

	dec := env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-read-v1", "", "")

	const insertRawReview = `INSERT INTO capability.reviews
		(review_seq, review_id, release_id, release_digest, tool_digest, source_kind, owner,
		 reviewer_actor, reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		OVERRIDING SYSTEM VALUE
		VALUES ($1, $2, $3, $4, $5, 'builtin', 'vera-agent', 'service:reviewer',
		        ARRAY['capability-reviewer'], $6, 'rule-1', 'sha256:evidence-order', $7)`

	// Phase 1: low-seq approved commits late; high-seq rejected is already
	// committed. The final effective review must stay the high-seq rejection.
	txLow, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin low-seq approved transaction")
	defer func() { _ = txLow.Rollback(ctx) }()
	_, err = txLow.Exec(ctx, insertRawReview, int64(900001), "rev-order-low-approved", string(rel.ReleaseID),
		rel.Manifest.ReleaseDigest, rel.Manifest.Ref.Digest, string(capability.VerdictApproved), testBaseTime)
	requireNoError(t, err, "insert uncommitted low-seq approved review")

	txHigh, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin high-seq rejected transaction")
	_, err = txHigh.Exec(ctx, insertRawReview, int64(900002), "rev-order-high-rejected", string(rel.ReleaseID),
		rel.Manifest.ReleaseDigest, rel.Manifest.Ref.Digest, string(capability.VerdictRejected), testBaseTime.Add(time.Minute))
	requireNoError(t, err, "insert high-seq rejected review")
	requireNoError(t, txHigh.Commit(ctx), "commit high-seq rejected review first")

	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-v1", "rev-order-high-rejected", "")

	requireNoError(t, txLow.Commit(ctx), "commit low-seq approved review late")
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewRejected, "rel-read-v1", "rev-order-high-rejected", "")

	var maxSeq int64
	var maxID string
	err = env.ownerPool.QueryRow(ctx, `SELECT review_seq, review_id FROM capability.reviews
		WHERE release_id = 'rel-read-v1' ORDER BY review_seq DESC LIMIT 1`).Scan(&maxSeq, &maxID)
	requireNoError(t, err, "read max-seq review")
	if maxSeq != 900002 || maxID != "rev-order-high-rejected" {
		t.Fatalf("max-seq review = (%d, %q), want (900002, rev-order-high-rejected)", maxSeq, maxID)
	}

	// Phase 2 (opposite verdicts): low-seq rejected commits late after the
	// high-seq approved row. The final effective review must stay approved.
	secondManifest := defaultManifest()
	secondManifest.Ref.Version = "v-order-2"
	secondManifest.Ref.Digest = "sha256:tool-order-2"
	secondManifest.ReleaseDigest = "sha256:release-order-2"
	rel2, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-order-2", Manifest: secondManifest,
	})
	requireNoError(t, err, "register second order release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-order-2", rel2))
	requireNoError(t, err, "grant second order release")

	txLow2, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin second low-seq rejected transaction")
	defer func() { _ = txLow2.Rollback(ctx) }()
	_, err = txLow2.Exec(ctx, insertRawReview, int64(900003), "rev-order-low-rejected", string(rel2.ReleaseID),
		rel2.Manifest.ReleaseDigest, rel2.Manifest.Ref.Digest, string(capability.VerdictRejected), testBaseTime)
	requireNoError(t, err, "insert uncommitted second low-seq rejected review")

	txHigh2, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin second high-seq approved transaction")
	_, err = txHigh2.Exec(ctx, insertRawReview, int64(900004), "rev-order-high-approved", string(rel2.ReleaseID),
		rel2.Manifest.ReleaseDigest, rel2.Manifest.Ref.Digest, string(capability.VerdictApproved), testBaseTime.Add(time.Minute))
	requireNoError(t, err, "insert second high-seq approved review")
	requireNoError(t, txHigh2.Commit(ctx), "commit second high-seq approved review first")

	dec = env.mustAuthorize(runtimeCaller(), secondManifest.Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-order-2", "rev-order-high-approved", "grant-order-2")

	requireNoError(t, txLow2.Commit(ctx), "commit second low-seq rejected review late")
	dec = env.mustAuthorize(runtimeCaller(), secondManifest.Ref, capability.ToolSubKey("read_file"))
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-order-2", "rev-order-high-approved", "grant-order-2")
}
