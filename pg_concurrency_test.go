// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"fmt"
	"sync"
	"testing"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestCapabilityPGConcurrentRevokeVisibility(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, rev, _ := env.seedAllowed()
	subKey := capability.ToolSubKey("read_file")

	// 1. An uncommitted revocation in another transaction is invisible: the
	// statement snapshot sees only committed facts.
	tx, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin uncommitted revocation tx")
	const rawRevokeGrant = `INSERT INTO capability.revocations
		(revocation_id, target_kind, target_id, actor, actor_roles, reason, revoked_at)
		VALUES ('rev-uncommitted', 'grant', 'grant-read-1', 'service:revoker-tx',
		        ARRAY['capability-revoker'], 'uncommitted probe', now())`
	_, err = tx.Exec(ctx, rawRevokeGrant)
	requireNoError(t, err, "insert uncommitted revocation")
	dec := env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, string(rel.ReleaseID), string(rev.ReviewID), "grant-read-1")
	requireNoError(t, tx.Commit(ctx), "commit revocation probe")
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantRevoked, string(rel.ReleaseID), string(rev.ReviewID), "grant-read-1")

	// 2. Precheck allowed; a revocation committed before the action admission
	// point is observed by the next Authorize call with no stale cache.
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-2", rel))
	requireNoError(t, err, "append replacement grant")
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, string(rel.ReleaseID), string(rev.ReviewID), "grant-read-2")
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-vis", ReleaseID: rel.ReleaseID, Reason: "revoked between precheck and action admission",
	})
	requireNoError(t, err, "revoke release between precheck and admission")
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, string(rel.ReleaseID), "", "")

	// 3. Concurrent Authorize during a release revocation: every observation is
	// either the old all-allowed state or the new release_revoked deny; once a
	// reader observes release_revoked it never observes an allow afterwards.
	visManifest := defaultManifest()
	visManifest.Ref.Version = "v-vis"
	visManifest.Ref.Digest = "sha256:tool-read-vis"
	visManifest.ReleaseDigest = "sha256:release-read-vis"
	visManifest.DisplayAlias = "Read File (visibility)"
	visRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-vis", Manifest: visManifest,
	})
	requireNoError(t, err, "register visibility release")
	_, err = env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-vis-1", visRel))
	requireNoError(t, err, "review visibility release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-vis-1", visRel))
	requireNoError(t, err, "grant visibility release")
	visRef := visManifest.Ref
	dec, err = env.authorize(runtimeCaller(), visRef, subKey)
	requireNoError(t, err, "authorize visibility release")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-vis", "rev-vis-1", "grant-vis-1")

	const readers = 4
	stop := make(chan struct{})
	start := make(chan struct{})
	problems := make(chan error, readers)
	var wg sync.WaitGroup
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for {
				dec, err := env.store.Authorize(ctx, runtimeCaller(), visRef, subKey)
				if err != nil {
					problems <- fmt.Errorf("concurrent Authorize error: %w", err)
					return
				}
				if dec.Allowed {
					if dec.Reason != contracts.AuthorizationReasonAllowed || dec.ReleaseID != "rel-vis" ||
						dec.ReviewID != "rev-vis-1" || dec.GrantID != "grant-vis-1" {
						problems <- fmt.Errorf("inconsistent allow during revocation: %+v", dec)
						return
					}
				} else {
					if dec.Reason != contracts.AuthorizationReasonReleaseRevoked || dec.ReleaseID != "rel-vis" ||
						dec.ReviewID != "" || dec.GrantID != "" {
						problems <- fmt.Errorf("inconsistent deny during revocation: %+v", dec)
						return
					}
					// After seeing the committed revocation, no later read may allow.
					final, err := env.store.Authorize(ctx, runtimeCaller(), visRef, subKey)
					if err != nil || final.Allowed || final.Reason != contracts.AuthorizationReasonReleaseRevoked {
						problems <- fmt.Errorf("allow observed after release_revoked: dec=%+v err=%v", final, err)
					}
					return
				}
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	close(start)
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-vis", ReleaseID: visRel.ReleaseID, Reason: "revoke while readers run",
	})
	requireNoError(t, err, "revoke visibility release")
	close(stop)
	wg.Wait()
	close(problems)
	for err := range problems {
		t.Fatalf("concurrent snapshot problem: %v", err)
	}
	dec, err = env.authorize(runtimeCaller(), visRef, subKey)
	requireNoError(t, err, "authorize after visibility revocation")
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, "rel-vis", "", "")

	// 4. An uncommitted review append is likewise invisible until commit;
	// after commit the very next Authorize sees the new effective review.
	snapManifest := defaultManifest()
	snapManifest.Ref.Version = "v-snap"
	snapManifest.Ref.Digest = "sha256:tool-read-snap"
	snapManifest.ReleaseDigest = "sha256:release-read-snap"
	snapManifest.DisplayAlias = "Read File (snapshot)"
	snapRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-snap", Manifest: snapManifest,
	})
	requireNoError(t, err, "register snapshot release")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-snap-1", snapRel))
	requireNoError(t, err, "grant snapshot release")
	snapRef := snapManifest.Ref
	dec, err = env.authorize(runtimeCaller(), snapRef, subKey)
	requireNoError(t, err, "authorize before review")
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-snap", "", "")

	tx2, err := env.ownerPool.Begin(ctx)
	requireNoError(t, err, "begin uncommitted review tx")
	const rawReview = `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('rev-snap-1', 'rel-snap', 'sha256:release-read-snap', 'sha256:tool-read-snap',
		 'builtin', 'vera-agent', 'service:reviewer', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-snap', now())`
	_, err = tx2.Exec(ctx, rawReview)
	requireNoError(t, err, "insert uncommitted review")
	dec, err = env.authorize(runtimeCaller(), snapRef, subKey)
	requireNoError(t, err, "authorize while review uncommitted")
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-snap", "", "")
	requireNoError(t, tx2.Commit(ctx), "commit review")
	dec, err = env.authorize(runtimeCaller(), snapRef, subKey)
	requireNoError(t, err, "authorize after review commit")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-snap", "rev-snap-1", "grant-snap-1")
}
