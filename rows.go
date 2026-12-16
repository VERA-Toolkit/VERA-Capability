// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// rowQuerier is satisfied by both *pgxpool.Pool and pgx.Tx.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const releaseColumns = `release_id, capability_type, capability_id, version, server_id,
	tool_name, tool_digest, release_digest, source_kind, owner, display_alias,
	registered_by_actor, registered_by_roles, registered_at`

const reviewColumns = `review_seq, review_id, release_id, release_digest, tool_digest,
	asset_digest, asset_snapshot_ref, source_kind, owner, supplier_ref, transport_kind,
	credential_ref, reviewer_actor, reviewer_roles, verdict, rule_version,
	evidence_digest, conditions, valid_until, supersedes_review_id, reviewed_at`

const reviewInsertColumns = `review_id, release_id, release_digest, tool_digest,
	asset_digest, asset_snapshot_ref, source_kind, owner, supplier_ref, transport_kind,
	credential_ref, reviewer_actor, reviewer_roles, verdict, rule_version,
	evidence_digest, conditions, valid_until, supersedes_review_id, reviewed_at`

const grantColumns = `grant_id, subject_kind, subject, scope, server_id, version,
	tool_name, tool_digest, sub_key, granted_by_actor, granted_by_roles, granted_at`

const revocationColumns = `revocation_id, target_kind, target_id, actor, actor_roles,
	reason, revoked_at`

const (
	selectReleaseByIDSQL = `SELECT ` + releaseColumns + ` FROM capability.releases
		WHERE release_id = $1`
	selectReleaseByNaturalKeySQL = `SELECT ` + releaseColumns + ` FROM capability.releases
		WHERE server_id = $1 AND version = $2 AND tool_name = $3`
	selectReleaseByCapabilityVersionSQL = `SELECT ` + releaseColumns + ` FROM capability.releases
		WHERE capability_type = $1 AND capability_id = $2 AND version = $3`
	insertReleaseSQL = `INSERT INTO capability.releases (` + releaseColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING ` + releaseColumns
	selectReviewByIDSQL = `SELECT ` + reviewColumns + ` FROM capability.reviews
		WHERE review_id = $1`
	insertReviewSQL = `INSERT INTO capability.reviews (` + reviewInsertColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
			$17, $18, $19, $20)
		RETURNING ` + reviewColumns
	selectReviewReleaseSQL = `SELECT release_id FROM capability.reviews WHERE review_id = $1`
	selectGrantByIDSQL     = `SELECT ` + grantColumns + ` FROM capability.grants WHERE grant_id = $1`
	insertGrantSQL         = `INSERT INTO capability.grants (` + grantColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING ` + grantColumns
	selectRevocationByIDSQL = `SELECT ` + revocationColumns + ` FROM capability.revocations
		WHERE revocation_id = $1`
	selectRevocationByTargetSQL = `SELECT ` + revocationColumns + ` FROM capability.revocations
		WHERE target_kind = $1 AND target_id = $2`
	insertRevocationSQL = `INSERT INTO capability.revocations (` + revocationColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING ` + revocationColumns
)

func nullableString(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullableTime(p *time.Time) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullableReviewID(p *contracts.ReviewID) any {
	if p == nil {
		return nil
	}
	return string(*p)
}

func nullableAlias(alias string) any {
	if alias == "" {
		return nil
	}
	return alias
}

func stringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func timePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	v := nt.Time.UTC()
	return &v
}

func reviewIDPtr(ns sql.NullString) *contracts.ReviewID {
	if !ns.Valid {
		return nil
	}
	v := contracts.ReviewID(ns.String)
	return &v
}

func scanRelease(row pgx.Row) (Release, error) {
	var (
		releaseID, capabilityType, capabilityID, version, serverID, toolName string
		toolDigest, releaseDigest, sourceKind, owner, registeredByActor      string
		alias                                                                sql.NullString
		registeredByRoles                                                    []string
		registeredAt                                                         time.Time
	)
	err := row.Scan(&releaseID, &capabilityType, &capabilityID, &version, &serverID,
		&toolName, &toolDigest, &releaseDigest, &sourceKind, &owner, &alias,
		&registeredByActor, &registeredByRoles, &registeredAt)
	if err != nil {
		return Release{}, err
	}
	return Release{
		ReleaseID: contracts.ReleaseID(releaseID),
		Manifest: ReleaseManifest{
			Ref: contracts.CapabilityToolRef{
				ServerID: serverID, Version: version, ToolName: toolName, Digest: toolDigest,
			},
			ReleaseDigest: releaseDigest, CapabilityType: capabilityType,
			CapabilityID: capabilityID, SourceKind: sourceKind, Owner: owner,
			DisplayAlias: alias.String,
		},
		RegisteredByActor: registeredByActor,
		RegisteredByRoles: registeredByRoles,
		RegisteredAt:      registeredAt.UTC(),
	}, nil
}

func scanReview(row pgx.Row) (ReviewRecord, error) {
	var (
		seq                                            int64
		reviewID, releaseID, releaseDigest, toolDigest string
		assetDigest, assetSnapshotRef, supplierRef     sql.NullString
		transportKind, credentialRef, conditions       sql.NullString
		sourceKind, owner, reviewerActor               string
		reviewerRoles                                  []string
		verdict, ruleVersion, evidenceDigest           string
		validUntil                                     sql.NullTime
		supersedes                                     sql.NullString
		reviewedAt                                     time.Time
	)
	err := row.Scan(&seq, &reviewID, &releaseID, &releaseDigest, &toolDigest,
		&assetDigest, &assetSnapshotRef, &sourceKind, &owner, &supplierRef,
		&transportKind, &credentialRef, &reviewerActor, &reviewerRoles, &verdict,
		&ruleVersion, &evidenceDigest, &conditions, &validUntil, &supersedes,
		&reviewedAt)
	if err != nil {
		return ReviewRecord{}, err
	}
	return ReviewRecord{
		ReviewSeq: seq, ReviewID: contracts.ReviewID(reviewID),
		ReleaseID: contracts.ReleaseID(releaseID), ReleaseDigest: releaseDigest,
		ToolDigest: toolDigest, AssetDigest: stringPtr(assetDigest),
		AssetSnapshotRef: stringPtr(assetSnapshotRef), SourceKind: sourceKind,
		Owner: owner, SupplierRef: stringPtr(supplierRef),
		TransportKind: stringPtr(transportKind), CredentialRef: stringPtr(credentialRef),
		ReviewerActor: reviewerActor, ReviewerRoles: reviewerRoles,
		Verdict: ReviewVerdict(verdict), RuleVersion: ruleVersion,
		EvidenceDigest: evidenceDigest, Conditions: stringPtr(conditions),
		ValidUntil: timePtr(validUntil), SupersedesReviewID: reviewIDPtr(supersedes),
		ReviewedAt: reviewedAt.UTC(),
	}, nil
}

func scanGrant(row pgx.Row) (Grant, error) {
	var (
		grantID, subjectKind, subject, scope, serverID, version string
		toolName, toolDigest, subKey, grantedByActor            string
		grantedByRoles                                          []string
		grantedAt                                               time.Time
	)
	err := row.Scan(&grantID, &subjectKind, &subject, &scope, &serverID, &version,
		&toolName, &toolDigest, &subKey, &grantedByActor, &grantedByRoles, &grantedAt)
	if err != nil {
		return Grant{}, err
	}
	return Grant{
		GrantID: contracts.GrantID(grantID), SubjectKind: SubjectKind(subjectKind),
		Subject: subject, Scope: scope,
		Ref: contracts.CapabilityToolRef{
			ServerID: serverID, Version: version, ToolName: toolName, Digest: toolDigest,
		},
		SubKey: subKey, GrantedByActor: grantedByActor,
		GrantedByRoles: grantedByRoles, GrantedAt: grantedAt.UTC(),
	}, nil
}

func scanRevocation(row pgx.Row) (Revocation, error) {
	var (
		revocationID, targetKind, targetID, actor, reason string
		actorRoles                                        []string
		revokedAt                                         time.Time
	)
	err := row.Scan(&revocationID, &targetKind, &targetID, &actor, &actorRoles,
		&reason, &revokedAt)
	if err != nil {
		return Revocation{}, err
	}
	return Revocation{
		RevocationID: contracts.RevocationID(revocationID),
		TargetKind:   RevocationTargetKind(targetKind), TargetID: targetID,
		Actor: actor, ActorRoles: actorRoles, Reason: reason, RevokedAt: revokedAt.UTC(),
	}, nil
}

func queryRelease(ctx context.Context, q rowQuerier, sql string, args ...any) (Release, bool, error) {
	rel, err := scanRelease(q.QueryRow(ctx, sql, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Release{}, false, nil
	}
	if err != nil {
		return Release{}, false, err
	}
	return rel, true, nil
}

func queryReview(ctx context.Context, q rowQuerier, reviewID contracts.ReviewID) (ReviewRecord, bool, error) {
	rec, err := scanReview(q.QueryRow(ctx, selectReviewByIDSQL, string(reviewID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return ReviewRecord{}, false, nil
	}
	if err != nil {
		return ReviewRecord{}, false, err
	}
	return rec, true, nil
}

func queryGrant(ctx context.Context, q rowQuerier, grantID contracts.GrantID) (Grant, bool, error) {
	g, err := scanGrant(q.QueryRow(ctx, selectGrantByIDSQL, string(grantID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Grant{}, false, nil
	}
	if err != nil {
		return Grant{}, false, err
	}
	return g, true, nil
}

func queryRevocationByID(ctx context.Context, q rowQuerier, id contracts.RevocationID) (Revocation, bool, error) {
	rv, err := scanRevocation(q.QueryRow(ctx, selectRevocationByIDSQL, string(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Revocation{}, false, nil
	}
	if err != nil {
		return Revocation{}, false, err
	}
	return rv, true, nil
}

func queryRevocationByTarget(ctx context.Context, q rowQuerier, kind RevocationTargetKind, targetID string) (Revocation, bool, error) {
	rv, err := scanRevocation(q.QueryRow(ctx, selectRevocationByTargetSQL, string(kind), targetID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Revocation{}, false, nil
	}
	if err != nil {
		return Revocation{}, false, err
	}
	return rv, true, nil
}
