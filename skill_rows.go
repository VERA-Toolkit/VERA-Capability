// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

const skillReleaseColumns = `release_id, skill_id, version, server_id, skill_digest,
	owner, supplier, source_uri, source_kind, scan_rule_version, scan_verdict,
	scan_evidence_digest, skill_manifest, display_alias, registered_by_actor,
	registered_by_roles, registered_at`

const (
	skillInsertSQL = `INSERT INTO capability.skill_releases (` + skillReleaseColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15, $16, $17)
		RETURNING ` + skillReleaseColumns
	selectSkillReleaseByIDSQL = `SELECT ` + skillReleaseColumns + `
		FROM capability.skill_releases WHERE release_id = $1`
	selectSkillReleaseByNaturalKeySQL = `SELECT ` + skillReleaseColumns + `
		FROM capability.skill_releases WHERE server_id = $1 AND version = $2 AND skill_id = $3`
	selectSkillReleaseByExactSQL = `SELECT ` + skillReleaseColumns + `
		FROM capability.skill_releases
		WHERE server_id = $1 AND version = $2 AND skill_id = $3 AND skill_digest = $4`
	insertSkillReviewSQL = `INSERT INTO capability.skill_reviews (` + reviewInsertColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
			$17, $18, $19, $20)
		RETURNING ` + reviewColumns
	selectSkillReviewByIDSQL = `SELECT ` + reviewColumns + `
		FROM capability.skill_reviews WHERE review_id = $1`
	selectLatestSkillReviewSQL = `SELECT ` + reviewColumns + `
		FROM capability.skill_reviews WHERE release_id = $1
		ORDER BY review_seq DESC LIMIT 1`
	selectSkillGrantByIDSQL = `SELECT grant_id, subject_kind, subject, scope, server_id,
		version, skill_id, skill_digest, sub_key, granted_by_actor, granted_by_roles, granted_at
		FROM capability.skill_grants WHERE grant_id = $1`
	insertSkillGrantSQL = `INSERT INTO capability.skill_grants
		(grant_id, subject_kind, subject, scope, server_id, version, skill_id, skill_digest,
		 sub_key, granted_by_actor, granted_by_roles, granted_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING grant_id, subject_kind, subject, scope, server_id, version, skill_id,
		 skill_digest, sub_key, granted_by_actor, granted_by_roles, granted_at`
	selectSkillRevocationByIDSQL = `SELECT ` + revocationColumns + `
		FROM capability.skill_revocations WHERE revocation_id = $1`
	selectSkillRevocationByTargetSQL = `SELECT ` + revocationColumns + `
		FROM capability.skill_revocations WHERE target_kind = $1 AND target_id = $2`
	insertSkillRevocationSQL = `INSERT INTO capability.skill_revocations (` + revocationColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING ` + revocationColumns
)

func scanSkillRelease(row pgx.Row) (Release, error) {
	var (
		releaseID, skillID, version, serverID, skillDigest string
		owner, supplier, sourceURI, sourceKind             string
		ruleVersion, verdict, evidenceDigest               string
		manifestJSON                                       []byte
		alias                                              sql.NullString
		registeredByActor                                  string
		registeredByRoles                                  []string
		registeredAt                                       time.Time
	)
	err := row.Scan(&releaseID, &skillID, &version, &serverID, &skillDigest,
		&owner, &supplier, &sourceURI, &sourceKind, &ruleVersion, &verdict,
		&evidenceDigest, &manifestJSON, &alias, &registeredByActor,
		&registeredByRoles, &registeredAt)
	if err != nil {
		return Release{}, err
	}
	var manifest contracts.SkillManifest
	if err := json.Unmarshal(manifestJSON, &manifest); err != nil {
		return Release{}, fmt.Errorf("capability: decode skill manifest for release %q: %w", releaseID, err)
	}
	if err := manifest.Validate(); err != nil {
		return Release{}, fmt.Errorf("capability: stored skill manifest for release %q is invalid: %w", releaseID, err)
	}
	digest, err := manifest.Digest()
	if err != nil || digest != skillDigest {
		return Release{}, fmt.Errorf("capability: stored skill manifest digest mismatch for release %q", releaseID)
	}
	if manifest.SkillID != skillID || manifest.Version != version || manifest.Owner != owner ||
		manifest.Supplier != supplier || manifest.SourceURI != sourceURI ||
		manifest.Scan.RuleVersion != ruleVersion || manifest.Scan.Verdict != verdict ||
		manifest.Scan.EvidenceDigest != evidenceDigest {
		return Release{}, fmt.Errorf("capability: stored skill manifest columns mismatch for release %q", releaseID)
	}
	return Release{
		ReleaseID: contracts.ReleaseID(releaseID),
		Manifest: ReleaseManifest{
			Ref: contracts.CapabilityToolRef{
				ServerID: serverID, Version: version, ToolName: skillID, Digest: skillDigest,
			},
			ReleaseDigest: skillDigest, CapabilityType: CapabilityTypeSkill,
			CapabilityID: skillID, SourceKind: sourceKind, Owner: owner,
			DisplayAlias: alias.String, Skill: &manifest,
		},
		RegisteredByActor: registeredByActor,
		RegisteredByRoles: registeredByRoles,
		RegisteredAt:      registeredAt.UTC(),
	}, nil
}

func querySkillRelease(ctx context.Context, q rowQuerier, sql string, args ...any) (Release, bool, error) {
	rel, err := scanSkillRelease(q.QueryRow(ctx, sql, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Release{}, false, nil
	}
	if err != nil {
		return Release{}, false, err
	}
	return rel, true, nil
}

// GetSkillRelease reads the exact immutable skill release matching the full
// (server_id, version, skill_id, digest) identity. A ref that omits or changes
// the digest does not match. It is a read-only catalog lookup; callers still
// need the unified Authorize entry for a load, enable or dispatch decision.
func (s *Store) GetSkillRelease(ctx context.Context, ref contracts.CapabilityToolRef) (Release, bool, error) {
	if ref.ServerID == "" || ref.Version == "" || ref.ToolName == "" || ref.Digest == "" {
		return Release{}, false, invalidInput("skill release lookup requires exact server_id, version, skill_id and digest")
	}
	return querySkillRelease(ctx, s.pool, selectSkillReleaseByExactSQL, ref.ServerID, ref.Version, ref.ToolName, ref.Digest)
}

// ListSkillReleases returns all committed skill releases ordered by skill id,
// version and release id. It exposes only immutable metadata and manifest
// digests; it never reads asset bytes.
func (s *Store) ListSkillReleases(ctx context.Context) ([]Release, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+skillReleaseColumns+`
		FROM capability.skill_releases ORDER BY skill_id, version, release_id`)
	if err != nil {
		return nil, fmt.Errorf("capability: list skill releases: %w", err)
	}
	defer rows.Close()
	var out []Release
	for rows.Next() {
		rel, err := scanSkillRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rel)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: list skill releases: %w", err)
	}
	return out, nil
}

// SkillGrantExists reports whether grantID names a skill grant fact. It lets
// the legacy tool governance CLI explicitly refuse skill targets instead of
// routing them through a fixed builtin actor.
func (s *Store) SkillGrantExists(ctx context.Context, grantID contracts.GrantID) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM capability.skill_grants WHERE grant_id = $1)`,
		string(grantID)).Scan(&exists); err != nil {
		return false, fmt.Errorf("capability: check skill grant: %w", err)
	}
	return exists, nil
}

func querySkillReview(ctx context.Context, q rowQuerier, reviewID contracts.ReviewID) (ReviewRecord, bool, error) {
	rec, err := scanReview(q.QueryRow(ctx, selectSkillReviewByIDSQL, string(reviewID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return ReviewRecord{}, false, nil
	}
	if err != nil {
		return ReviewRecord{}, false, err
	}
	return rec, true, nil
}

func queryLatestSkillReview(ctx context.Context, q rowQuerier, releaseID contracts.ReleaseID) (ReviewRecord, bool, error) {
	rec, err := scanReview(q.QueryRow(ctx, selectLatestSkillReviewSQL, string(releaseID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return ReviewRecord{}, false, nil
	}
	if err != nil {
		return ReviewRecord{}, false, err
	}
	return rec, true, nil
}

func querySkillGrant(ctx context.Context, q rowQuerier, grantID contracts.GrantID) (Grant, bool, error) {
	g, err := scanGrant(q.QueryRow(ctx, selectSkillGrantByIDSQL, string(grantID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Grant{}, false, nil
	}
	if err != nil {
		return Grant{}, false, err
	}
	return g, true, nil
}

func querySkillRevocationByID(ctx context.Context, q rowQuerier, id contracts.RevocationID) (Revocation, bool, error) {
	rv, err := scanRevocation(q.QueryRow(ctx, selectSkillRevocationByIDSQL, string(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Revocation{}, false, nil
	}
	if err != nil {
		return Revocation{}, false, err
	}
	return rv, true, nil
}

func querySkillRevocationByTarget(ctx context.Context, q rowQuerier, kind RevocationTargetKind, targetID string) (Revocation, bool, error) {
	rv, err := scanRevocation(q.QueryRow(ctx, selectSkillRevocationByTargetSQL, string(kind), targetID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Revocation{}, false, nil
	}
	if err != nil {
		return Revocation{}, false, err
	}
	return rv, true, nil
}

func skillReviewMatches(existing ReviewRecord, actor TrustedActor, roles []string, cmd RecordReviewCommand) bool {
	if existing.ReviewID != cmd.ReviewID || existing.ReleaseID != cmd.ReleaseID ||
		existing.ReleaseDigest != cmd.ReleaseDigest || existing.ToolDigest != cmd.ToolDigest ||
		existing.Verdict != cmd.Verdict || existing.RuleVersion != cmd.RuleVersion ||
		existing.EvidenceDigest != cmd.EvidenceDigest ||
		existing.ReviewerActor != actor.Subject || !equalStringSlices(existing.ReviewerRoles, roles) {
		return false
	}
	return equalStringPtr(existing.AssetDigest, cmd.AssetDigest) &&
		equalStringPtr(existing.AssetSnapshotRef, cmd.AssetSnapshotRef) &&
		equalStringPtr(existing.SupplierRef, cmd.SupplierRef) &&
		equalStringPtr(existing.TransportKind, cmd.TransportKind) &&
		equalStringPtr(existing.CredentialRef, cmd.CredentialRef) &&
		equalStringPtr(existing.Conditions, cmd.Conditions) &&
		equalTimePtr(existing.ValidUntil, canonicalTimePtr(cmd.ValidUntil)) &&
		equalReviewIDPtr(existing.SupersedesReviewID, cmd.SupersedesReviewID)
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalReviewIDPtr(a, b *contracts.ReviewID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
