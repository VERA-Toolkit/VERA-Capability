// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// SkillAuthorizer is a compatibility alias for the read-only skill decision.
// The unified entry is Store.Authorize (contracts.CapabilityAuthorizer): an
// empty sub_key selects exact version-level skill authorization, while a
// non-empty sub_key keeps the v2 tool contract unchanged.
type SkillAuthorizer interface {
	AuthorizeSkill(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error)
}

var _ SkillAuthorizer = (*Store)(nil)

const skillAuthorizeSQL = `
WITH rel AS (
    SELECT release_id, registered_by_actor, skill_digest
    FROM capability.skill_releases
    WHERE server_id = $1 AND version = $2 AND skill_id = $3 AND skill_digest = $4
),
latest_review AS (
    SELECT r.review_id, r.verdict, r.valid_until, r.reviewer_actor, r.release_digest, r.tool_digest
    FROM capability.skill_reviews r
    JOIN rel ON r.release_id = rel.release_id
    ORDER BY r.review_seq DESC
    LIMIT 1
),
release_revocation AS (
    SELECT 1 AS present
    FROM capability.skill_revocations rv
    JOIN rel ON rv.target_kind = 'release' AND rv.target_id = rel.release_id
    LIMIT 1
),
matching_grants AS (
    SELECT g.grant_id, g.granted_at,
           NOT EXISTS (
               SELECT 1 FROM capability.skill_revocations rv
               WHERE rv.target_kind = 'grant' AND rv.target_id = g.grant_id
           ) AS active
    FROM capability.skill_grants g
    JOIN rel ON g.server_id = $1 AND g.version = $2
            AND g.skill_id = $3 AND g.skill_digest = $4
    WHERE g.sub_key = $5
      AND g.scope = $6
      AND ((g.subject_kind = 'actor' AND g.subject = $7)
           OR (g.subject_kind = 'role' AND g.subject = ANY ($8::text[])))
)
SELECT
    rel.release_id,
    rel.registered_by_actor,
    rel.skill_digest,
    rel.skill_digest,
    EXISTS (SELECT 1 FROM release_revocation) AS release_revoked,
    (SELECT count(*) FROM matching_grants) AS matching_grant_count,
    (SELECT g.grant_id
       FROM matching_grants g
      WHERE g.active
      ORDER BY g.granted_at DESC, g.grant_id DESC
      LIMIT 1) AS active_grant_id,
    (SELECT g.grant_id
       FROM matching_grants g
      ORDER BY g.granted_at DESC, g.grant_id DESC
      LIMIT 1) AS top_grant_id,
    lr.review_id,
    lr.verdict,
    lr.valid_until,
    lr.reviewer_actor AS review_reviewer_actor,
    lr.release_digest AS review_release_digest,
    lr.tool_digest AS review_tool_digest
FROM rel
LEFT JOIN latest_review lr ON true`

// AuthorizeSkill is a thin compatibility wrapper around the unified skill
// decision; it requires the empty skill sub_key and never consults the v2 tool
// tables.
func (s *Store) AuthorizeSkill(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	return s.authorizeSkill(ctx, caller, ref, subKey)
}

// authorizeSkill is the empty-sub_key branch of Store.Authorize. It binds
// ObservedAt/Ref/SubKey like the tool decision.
func (s *Store) authorizeSkill(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	now := s.now()
	if err := validateCaller(caller); err != nil {
		return denyDecision(now, ref, subKey, contracts.AuthorizationReasonInputInvalid), nil
	}
	if err := validateCapabilityRef(ref); err != nil {
		return denyDecision(now, ref, subKey, contracts.AuthorizationReasonInputInvalid), nil
	}
	if subKey != SkillSubKey() {
		return denyDecision(now, ref, subKey, contracts.AuthorizationReasonInputInvalid), nil
	}
	facts, err := s.readSkillAuthorizationFacts(ctx, caller, ref, subKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return denyDecision(now, ref, subKey, contracts.AuthorizationReasonReleaseUnknown), nil
		}
		return contracts.AuthorizationDecision{}, fmt.Errorf("capability: skill authorize query: %w", err)
	}
	return facts.decide(now, ref, subKey)
}

func (s *Store) readSkillAuthorizationFacts(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (authorizationFacts, error) {
	var f authorizationFacts
	roles := make([]string, len(caller.Roles))
	copy(roles, caller.Roles)
	err := s.pool.QueryRow(ctx, skillAuthorizeSQL,
		ref.ServerID, ref.Version, ref.ToolName, ref.Digest,
		subKey, caller.Scope, caller.Subject, roles,
	).Scan(&f.releaseID, &f.registeredByActor, &f.releaseDigest, &f.toolDigest,
		&f.releaseRevoked, &f.matchingGrantCount, &f.activeGrantID, &f.topGrantID,
		&f.reviewID, &f.verdict, &f.validUntil, &f.reviewReviewer,
		&f.reviewReleaseDigest, &f.reviewToolDigest)
	if err != nil {
		return authorizationFacts{}, err
	}
	return f, nil
}

// VisibleSkill is one approved, currently visible exact-version skill summary
// for a trusted caller/scope. It carries metadata only, never asset bytes.
type VisibleSkill struct {
	Ref              contracts.CapabilityToolRef
	ReleaseID        contracts.ReleaseID
	ReleaseDigest    string
	SkillID          string
	Version          string
	Owner            string
	DisplayAlias     string
	ReviewID         contracts.ReviewID
	GrantID          contracts.GrantID
	ReviewValidUntil *time.Time
}

const visibleSkillSelectSQL = `
SELECT r.release_id, r.server_id, r.version, r.skill_id, r.skill_digest,
       r.owner, COALESCE(r.display_alias, ''), lr.review_id, lr.valid_until, ag.grant_id
FROM capability.skill_releases r
JOIN LATERAL (
    SELECT rv.review_id, rv.verdict, rv.valid_until
    FROM capability.skill_reviews rv
    WHERE rv.release_id = r.release_id
    ORDER BY rv.review_seq DESC
    LIMIT 1
) lr ON true
JOIN LATERAL (
    SELECT g.grant_id
    FROM capability.skill_grants g
    WHERE g.server_id = r.server_id AND g.version = r.version
      AND g.skill_id = r.skill_id AND g.skill_digest = r.skill_digest
      AND g.sub_key = '' AND g.scope = $1
      AND ((g.subject_kind = 'actor' AND g.subject = $2)
           OR (g.subject_kind = 'role' AND g.subject = ANY ($3::text[])))
      AND NOT EXISTS (
          SELECT 1 FROM capability.skill_revocations rv
          WHERE rv.target_kind = 'grant' AND rv.target_id = g.grant_id
      )
    ORDER BY g.granted_at DESC, g.grant_id DESC
    LIMIT 1
) ag ON true
WHERE lr.verdict = 'approved'
  AND (lr.valid_until IS NULL OR lr.valid_until > $4)
  AND NOT EXISTS (
      SELECT 1 FROM capability.skill_revocations rv
      WHERE rv.target_kind = 'release' AND rv.target_id = r.release_id
  )`

// ListVisibleSkills returns the host-filtered visibility catalog: only
// approved, unexpired, unrevoked skill releases for which the caller's exact
// subject/role and scope hold a current active grant on the exact version and
// digest. The maintenance full catalog is not a substitute.
func (s *Store) ListVisibleSkills(ctx context.Context, caller contracts.TrustedCaller) ([]VisibleSkill, error) {
	if err := validateCaller(caller); err != nil {
		return nil, invalidInput("visible skills: %v", err)
	}
	roles := append([]string(nil), caller.Roles...)
	rows, err := s.pool.Query(ctx,
		visibleSkillSelectSQL+` ORDER BY r.skill_id, r.version, r.release_id`,
		caller.Scope, caller.Subject, roles, s.now())
	if err != nil {
		return nil, fmt.Errorf("capability: list visible skills: %w", err)
	}
	defer rows.Close()
	var out []VisibleSkill
	for rows.Next() {
		item, err := scanVisibleSkill(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: list visible skills: %w", err)
	}
	return out, nil
}

// GetVisibleSkill returns one exact visible skill summary for the caller's
// current subject/roles, scope and exact ref/digest, using the same filter as
// ListVisibleSkills.
func (s *Store) GetVisibleSkill(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef) (VisibleSkill, bool, error) {
	if err := validateCaller(caller); err != nil {
		return VisibleSkill{}, false, invalidInput("visible skill: %v", err)
	}
	if err := validateCapabilityRef(ref); err != nil {
		return VisibleSkill{}, false, invalidInput("visible skill: %v", err)
	}
	roles := append([]string(nil), caller.Roles...)
	row := s.pool.QueryRow(ctx,
		visibleSkillSelectSQL+` AND r.server_id = $5 AND r.version = $6
		  AND r.skill_id = $7 AND r.skill_digest = $8`,
		caller.Scope, caller.Subject, roles, s.now(),
		ref.ServerID, ref.Version, ref.ToolName, ref.Digest)
	item, err := scanVisibleSkill(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return VisibleSkill{}, false, nil
	}
	if err != nil {
		return VisibleSkill{}, false, fmt.Errorf("capability: get visible skill: %w", err)
	}
	return item, true, nil
}

func scanVisibleSkill(row pgx.Row) (VisibleSkill, error) {
	var (
		releaseID, serverID, version, skillID, digest, owner, alias string
		reviewID, grantID                                           string
		validUntil                                                  *time.Time
	)
	if err := row.Scan(&releaseID, &serverID, &version, &skillID, &digest,
		&owner, &alias, &reviewID, &validUntil, &grantID); err != nil {
		return VisibleSkill{}, err
	}
	return VisibleSkill{
		Ref: contracts.CapabilityToolRef{
			ServerID: serverID, Version: version, ToolName: skillID, Digest: digest,
		},
		ReleaseID: contracts.ReleaseID(releaseID), ReleaseDigest: digest,
		SkillID: skillID, Version: version, Owner: owner, DisplayAlias: alias,
		ReviewID: contracts.ReviewID(reviewID), GrantID: contracts.GrantID(grantID),
		ReviewValidUntil: validUntil,
	}, nil
}
