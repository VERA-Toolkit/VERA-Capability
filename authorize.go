// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// authorizeSQL reads every fact needed for one decision in a single SQL
// statement. Under PostgreSQL READ COMMITTED a statement executes against one
// snapshot, so Release, latest ReviewRecord, Revocations and matching Grants
// can never come from different committed states.
const authorizeSQL = `
WITH rel AS (
    SELECT release_id, registered_by_actor, release_digest, tool_digest
    FROM capability.releases
    WHERE server_id = $1 AND version = $2 AND tool_name = $3 AND tool_digest = $4
      AND capability_type = $9
),
latest_review AS (
    SELECT r.review_id, r.verdict, r.valid_until, r.reviewer_actor, r.release_digest, r.tool_digest
    FROM capability.reviews r
    JOIN rel ON r.release_id = rel.release_id
    ORDER BY r.review_seq DESC
    LIMIT 1
),
release_revocation AS (
    SELECT 1 AS present
    FROM capability.revocations rv
    JOIN rel ON rv.target_kind = 'release' AND rv.target_id = rel.release_id
    LIMIT 1
),
matching_grants AS (
    SELECT g.grant_id, g.granted_at,
           NOT EXISTS (
               SELECT 1 FROM capability.revocations rv
               WHERE rv.target_kind = 'grant' AND rv.target_id = g.grant_id
           ) AS active
    FROM capability.grants g
    JOIN rel ON g.server_id = $1 AND g.version = $2
            AND g.tool_name = $3 AND g.tool_digest = $4
    WHERE g.sub_key = $5
      AND g.scope = $6
      AND ((g.subject_kind = 'actor' AND g.subject = $7)
           OR (g.subject_kind = 'role' AND g.subject = ANY ($8::text[])))
)
SELECT
    rel.release_id,
    rel.registered_by_actor,
    rel.release_digest,
    rel.tool_digest,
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

// authorizeCapabilitySQL is the neutral type-routed read query. It locates the
// release by the release's unique capability-version key (capability_type,
// capability_id, version) plus the exact digest, then binds grants through the
// matched release's natural key (server_id, version, tool_name, tool_digest).
// It is statement-snapshot consistent like authorizeSQL and applies the same
// fixed decision order.
const authorizeCapabilitySQL = `
WITH rel AS (
    SELECT release_id, server_id, version, tool_name, registered_by_actor, release_digest, tool_digest
    FROM capability.releases
    WHERE capability_type = $1 AND capability_id = $2 AND version = $3 AND tool_digest = $4
),
latest_review AS (
    SELECT r.review_id, r.verdict, r.valid_until, r.reviewer_actor, r.release_digest, r.tool_digest
    FROM capability.reviews r
    JOIN rel ON r.release_id = rel.release_id
    ORDER BY r.review_seq DESC
    LIMIT 1
),
release_revocation AS (
    SELECT 1 AS present
    FROM capability.revocations rv
    JOIN rel ON rv.target_kind = 'release' AND rv.target_id = rel.release_id
    LIMIT 1
),
matching_grants AS (
    SELECT g.grant_id, g.granted_at,
           NOT EXISTS (
               SELECT 1 FROM capability.revocations rv
               WHERE rv.target_kind = 'grant' AND rv.target_id = g.grant_id
           ) AS active
    FROM capability.grants g
    JOIN rel ON g.server_id = rel.server_id AND g.version = rel.version
            AND g.tool_name = rel.tool_name AND g.tool_digest = rel.tool_digest
    WHERE g.sub_key = $5
      AND g.scope = $6
      AND ((g.subject_kind = 'actor' AND g.subject = $7)
           OR (g.subject_kind = 'role' AND g.subject = ANY ($8::text[])))
)
SELECT
    rel.release_id,
    rel.registered_by_actor,
    rel.release_digest,
    rel.tool_digest,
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

// Authorize returns the authority's current decision for one exact
// (caller, ref, subKey) request. It is read-only and side-effect free.
//
// Input validation failures are a deterministic refusal: Allowed=false,
// Reason=capability_input_invalid (contracts.AuthorizationReasonInputInvalid,
// the lead-frozen contracts errata), a nil error, the canonical ObservedAt
// and the requested Ref/SubKey echoed back, with all matched IDs empty. They
// are never an authority-unavailable error. Storage errors still return the
// zero decision plus a wrapped error; callers must check error first and treat
// any non-nil error as authority-unavailable (fail closed).
//
// With a nil error, the decision always binds the exact ref and subKey and
// ObservedAt. Allow binds the matched GrantID, ReleaseID and ReviewID. A deny
// binds only objects determined up to its failing step (see README table).
func (s *Store) Authorize(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	now := s.now()
	if err := validateAuthorizeInputWithFlags(caller, ref, subKey, s.mcpTypeEnabled); err != nil {
		return denyDecision(now, ref, subKey, contracts.AuthorizationReasonInputInvalid), nil
	}
	facts, err := s.readAuthorizationFacts(ctx, caller, ref, subKey,
		authorizationTypeForSubKey(ref.ToolName, subKey))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return denyDecision(now, ref, subKey, contracts.AuthorizationReasonReleaseUnknown), nil
		}
		return contracts.AuthorizationDecision{}, fmt.Errorf("capability: authorize query: %w", err)
	}
	return facts.decide(now, ref, subKey)
}

func validateAuthorizeInput(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) error {
	return validateAuthorizeInputWithFlags(caller, ref, subKey, false)
}

func validateAuthorizeInputWithFlags(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string, mcpEnabled bool) error {
	if err := validateCapabilityRef(ref); err != nil {
		return err
	}
	if err := validateCaller(caller); err != nil {
		return err
	}
	if subKey == ToolSubKey(ref.ToolName) {
		return nil
	}
	if mcpEnabled && subKey == MCPSubKey(ref.ToolName) {
		return nil
	}
	if mcpEnabled {
		return invalidInput("sub_key must equal %q or %q", ToolSubKey(ref.ToolName), MCPSubKey(ref.ToolName))
	}
	return invalidInput("sub_key must equal %q", ToolSubKey(ref.ToolName))
}

func authorizationTypeForSubKey(toolName, subKey string) string {
	if subKey == MCPSubKey(toolName) {
		return CapabilityTypeMCP
	}
	return CapabilityTypeTool
}

type authorizationFacts struct {
	releaseID           string
	registeredByActor   string
	releaseDigest       string
	toolDigest          string
	releaseRevoked      bool
	matchingGrantCount  int64
	activeGrantID       sql.NullString
	topGrantID          sql.NullString
	reviewID            sql.NullString
	verdict             sql.NullString
	validUntil          sql.NullTime
	reviewReviewer      sql.NullString
	reviewReleaseDigest sql.NullString
	reviewToolDigest    sql.NullString
}

func (s *Store) readAuthorizationFacts(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey, capabilityType string) (authorizationFacts, error) {
	var f authorizationFacts
	roles := make([]string, len(caller.Roles))
	copy(roles, caller.Roles)
	err := s.pool.QueryRow(ctx, authorizeSQL,
		ref.ServerID, ref.Version, ref.ToolName, ref.Digest,
		subKey, caller.Scope, caller.Subject, roles, capabilityType,
	).Scan(&f.releaseID, &f.registeredByActor, &f.releaseDigest, &f.toolDigest,
		&f.releaseRevoked, &f.matchingGrantCount, &f.activeGrantID, &f.topGrantID,
		&f.reviewID, &f.verdict, &f.validUntil, &f.reviewReviewer,
		&f.reviewReleaseDigest, &f.reviewToolDigest)
	if err != nil {
		return authorizationFacts{}, err
	}
	return f, nil
}

func (s *Store) readCapabilityAuthorizationFacts(ctx context.Context, caller contracts.TrustedCaller, ref CapabilityRef, subKey string) (authorizationFacts, error) {
	var f authorizationFacts
	roles := make([]string, len(caller.Roles))
	copy(roles, caller.Roles)
	err := s.pool.QueryRow(ctx, authorizeCapabilitySQL,
		ref.Type, ref.ID, ref.Version, ref.Digest,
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

// AuthorizeCapability is the neutral, type-routed read-side port. It returns
// the authority's current decision for one exact (caller, ref, subKey)
// request, using the same facts and the same fixed decision order as
// Authorize. Invalid input (including a skill reference while WithSkillType is
// disabled) is a deterministic refusal with Reason=capability_input_invalid
// and a nil error, echoing the requested Ref/SubKey and ObservedAt; storage
// errors return the zero decision plus a wrapped error (fail closed).
func (s *Store) AuthorizeCapability(ctx context.Context, caller contracts.TrustedCaller, ref CapabilityRef, subKey string) (CapabilityDecision, error) {
	now := s.now()
	if err := validateAuthorizeCapabilityInputWithFlags(caller, ref, subKey, s.skillTypeEnabled, s.mcpTypeEnabled); err != nil {
		return denyCapabilityDecision(now, ref, subKey, contracts.AuthorizationReasonInputInvalid), nil
	}
	facts, err := s.readCapabilityAuthorizationFacts(ctx, caller, ref, subKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return denyCapabilityDecision(now, ref, subKey, contracts.AuthorizationReasonReleaseUnknown), nil
		}
		return CapabilityDecision{}, fmt.Errorf("capability: authorize query: %w", err)
	}
	return facts.decideCapability(now, ref, subKey)
}

func denyDecision(now time.Time, ref contracts.CapabilityToolRef, subKey string, reason contracts.AuthorizationReason) contracts.AuthorizationDecision {
	return contracts.AuthorizationDecision{
		Allowed:    false,
		Reason:     reason,
		ObservedAt: now,
		Ref:        ref,
		SubKey:     subKey,
	}
}

func denyCapabilityDecision(now time.Time, ref CapabilityRef, subKey string, reason contracts.AuthorizationReason) CapabilityDecision {
	return CapabilityDecision{
		Allowed:    false,
		Reason:     reason,
		ObservedAt: now,
		Ref:        ref,
		SubKey:     subKey,
	}
}

// evaluation is the shared verdict produced by the fixed decision order for
// both the tool-only port and the neutral type-routed port.
type evaluation struct {
	allowed   bool
	reason    contracts.AuthorizationReason
	releaseID contracts.ReleaseID
	reviewID  contracts.ReviewID
	grantID   contracts.GrantID
}

// evaluate applies the fixed order: Release revocation -> effective Review
// (latest review_seq: missing, rejected, approved-and-expired) -> matching
// Grant (missing, all revoked, active). GrantID is the top active grant by
// (granted_at DESC, grant_id DESC); for grant_revoked it is the top matching
// (necessarily revoked) grant. Unknown/malformed stored verdicts are an error,
// not an allow.
func (f authorizationFacts) evaluate(now time.Time) (evaluation, error) {
	e := evaluation{
		reason:    contracts.AuthorizationReasonReleaseUnknown,
		releaseID: contracts.ReleaseID(f.releaseID),
	}
	if f.releaseRevoked {
		e.reason = contracts.AuthorizationReasonReleaseRevoked
		return e, nil
	}
	if !f.reviewID.Valid {
		e.reason = contracts.AuthorizationReasonReviewMissing
		return e, nil
	}
	// The effective review must itself satisfy the write-side invariants. A
	// row that violated them (for example after a superuser disabled the
	// guard trigger) makes the authority report an error, never an allow.
	if f.reviewReviewer.String == f.registeredByActor {
		return evaluation{}, fmt.Errorf("capability: malformed review %q: reviewer equals release registrant", f.reviewID.String)
	}
	if f.reviewReleaseDigest.String != f.releaseDigest || f.reviewToolDigest.String != f.toolDigest {
		return evaluation{}, fmt.Errorf("capability: malformed review %q: digests do not match release %q", f.reviewID.String, f.releaseID)
	}
	switch ReviewVerdict(f.verdict.String) {
	case VerdictRejected:
		e.reviewID = contracts.ReviewID(f.reviewID.String)
		e.reason = contracts.AuthorizationReasonReviewRejected
		return e, nil
	case VerdictApproved:
		e.reviewID = contracts.ReviewID(f.reviewID.String)
	default:
		return evaluation{}, fmt.Errorf("capability: malformed review verdict %q for review %q", f.verdict.String, f.reviewID.String)
	}
	if f.validUntil.Valid && !now.Before(f.validUntil.Time) {
		e.reason = contracts.AuthorizationReasonReviewExpired
		return e, nil
	}
	if f.matchingGrantCount == 0 {
		e.reason = contracts.AuthorizationReasonGrantMissing
		return e, nil
	}
	if !f.activeGrantID.Valid {
		e.reason = contracts.AuthorizationReasonGrantRevoked
		if f.topGrantID.Valid {
			e.grantID = contracts.GrantID(f.topGrantID.String)
		}
		return e, nil
	}
	e.allowed = true
	e.reason = contracts.AuthorizationReasonAllowed
	e.grantID = contracts.GrantID(f.activeGrantID.String)
	return e, nil
}

func (f authorizationFacts) decide(now time.Time, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	e, err := f.evaluate(now)
	if err != nil {
		return contracts.AuthorizationDecision{}, err
	}
	return contracts.AuthorizationDecision{
		Allowed:    e.allowed,
		Reason:     e.reason,
		GrantID:    e.grantID,
		ReleaseID:  e.releaseID,
		ReviewID:   e.reviewID,
		ObservedAt: now,
		Ref:        ref,
		SubKey:     subKey,
	}, nil
}

func (f authorizationFacts) decideCapability(now time.Time, ref CapabilityRef, subKey string) (CapabilityDecision, error) {
	e, err := f.evaluate(now)
	if err != nil {
		return CapabilityDecision{}, err
	}
	return CapabilityDecision{
		Allowed:    e.allowed,
		Reason:     e.reason,
		GrantID:    e.grantID,
		ReleaseID:  e.releaseID,
		ReviewID:   e.reviewID,
		ObservedAt: now,
		Ref:        ref,
		SubKey:     subKey,
	}, nil
}
