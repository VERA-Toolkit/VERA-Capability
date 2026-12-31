// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// requireReleaseTypeEnabled fails closed when a governance command targets a
// stored release whose capability_type is not active under the current
// feature flag (for example a skill row written while the flag was enabled).
func (s *Store) requireReleaseTypeEnabled(rel Release) error {
	if rel.Manifest.CapabilityType == CapabilityTypeSkill && !s.skillTypeEnabled {
		return invalidInput("capability_type %q is not enabled", CapabilityTypeSkill)
	}
	if rel.Manifest.CapabilityType == CapabilityTypeMCP && !s.mcpTypeEnabled {
		return invalidInput("capability_type %q is not enabled", CapabilityTypeMCP)
	}
	return nil
}

// RegisterRelease appends one immutable Release. It requires the
// capability-registrar role. Replaying the same ReleaseID with identical
// request fields (manifest plus actor subject and canonical sorted roles)
// returns the original row and original generated columns; any differing
// field, or a different ReleaseID colliding with the natural keys
// (server_id, version, tool_name) or (capability_type, capability_id, version),
// returns ErrConflict with zero new rows.
func (s *Store) RegisterRelease(ctx context.Context, actor TrustedActor, cmd RegisterReleaseCommand) (Release, error) {
	roles, err := validateActor(actor, RoleRegistrar)
	if err != nil {
		return Release{}, err
	}
	if err := validateReleaseCommandWithFlags(cmd, s.skillTypeEnabled, s.mcpTypeEnabled); err != nil {
		return Release{}, err
	}
	now := s.now()
	var out Release
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		existing, found, err := queryRelease(ctx, tx, selectReleaseByIDSQL, string(cmd.ReleaseID))
		if err != nil {
			return err
		}
		if found {
			settled, err := settleReleaseReplay(existing, actor, roles, cmd)
			if err != nil {
				return err
			}
			out = settled
			return nil
		}
		other, replay, err := checkReleaseCollisions(ctx, tx, actor, roles, cmd)
		if err != nil {
			return err
		}
		if replay {
			out = other
			return nil
		}
		inserted, err := scanRelease(tx.QueryRow(ctx, insertReleaseSQL,
			string(cmd.ReleaseID), cmd.Manifest.CapabilityType, cmd.Manifest.CapabilityID,
			cmd.Manifest.Ref.Version, cmd.Manifest.Ref.ServerID, cmd.Manifest.Ref.ToolName,
			cmd.Manifest.Ref.Digest, cmd.Manifest.ReleaseDigest, cmd.Manifest.SourceKind,
			cmd.Manifest.Owner, nullableAlias(cmd.Manifest.DisplayAlias), actor.Subject, roles, now))
		if err != nil {
			return fmt.Errorf("capability: insert release: %w", err)
		}
		out = inserted
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			return resolveUniqueRetry(ctx,
				func(ctx context.Context) (Release, bool, error) {
					return queryRelease(ctx, s.pool, selectReleaseByIDSQL, string(cmd.ReleaseID))
				},
				func(existing Release) bool { return releaseMatches(existing, actor, roles, cmd) }, "release")
		}
		return Release{}, err
	}
	return out, nil
}

// settleReleaseReplay decides whether an existing Release row found while
// resolving a RegisterRelease request is a matching replay of the same request
// (same ReleaseID and request fields) or a conflict.
func settleReleaseReplay(existing Release, actor TrustedActor, roles []string, cmd RegisterReleaseCommand) (Release, error) {
	if existing.ReleaseID == cmd.ReleaseID && releaseMatches(existing, actor, roles, cmd) {
		return existing, nil
	}
	return Release{}, conflict("release %q already exists with different request fields", cmd.ReleaseID)
}

// checkReleaseCollisions runs the natural-key prechecks. A hit carrying the
// same ReleaseID is a concurrent identical request that committed after the
// initial release_id lookup, so it is settled as an idempotent replay instead
// of a conflict. A hit with a different ReleaseID is ErrConflict. Requests
// that commit after these prechecks are settled by the unique-violation retry.
func checkReleaseCollisions(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd RegisterReleaseCommand) (Release, bool, error) {
	ref := cmd.Manifest.Ref
	existing, found, err := queryRelease(ctx, tx, selectReleaseByNaturalKeySQL, ref.ServerID, ref.Version, ref.ToolName)
	if err != nil {
		return Release{}, false, err
	}
	if found {
		if existing.ReleaseID == cmd.ReleaseID {
			settled, err := settleReleaseReplay(existing, actor, roles, cmd)
			if err != nil {
				return Release{}, false, err
			}
			return settled, true, nil
		}
		return Release{}, false, conflict("release natural key (%q, %q, %q) is already registered by %q",
			ref.ServerID, ref.Version, ref.ToolName, existing.ReleaseID)
	}
	existing, found, err = queryRelease(ctx, tx, selectReleaseByCapabilityVersionSQL,
		cmd.Manifest.CapabilityType, cmd.Manifest.CapabilityID, ref.Version)
	if err != nil {
		return Release{}, false, err
	}
	if found {
		if existing.ReleaseID == cmd.ReleaseID {
			settled, err := settleReleaseReplay(existing, actor, roles, cmd)
			if err != nil {
				return Release{}, false, err
			}
			return settled, true, nil
		}
		return Release{}, false, conflict("capability (%q, %q, %q) is already registered by %q",
			cmd.Manifest.CapabilityType, cmd.Manifest.CapabilityID, ref.Version, existing.ReleaseID)
	}
	return Release{}, false, nil
}

// reviewRelease resolves the target Release and applies the feature-flag gate
// before any transaction starts, matching the pre-transaction refusal of
// RegisterRelease and Grant. A flag-off binary therefore refuses a skill
// review even when the same ReviewID was recorded while the flag was on.
func (s *Store) reviewRelease(ctx context.Context, releaseID contracts.ReleaseID) (Release, error) {
	rel, found, err := queryRelease(ctx, s.pool, selectReleaseByIDSQL, string(releaseID))
	if err != nil {
		return Release{}, err
	}
	if !found {
		return Release{}, fmt.Errorf("%w: %q", ErrReleaseNotFound, releaseID)
	}
	if err := s.requireReleaseTypeEnabled(rel); err != nil {
		return Release{}, err
	}
	return rel, nil
}

// RecordReview appends one ReviewRecord. It requires capability-reviewer; the
// reviewer must differ from the Release registrant; digests must equal the
// Release's immutable digests; supersedes_review_id must name an earlier review
// of the same Release. A per-Release transaction advisory lock serializes
// appends so that review_seq order equals commit-success order. The latest
// review_seq is the effective review regardless of reviewed_at. The target
// Release and its type flag are checked before the idempotent replay lookup, so
// a disabled skill type is refused on replay too.
func (s *Store) RecordReview(ctx context.Context, actor TrustedActor, cmd RecordReviewCommand) (ReviewRecord, error) {
	roles, err := validateActor(actor, RoleReviewer)
	if err != nil {
		return ReviewRecord{}, err
	}
	if err := validateReviewCommandShape(cmd); err != nil {
		return ReviewRecord{}, err
	}
	rel, err := s.reviewRelease(ctx, cmd.ReleaseID)
	if err != nil {
		return ReviewRecord{}, err
	}
	if err := validateReviewCommandForReleaseType(cmd, rel.Manifest.CapabilityType, s.mcpTypeEnabled); err != nil {
		return ReviewRecord{}, err
	}
	now := s.now()
	var out ReviewRecord
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockReviewAppend(ctx, tx, cmd.ReleaseID); err != nil {
			return err
		}
		existing, found, err := queryReview(ctx, tx, cmd.ReviewID)
		if err != nil {
			return err
		}
		if found {
			if reviewMatches(existing, actor, roles, cmd) {
				out = existing
				return nil
			}
			return conflict("review %q already exists with different request fields", cmd.ReviewID)
		}
		if cmd.ReleaseDigest != rel.Manifest.ReleaseDigest || cmd.ToolDigest != rel.Manifest.Ref.Digest {
			return fmt.Errorf("%w: review digests do not match release %q", ErrDigestMismatch, cmd.ReleaseID)
		}
		if actor.Subject == rel.RegisteredByActor {
			return fmt.Errorf("%w: %q registered release %q", ErrSelfReview, actor.Subject, cmd.ReleaseID)
		}
		if cmd.SupersedesReviewID != nil {
			if err := verifySupersedes(ctx, tx, cmd.ReleaseID, *cmd.SupersedesReviewID); err != nil {
				return err
			}
		}
		inserted, err := insertReviewRow(ctx, tx, rel, actor, roles, cmd, now)
		if err != nil {
			return err
		}
		out = inserted
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			return resolveUniqueRetry(ctx,
				func(ctx context.Context) (ReviewRecord, bool, error) {
					return queryReview(ctx, s.pool, cmd.ReviewID)
				},
				func(existing ReviewRecord) bool { return reviewMatches(existing, actor, roles, cmd) }, "review")
		}
		return ReviewRecord{}, err
	}
	return out, nil
}

// Grant appends one exact Grant. It requires capability-grantor. Self-grants
// are rejected by checkNotSelfGrant and by the grants table CHECK constraints.
// The referenced Release must exist with the exact ref digest. Replaying the
// same GrantID with identical request fields returns the original row.
func (s *Store) Grant(ctx context.Context, actor TrustedActor, cmd GrantCommand) (Grant, error) {
	roles, err := validateActor(actor, RoleGrantor)
	if err != nil {
		return Grant{}, err
	}
	if err := validateGrantCommandWithFlags(cmd, s.skillTypeEnabled, s.mcpTypeEnabled); err != nil {
		return Grant{}, err
	}
	now := s.now()
	var out Grant
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		existing, found, err := queryGrant(ctx, tx, cmd.GrantID)
		if err != nil {
			return err
		}
		if found {
			if grantMatches(existing, actor, roles, cmd) {
				out = existing
				return nil
			}
			return conflict("grant %q already exists with different request fields", cmd.GrantID)
		}
		if err := checkNotSelfGrant(actor.Subject, roles, cmd); err != nil {
			return err
		}
		rel, found, err := queryRelease(ctx, tx, selectReleaseByNaturalKeySQL,
			cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: (%q, %q, %q)", ErrReleaseNotFound,
				cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName)
		}
		if rel.Manifest.Ref.Digest != cmd.Ref.Digest {
			return fmt.Errorf("%w: grant digest does not match release %q", ErrDigestMismatch, rel.ReleaseID)
		}
		if err := s.requireReleaseTypeEnabled(rel); err != nil {
			return err
		}
		if err := validateGrantSubKeyForType(rel.Manifest.CapabilityType, cmd.SubKey, cmd.Ref.ToolName); err != nil {
			return err
		}
		inserted, err := scanGrant(tx.QueryRow(ctx, insertGrantSQL,
			string(cmd.GrantID), string(cmd.SubjectKind), cmd.Subject, cmd.Scope,
			cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName, cmd.Ref.Digest, cmd.SubKey,
			actor.Subject, roles, now))
		if err != nil {
			return fmt.Errorf("capability: insert grant: %w", err)
		}
		out = inserted
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			return resolveUniqueRetry(ctx,
				func(ctx context.Context) (Grant, bool, error) {
					return queryGrant(ctx, s.pool, cmd.GrantID)
				},
				func(existing Grant) bool { return grantMatches(existing, actor, roles, cmd) }, "grant")
		}
		if pgErrorCode(err) == "23503" {
			return Grant{}, fmt.Errorf("%w: grant references no matching release", ErrReleaseNotFound)
		}
		return Grant{}, err
	}
	return out, nil
}

// RevokeRelease appends one soft revocation of a Release. It requires
// capability-revoker. Same revocation ID and request returns the original row;
// the same ID with different fields is ErrConflict; a different revocation ID
// for an already revoked Release is *AlreadyRevokedError carrying the existing
// revocation ID and appends nothing.
func (s *Store) RevokeRelease(ctx context.Context, actor TrustedActor, cmd RevokeReleaseCommand) (Revocation, error) {
	roles, err := validateActor(actor, RoleRevoker)
	if err != nil {
		return Revocation{}, err
	}
	if err := validateRevocation(cmd.RevocationID, string(cmd.ReleaseID), cmd.Reason); err != nil {
		return Revocation{}, err
	}
	return s.revoke(ctx, actor, roles, revokeRequest{
		revocationID: cmd.RevocationID, targetKind: RevokeTargetRelease,
		targetID: string(cmd.ReleaseID), reason: cmd.Reason,
	})
}

// RevokeGrant appends one soft revocation of a single Grant row. Its
// idempotency and already-revoked rules are identical to RevokeRelease, with
// grant as the target kind.
func (s *Store) RevokeGrant(ctx context.Context, actor TrustedActor, cmd RevokeGrantCommand) (Revocation, error) {
	roles, err := validateActor(actor, RoleRevoker)
	if err != nil {
		return Revocation{}, err
	}
	if err := validateRevocation(cmd.RevocationID, string(cmd.GrantID), cmd.Reason); err != nil {
		return Revocation{}, err
	}
	return s.revoke(ctx, actor, roles, revokeRequest{
		revocationID: cmd.RevocationID, targetKind: RevokeTargetGrant,
		targetID: string(cmd.GrantID), reason: cmd.Reason,
	})
}

type revokeRequest struct {
	revocationID contracts.RevocationID
	targetKind   RevocationTargetKind
	targetID     string
	reason       string
}

func (s *Store) revoke(ctx context.Context, actor TrustedActor, roles []string, req revokeRequest) (Revocation, error) {
	now := s.now()
	var out Revocation
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockRevocationTarget(ctx, tx, req.targetKind, req.targetID); err != nil {
			return err
		}
		existing, found, err := queryRevocationByID(ctx, tx, req.revocationID)
		if err != nil {
			return err
		}
		if found {
			if revocationMatches(existing, actor, roles, req) {
				out = existing
				return nil
			}
			return conflict("revocation %q already exists with different request fields", req.revocationID)
		}
		if err := requireRevocationTarget(ctx, tx, req.targetKind, req.targetID); err != nil {
			return err
		}
		targetExisting, found, err := queryRevocationByTarget(ctx, tx, req.targetKind, req.targetID)
		if err != nil {
			return err
		}
		if found {
			return &AlreadyRevokedError{
				TargetKind: req.targetKind, TargetID: req.targetID,
				RevocationID: targetExisting.RevocationID,
			}
		}
		inserted, err := scanRevocation(tx.QueryRow(ctx, insertRevocationSQL,
			string(req.revocationID), string(req.targetKind), req.targetID,
			actor.Subject, roles, req.reason, now))
		if err != nil {
			return fmt.Errorf("capability: insert revocation: %w", err)
		}
		out = inserted
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			return s.resolveRevokeUnique(ctx, actor, roles, req)
		}
		if pgErrorCode(err) == "23503" {
			if req.targetKind == RevokeTargetRelease {
				return Revocation{}, fmt.Errorf("%w: %q", ErrReleaseNotFound, req.targetID)
			}
			return Revocation{}, fmt.Errorf("%w: %q", ErrGrantNotFound, req.targetID)
		}
		return Revocation{}, err
	}
	return out, nil
}

func (s *Store) resolveRevokeUnique(ctx context.Context, actor TrustedActor, roles []string, req revokeRequest) (Revocation, error) {
	existing, found, err := queryRevocationByID(ctx, s.pool, req.revocationID)
	if err != nil {
		return Revocation{}, err
	}
	if found {
		if revocationMatches(existing, actor, roles, req) {
			return existing, nil
		}
		return Revocation{}, conflict("revocation %q already exists with different request fields", req.revocationID)
	}
	targetExisting, found, err := queryRevocationByTarget(ctx, s.pool, req.targetKind, req.targetID)
	if err != nil {
		return Revocation{}, err
	}
	if found {
		return Revocation{}, &AlreadyRevokedError{
			TargetKind: req.targetKind, TargetID: req.targetID,
			RevocationID: targetExisting.RevocationID,
		}
	}
	return Revocation{}, conflict("revocation %q collides with an existing identity", req.revocationID)
}

// lockReviewAppend serializes RecordReview transactions for one Release. The
// design's "SELECT ... FOR UPDATE on the Release row" would require UPDATE
// privilege, which the SELECT/INSERT-only app role deliberately does not have
// (PostgreSQL requires UPDATE privilege for row-locking clauses). A
// transaction-scoped advisory lock gives the same per-Release serialization
// without widening privileges; it is released on commit or rollback.
func lockReviewAppend(ctx context.Context, tx pgx.Tx, releaseID contracts.ReleaseID) error {
	const q = `SELECT pg_advisory_xact_lock(hashtextextended('capability.review:' || $1, 0))`
	if _, err := tx.Exec(ctx, q, string(releaseID)); err != nil {
		return fmt.Errorf("capability: lock review append: %w", err)
	}
	return nil
}

func lockRevocationTarget(ctx context.Context, tx pgx.Tx, kind RevocationTargetKind, targetID string) error {
	const q = `SELECT pg_advisory_xact_lock(hashtextextended('capability.revoke:' || $1 || ':' || $2, 0))`
	if _, err := tx.Exec(ctx, q, string(kind), targetID); err != nil {
		return fmt.Errorf("capability: lock revocation target: %w", err)
	}
	return nil
}

func requireRevocationTarget(ctx context.Context, tx pgx.Tx, kind RevocationTargetKind, targetID string) error {
	switch kind {
	case RevokeTargetRelease:
		_, found, err := queryRelease(ctx, tx, selectReleaseByIDSQL, targetID)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: %q", ErrReleaseNotFound, targetID)
		}
	case RevokeTargetGrant:
		_, found, err := queryGrant(ctx, tx, contracts.GrantID(targetID))
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: %q", ErrGrantNotFound, targetID)
		}
	default:
		return invalidInput("unknown revocation target kind %q", kind)
	}
	return nil
}

func verifySupersedes(ctx context.Context, tx pgx.Tx, releaseID contracts.ReleaseID, supersedes contracts.ReviewID) error {
	var actual string
	err := tx.QueryRow(ctx, selectReviewReleaseSQL, string(supersedes)).Scan(&actual)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %q does not exist", ErrSupersedesInvalid, supersedes)
	}
	if err != nil {
		return err
	}
	if contracts.ReleaseID(actual) != releaseID {
		return fmt.Errorf("%w: %q belongs to another release", ErrSupersedesInvalid, supersedes)
	}
	return nil
}

func insertReviewRow(ctx context.Context, tx pgx.Tx, rel Release, actor TrustedActor, roles []string, cmd RecordReviewCommand, now time.Time) (ReviewRecord, error) {
	validUntil := canonicalTimePtr(cmd.ValidUntil)
	rec, err := scanReview(tx.QueryRow(ctx, insertReviewSQL,
		string(cmd.ReviewID), string(cmd.ReleaseID), cmd.ReleaseDigest, cmd.ToolDigest,
		nullableString(cmd.AssetDigest), nullableString(cmd.AssetSnapshotRef),
		rel.Manifest.SourceKind, rel.Manifest.Owner,
		nullableString(cmd.SupplierRef), nullableString(cmd.TransportKind),
		nullableString(cmd.CredentialRef), actor.Subject, roles, string(cmd.Verdict),
		cmd.RuleVersion, cmd.EvidenceDigest, nullableString(cmd.Conditions),
		nullableTime(validUntil), nullableReviewID(cmd.SupersedesReviewID), now))
	if err != nil {
		return ReviewRecord{}, fmt.Errorf("capability: insert review: %w", err)
	}
	return rec, nil
}

func releaseMatches(existing Release, actor TrustedActor, roles []string, cmd RegisterReleaseCommand) bool {
	return existing.ReleaseID == cmd.ReleaseID && existing.Manifest == cmd.Manifest &&
		existing.RegisteredByActor == actor.Subject &&
		slices.Equal(existing.RegisteredByRoles, roles)
}

func reviewMatches(existing ReviewRecord, actor TrustedActor, roles []string, cmd RecordReviewCommand) bool {
	if existing.ReviewID != cmd.ReviewID || existing.ReleaseID != cmd.ReleaseID ||
		existing.ReleaseDigest != cmd.ReleaseDigest || existing.ToolDigest != cmd.ToolDigest ||
		existing.Verdict != cmd.Verdict || existing.RuleVersion != cmd.RuleVersion ||
		existing.EvidenceDigest != cmd.EvidenceDigest ||
		existing.ReviewerActor != actor.Subject || !slices.Equal(existing.ReviewerRoles, roles) {
		return false
	}
	if !equalStringPtr(existing.AssetDigest, cmd.AssetDigest) ||
		!equalStringPtr(existing.AssetSnapshotRef, cmd.AssetSnapshotRef) ||
		!equalStringPtr(existing.SupplierRef, cmd.SupplierRef) ||
		!equalStringPtr(existing.TransportKind, cmd.TransportKind) ||
		!equalStringPtr(existing.CredentialRef, cmd.CredentialRef) ||
		!equalStringPtr(existing.Conditions, cmd.Conditions) {
		return false
	}
	if !equalTimePtr(existing.ValidUntil, canonicalTimePtr(cmd.ValidUntil)) {
		return false
	}
	if cmd.SupersedesReviewID == nil || existing.SupersedesReviewID == nil {
		return cmd.SupersedesReviewID == nil && existing.SupersedesReviewID == nil
	}
	return *cmd.SupersedesReviewID == *existing.SupersedesReviewID
}

func grantMatches(existing Grant, actor TrustedActor, roles []string, cmd GrantCommand) bool {
	return existing.GrantID == cmd.GrantID && existing.SubjectKind == cmd.SubjectKind &&
		existing.Subject == cmd.Subject && existing.Scope == cmd.Scope &&
		existing.Ref == cmd.Ref && existing.SubKey == cmd.SubKey &&
		existing.GrantedByActor == actor.Subject &&
		slices.Equal(existing.GrantedByRoles, roles)
}

func revocationMatches(existing Revocation, actor TrustedActor, roles []string, req revokeRequest) bool {
	return existing.RevocationID == req.revocationID &&
		existing.TargetKind == req.targetKind && existing.TargetID == req.targetID &&
		existing.Actor == actor.Subject && existing.Reason == req.reason &&
		slices.Equal(existing.ActorRoles, roles)
}

func equalStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func equalTimePtr(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}
