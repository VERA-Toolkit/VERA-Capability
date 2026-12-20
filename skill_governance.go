// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) registerSkillRelease(ctx context.Context, actor TrustedActor, cmd RegisterReleaseCommand) (Release, error) {
	if err := s.requireAuditSink(); err != nil {
		return Release{}, err
	}
	roles, err := validateActor(actor, RoleRegistrar)
	if err != nil {
		return Release{}, s.skillDenyErr(ctx, "skill_release_denied", "release", string(cmd.ReleaseID),
			cmd.Manifest.CapabilityID, cmd.Manifest.Ref.Version, cmd.Manifest.ReleaseDigest, actor.Subject, err)
	}
	if err := validateSkillReleaseCommand(cmd); err != nil {
		return Release{}, s.skillDenyErr(ctx, "skill_release_denied", "release", string(cmd.ReleaseID),
			cmd.Manifest.CapabilityID, cmd.Manifest.Ref.Version, cmd.Manifest.ReleaseDigest, actor.Subject, err)
	}
	manifest, err := json.Marshal(cmd.Manifest.Skill)
	if err != nil {
		return Release{}, s.skillDenyErr(ctx, "skill_release_denied", "release", string(cmd.ReleaseID),
			cmd.Manifest.CapabilityID, cmd.Manifest.Ref.Version, cmd.Manifest.ReleaseDigest, actor.Subject, err)
	}
	now := s.now()
	var out Release
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = persistSkillRelease(ctx, tx, actor, roles, cmd, manifest, now)
		return txErr
	})
	if err != nil {
		return Release{}, s.skillDenyErr(ctx, "skill_release_denied", "release", string(cmd.ReleaseID),
			cmd.Manifest.CapabilityID, cmd.Manifest.Ref.Version, cmd.Manifest.ReleaseDigest, actor.Subject, err)
	}
	if err := s.flushGovernanceAudit(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func persistSkillRelease(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd RegisterReleaseCommand, manifest []byte, now time.Time) (Release, error) {
	existing, found, err := querySkillRelease(ctx, tx, selectSkillReleaseByIDSQL, string(cmd.ReleaseID))
	if err != nil {
		return Release{}, err
	}
	if found {
		if !skillReleaseMatches(existing, actor, roles, cmd) {
			return Release{}, conflict("skill release %q already exists with different request fields", cmd.ReleaseID)
		}
		return existing, ensureSkillOutbox(ctx, tx, skillReleaseAudit(existing, actor.Subject, now))
	}
	m := cmd.Manifest
	skill := m.Skill
	inserted, err := scanSkillRelease(tx.QueryRow(ctx, skillInsertSQL,
		string(cmd.ReleaseID), m.CapabilityID, m.Ref.Version, m.Ref.ServerID, m.Ref.Digest,
		m.Owner, skill.Supplier, skill.SourceURI, m.SourceKind, skill.Scan.RuleVersion,
		skill.Scan.Verdict, skill.Scan.EvidenceDigest, string(manifest),
		nullableAlias(m.DisplayAlias), actor.Subject, roles, now))
	if err != nil {
		if isUniqueViolation(err) {
			return Release{}, conflict("skill release %q collides with an existing identity", cmd.ReleaseID)
		}
		return Release{}, fmt.Errorf("capability: insert skill release: %w", err)
	}
	if err := ensureSkillOutbox(ctx, tx, skillReleaseAudit(inserted, actor.Subject, now)); err != nil {
		return Release{}, err
	}
	return inserted, nil
}

func skillReleaseAudit(rel Release, actor string, now time.Time) contracts.AuditEvent {
	return governanceAuditIntent(now, contracts.AuditEvent{
		Event: "skill_release_registered", Outcome: "recorded", Reason: "registered",
		TargetKind: "release", TargetID: string(rel.ReleaseID),
		SkillID: rel.Manifest.CapabilityID, Version: rel.Manifest.Ref.Version,
		Digest: rel.Manifest.ReleaseDigest, Actor: actor,
	})
}

func skillReleaseMatches(existing Release, actor TrustedActor, roles []string, cmd RegisterReleaseCommand) bool {
	want := cmd.Manifest
	got := existing.Manifest
	if existing.ReleaseID != cmd.ReleaseID || got.Ref != want.Ref ||
		got.ReleaseDigest != want.ReleaseDigest || got.CapabilityType != want.CapabilityType ||
		got.CapabilityID != want.CapabilityID || got.SourceKind != want.SourceKind ||
		got.Owner != want.Owner || got.DisplayAlias != want.DisplayAlias ||
		existing.RegisteredByActor != actor.Subject || !slices.Equal(existing.RegisteredByRoles, roles) {
		return false
	}
	return skillManifestsEqual(got.Skill, want.Skill)
}

func skillManifestsEqual(a, b *contracts.SkillManifest) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.SkillID == b.SkillID && a.Version == b.Version && a.Owner == b.Owner &&
		a.Supplier == b.Supplier && a.SourceURI == b.SourceURI && a.Entry == b.Entry &&
		slices.Equal(a.Files, b.Files) &&
		(a.Scan == nil && b.Scan == nil ||
			a.Scan != nil && b.Scan != nil && *a.Scan == *b.Scan)
}

func (s *Store) recordSkillReview(ctx context.Context, actor TrustedActor, cmd RecordReviewCommand) (ReviewRecord, error) {
	if err := s.requireAuditSink(); err != nil {
		return ReviewRecord{}, err
	}
	roles, err := validateActor(actor, RoleReviewer)
	if err != nil {
		return ReviewRecord{}, s.skillDenyErr(ctx, "skill_review_denied", "review", string(cmd.ReviewID),
			"", "", cmd.ReleaseDigest, actor.Subject, err)
	}
	if isBlank(string(cmd.ReviewID)) || isBlank(string(cmd.ReleaseID)) {
		return ReviewRecord{}, s.skillDenyErr(ctx, "skill_review_denied", "review", string(cmd.ReviewID),
			"", "", cmd.ReleaseDigest, actor.Subject, invalidInput("review_id and release_id are required"))
	}
	now := s.now()
	var out ReviewRecord
	skillID := ""
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		out, skillID, txErr = persistSkillReview(ctx, tx, actor, roles, cmd, now)
		return txErr
	})
	if err != nil {
		return ReviewRecord{}, s.skillDenyErr(ctx, "skill_review_denied", "review", string(cmd.ReviewID),
			"", "", cmd.ReleaseDigest, actor.Subject, err)
	}
	if err := s.flushGovernanceAudit(ctx); err != nil {
		return out, err
	}
	_ = skillID
	return out, nil
}

func persistSkillReview(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd RecordReviewCommand, now time.Time) (ReviewRecord, string, error) {
	if err := lockReviewAppend(ctx, tx, cmd.ReleaseID); err != nil {
		return ReviewRecord{}, "", err
	}
	existing, found, err := querySkillReview(ctx, tx, cmd.ReviewID)
	if err != nil {
		return ReviewRecord{}, "", err
	}
	if found {
		if !skillReviewMatches(existing, actor, roles, cmd) {
			return ReviewRecord{}, "", conflict("skill review %q already exists with different request fields", cmd.ReviewID)
		}
		event := skillReviewAudit(existing, "", actor.Subject, now)
		return existing, "", ensureSkillOutbox(ctx, tx, event)
	}
	rel, found, err := querySkillRelease(ctx, tx, selectSkillReleaseByIDSQL, string(cmd.ReleaseID))
	if err != nil {
		return ReviewRecord{}, "", err
	}
	if !found {
		return ReviewRecord{}, "", fmt.Errorf("%w: %q", ErrReleaseNotFound, cmd.ReleaseID)
	}
	if err := validateSkillReviewCommand(cmd, rel); err != nil {
		return ReviewRecord{}, "", err
	}
	if actor.Subject == rel.RegisteredByActor {
		return ReviewRecord{}, "", fmt.Errorf("%w: %q registered release %q", ErrSelfReview, actor.Subject, cmd.ReleaseID)
	}
	if cmd.SupersedesReviewID != nil {
		if err := verifySkillSupersedes(ctx, tx, cmd.ReleaseID, *cmd.SupersedesReviewID); err != nil {
			return ReviewRecord{}, "", err
		}
	}
	inserted, err := scanReview(tx.QueryRow(ctx, insertSkillReviewSQL,
		string(cmd.ReviewID), string(cmd.ReleaseID), cmd.ReleaseDigest, cmd.ToolDigest,
		nullableString(cmd.AssetDigest), nullableString(cmd.AssetSnapshotRef),
		SourceKindLocal, rel.Manifest.Owner, nullableString(cmd.SupplierRef),
		nullableString(cmd.TransportKind), nullableString(cmd.CredentialRef),
		actor.Subject, roles, string(cmd.Verdict), cmd.RuleVersion, cmd.EvidenceDigest,
		nullableString(cmd.Conditions), nullableTime(canonicalTimePtr(cmd.ValidUntil)),
		nullableReviewID(cmd.SupersedesReviewID), now))
	if err != nil {
		if isUniqueViolation(err) {
			return ReviewRecord{}, "", conflict("skill review %q collides with an existing identity", cmd.ReviewID)
		}
		return ReviewRecord{}, "", fmt.Errorf("capability: insert skill review: %w", err)
	}
	event := skillReviewAudit(inserted, rel.Manifest.CapabilityID, actor.Subject, now)
	if err := ensureSkillOutbox(ctx, tx, event); err != nil {
		return ReviewRecord{}, "", err
	}
	return inserted, rel.Manifest.CapabilityID, nil
}

func skillReviewAudit(rec ReviewRecord, skillID, actor string, now time.Time) contracts.AuditEvent {
	return governanceAuditIntent(now, contracts.AuditEvent{
		Event: "skill_review_recorded", Outcome: "recorded", Reason: string(rec.Verdict),
		TargetKind: "review", TargetID: string(rec.ReviewID),
		SkillID: skillID, Digest: rec.ReleaseDigest, Actor: actor,
	})
}

func verifySkillSupersedes(ctx context.Context, tx pgx.Tx, releaseID contracts.ReleaseID, supersedes contracts.ReviewID) error {
	existing, found, err := querySkillReview(ctx, tx, supersedes)
	if err != nil {
		return err
	}
	if !found || existing.ReleaseID != releaseID {
		return fmt.Errorf("%w: %q does not name an earlier review of release %q", ErrSupersedesInvalid, supersedes, releaseID)
	}
	return nil
}

func (s *Store) grantSkill(ctx context.Context, actor TrustedActor, cmd GrantCommand) (Grant, error) {
	if err := s.requireAuditSink(); err != nil {
		return Grant{}, err
	}
	roles, err := validateActor(actor, RoleGrantor)
	if err != nil {
		return Grant{}, s.skillDenyErr(ctx, "skill_grant_denied", "grant", string(cmd.GrantID),
			cmd.Ref.ToolName, cmd.Ref.Version, cmd.Ref.Digest, actor.Subject, err)
	}
	now := s.now()
	var out Grant
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = persistSkillGrant(ctx, tx, actor, roles, cmd, now)
		return txErr
	})
	if err != nil {
		denied := &grantDeniedError{err: err, actor: actor, cmd: cmd}
		auditErr := s.emitSkillDenied(ctx, "skill_grant_denied", "grant", string(cmd.GrantID),
			cmd.Ref.ToolName, cmd.Ref.Version, cmd.Ref.Digest, cmd.Scope, actor.Subject, err)
		if auditErr != nil {
			return Grant{}, errors.Join(denied, auditErr)
		}
		return Grant{}, denied
	}
	if err := s.flushGovernanceAudit(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func persistSkillGrant(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd GrantCommand, now time.Time) (Grant, error) {
	existing, found, err := querySkillGrant(ctx, tx, cmd.GrantID)
	if err != nil {
		return Grant{}, err
	}
	if found {
		if !grantMatches(existing, actor, roles, cmd) {
			return Grant{}, conflict("skill grant %q already exists with different request fields", cmd.GrantID)
		}
		return existing, ensureSkillOutbox(ctx, tx, skillGrantAudit(existing, actor.Subject, now))
	}
	rel, found, err := querySkillRelease(ctx, tx, selectSkillReleaseByNaturalKeySQL,
		cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName)
	if err != nil {
		return Grant{}, err
	}
	if !found || rel.Manifest.Ref.Digest != cmd.Ref.Digest {
		return Grant{}, fmt.Errorf("%w: (%q, %q, %q)", ErrReleaseNotFound,
			cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName)
	}
	if err := validateSkillGrantCommand(cmd, rel); err != nil {
		return Grant{}, err
	}
	if err := checkNotSelfGrant(actor.Subject, roles, cmd); err != nil {
		return Grant{}, err
	}
	if err := checkSkillGrantApproval(ctx, tx, rel, actor, now); err != nil {
		return Grant{}, err
	}
	inserted, err := scanGrant(tx.QueryRow(ctx, insertSkillGrantSQL,
		string(cmd.GrantID), string(cmd.SubjectKind), cmd.Subject, cmd.Scope,
		cmd.Ref.ServerID, cmd.Ref.Version, cmd.Ref.ToolName, cmd.Ref.Digest, cmd.SubKey,
		actor.Subject, roles, now))
	if err != nil {
		if isUniqueViolation(err) {
			return Grant{}, conflict("skill grant %q collides with an existing identity", cmd.GrantID)
		}
		return Grant{}, fmt.Errorf("capability: insert skill grant: %w", err)
	}
	if err := ensureSkillOutbox(ctx, tx, skillGrantAudit(inserted, actor.Subject, now)); err != nil {
		return Grant{}, err
	}
	return inserted, nil
}

func skillGrantAudit(g Grant, actor string, now time.Time) contracts.AuditEvent {
	return governanceAuditIntent(now, contracts.AuditEvent{
		Event: "skill_grant_recorded", Outcome: "recorded", Reason: "granted",
		TargetKind: "grant", TargetID: string(g.GrantID), SkillID: g.Ref.ToolName,
		Version: g.Ref.Version, Digest: g.Ref.Digest, Scope: g.Scope, Actor: actor,
	})
}

func checkSkillGrantApproval(ctx context.Context, tx pgx.Tx, rel Release, actor TrustedActor, now time.Time) error {
	review, found, err := queryLatestSkillReview(ctx, tx, rel.ReleaseID)
	if err != nil {
		return err
	}
	if !found || review.Verdict != VerdictApproved ||
		(review.ValidUntil != nil && !now.Before(*review.ValidUntil)) {
		return fmt.Errorf("%w: release %q", ErrIndependentApprovalRequired, rel.ReleaseID)
	}
	if review.ReviewerActor == rel.RegisteredByActor {
		return fmt.Errorf("%w: malformed effective review", ErrIndependentApprovalRequired)
	}
	if actor.Subject == rel.RegisteredByActor || actor.Subject == review.ReviewerActor {
		return fmt.Errorf("%w: %q", ErrGrantorNotIndependent, actor.Subject)
	}
	return nil
}

type grantDeniedError struct {
	err   error
	actor TrustedActor
	cmd   GrantCommand
}

func (e *grantDeniedError) Error() string { return e.err.Error() }
func (e *grantDeniedError) Unwrap() error { return e.err }

func ruleReason(err error) string {
	switch {
	case errors.Is(err, ErrIndependentApprovalRequired):
		return "independent_approval_required"
	case errors.Is(err, ErrGrantorNotIndependent):
		return "grantor_not_independent"
	case errors.Is(err, ErrSelfGrant):
		return "self_grant"
	case errors.Is(err, ErrMissingRole):
		return "missing_role"
	case errors.Is(err, ErrDigestMismatch):
		return "digest_mismatch"
	case errors.Is(err, ErrReleaseNotFound):
		return "release_not_found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	default:
		return "invalid_or_rejected"
	}
}

func (s *Store) emitSkillDenied(ctx context.Context, event, targetKind, targetID, skillID, version, digest, scope, actor string, cause error) error {
	return s.emitGovernanceAudit(ctx, denialAuditEvent(contracts.AuditEvent{
		Event: event, Outcome: "denied", Reason: ruleReason(cause),
		TargetKind: targetKind, TargetID: targetID, SkillID: skillID,
		Version: version, Digest: digest, Scope: scope, Actor: actor,
	}))
}

// skillDenyErr emits the denial audit and joins any audit failure with the
// governance refusal so a denial audit error is never swallowed.
func (s *Store) skillDenyErr(ctx context.Context, event, targetKind, targetID, skillID, version, digest, actor string, cause error) error {
	auditErr := s.emitSkillDenied(ctx, event, targetKind, targetID, skillID, version, digest, "", actor, cause)
	if auditErr != nil {
		return errors.Join(cause, auditErr)
	}
	return cause
}

func (s *Store) flushGovernanceAudit(ctx context.Context) error {
	if err := s.FlushSkillAudit(ctx); err != nil {
		return fmt.Errorf("capability: skill audit delivery: %w", err)
	}
	return nil
}

func (s *Store) revokeSkillRelease(ctx context.Context, actor TrustedActor, cmd RevokeReleaseCommand) (Revocation, error) {
	if err := s.requireAuditSink(); err != nil {
		return Revocation{}, err
	}
	roles, err := validateActor(actor, RoleRevoker)
	if err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_release_revocation_denied", "release", string(cmd.ReleaseID),
			"", "", "", actor.Subject, err)
	}
	if err := validateRevocation(cmd.RevocationID, string(cmd.ReleaseID), cmd.Reason); err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_release_revocation_denied", "release", string(cmd.ReleaseID),
			"", "", "", actor.Subject, err)
	}
	now := s.now()
	var out Revocation
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = persistSkillReleaseRevocation(ctx, tx, actor, roles, cmd, now)
		return txErr
	})
	if err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_release_revocation_denied", "release", string(cmd.ReleaseID),
			"", "", "", actor.Subject, err)
	}
	if err := s.flushGovernanceAudit(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func persistSkillReleaseRevocation(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd RevokeReleaseCommand, now time.Time) (Revocation, error) {
	if err := lockRevocationTarget(ctx, tx, RevokeTargetRelease, string(cmd.ReleaseID)); err != nil {
		return Revocation{}, err
	}
	existing, found, err := querySkillRevocationByID(ctx, tx, cmd.RevocationID)
	if err != nil {
		return Revocation{}, err
	}
	if found {
		if !skillRevocationMatches(existing, RevokeTargetRelease, string(cmd.ReleaseID), actor, roles, cmd.Reason) {
			return Revocation{}, conflict("skill revocation %q already exists with different request fields", cmd.RevocationID)
		}
		return existing, ensureSkillOutbox(ctx, tx, skillRevocationAudit(existing, actor.Subject, now))
	}
	rel, relFound, err := querySkillRelease(ctx, tx, selectSkillReleaseByIDSQL, cmd.ReleaseID)
	if err != nil {
		return Revocation{}, err
	}
	if !relFound {
		return Revocation{}, fmt.Errorf("%w: %q", ErrReleaseNotFound, cmd.ReleaseID)
	}
	if target, found, err := querySkillRevocationByTarget(ctx, tx, RevokeTargetRelease, string(cmd.ReleaseID)); err != nil {
		return Revocation{}, err
	} else if found {
		return Revocation{}, &AlreadyRevokedError{TargetKind: RevokeTargetRelease, TargetID: string(cmd.ReleaseID), RevocationID: target.RevocationID}
	}
	inserted, err := scanRevocation(tx.QueryRow(ctx, insertSkillRevocationSQL,
		string(cmd.RevocationID), string(RevokeTargetRelease), string(cmd.ReleaseID),
		actor.Subject, roles, cmd.Reason, now))
	if err != nil {
		if isUniqueViolation(err) {
			return Revocation{}, conflict("skill revocation %q collides with an existing identity", cmd.RevocationID)
		}
		return Revocation{}, fmt.Errorf("capability: insert skill release revocation: %w", err)
	}
	event := governanceAuditIntent(now, contracts.AuditEvent{
		Event: "skill_release_revoked", Outcome: "revoked", Reason: "revoked",
		TargetKind: "release", TargetID: string(cmd.ReleaseID),
		SkillID: rel.Manifest.CapabilityID, Version: rel.Manifest.Ref.Version,
		Digest: rel.Manifest.ReleaseDigest, Actor: actor.Subject,
	})
	if err := ensureSkillOutbox(ctx, tx, event); err != nil {
		return Revocation{}, err
	}
	return inserted, nil
}

func skillRevocationMatches(existing Revocation, kind RevocationTargetKind, targetID string, actor TrustedActor, roles []string, reason string) bool {
	return existing.TargetKind == kind && existing.TargetID == targetID &&
		existing.Actor == actor.Subject && existing.Reason == reason &&
		equalStringSlices(existing.ActorRoles, roles)
}

func skillRevocationAudit(rv Revocation, actor string, now time.Time) contracts.AuditEvent {
	eventName := "skill_release_revoked"
	if rv.TargetKind == RevokeTargetGrant {
		eventName = "skill_grant_revoked"
	}
	return governanceAuditIntent(now, contracts.AuditEvent{
		Event: eventName, Outcome: "revoked", Reason: "revoked",
		TargetKind: string(rv.TargetKind), TargetID: rv.TargetID, Actor: actor,
	})
}

func (s *Store) revokeSkillGrant(ctx context.Context, actor TrustedActor, cmd RevokeGrantCommand) (Revocation, error) {
	if err := s.requireAuditSink(); err != nil {
		return Revocation{}, err
	}
	roles, err := validateActor(actor, RoleRevoker)
	if err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_grant_revocation_denied", "grant", string(cmd.GrantID),
			"", "", "", actor.Subject, err)
	}
	if err := validateRevocation(cmd.RevocationID, string(cmd.GrantID), cmd.Reason); err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_grant_revocation_denied", "grant", string(cmd.GrantID),
			"", "", "", actor.Subject, err)
	}
	now := s.now()
	var out Revocation
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = persistSkillGrantRevocation(ctx, tx, actor, roles, cmd, now)
		return txErr
	})
	if err != nil {
		return Revocation{}, s.skillDenyErr(ctx, "skill_grant_revocation_denied", "grant", string(cmd.GrantID),
			"", "", "", actor.Subject, err)
	}
	if err := s.flushGovernanceAudit(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func persistSkillGrantRevocation(ctx context.Context, tx pgx.Tx, actor TrustedActor, roles []string, cmd RevokeGrantCommand, now time.Time) (Revocation, error) {
	if err := lockRevocationTarget(ctx, tx, RevokeTargetGrant, string(cmd.GrantID)); err != nil {
		return Revocation{}, err
	}
	existing, found, err := querySkillRevocationByID(ctx, tx, cmd.RevocationID)
	if err != nil {
		return Revocation{}, err
	}
	if found {
		if !skillRevocationMatches(existing, RevokeTargetGrant, string(cmd.GrantID), actor, roles, cmd.Reason) {
			return Revocation{}, conflict("skill revocation %q already exists with different request fields", cmd.RevocationID)
		}
		return existing, ensureSkillOutbox(ctx, tx, skillRevocationAudit(existing, actor.Subject, now))
	}
	grant, grantFound, err := querySkillGrant(ctx, tx, cmd.GrantID)
	if err != nil {
		return Revocation{}, err
	}
	if !grantFound {
		return Revocation{}, fmt.Errorf("%w: %q", ErrGrantNotFound, cmd.GrantID)
	}
	if target, found, err := querySkillRevocationByTarget(ctx, tx, RevokeTargetGrant, string(cmd.GrantID)); err != nil {
		return Revocation{}, err
	} else if found {
		return Revocation{}, &AlreadyRevokedError{TargetKind: RevokeTargetGrant, TargetID: string(cmd.GrantID), RevocationID: target.RevocationID}
	}
	inserted, err := scanRevocation(tx.QueryRow(ctx, insertSkillRevocationSQL,
		string(cmd.RevocationID), string(RevokeTargetGrant), string(cmd.GrantID),
		actor.Subject, roles, cmd.Reason, now))
	if err != nil {
		if isUniqueViolation(err) {
			return Revocation{}, conflict("skill revocation %q collides with an existing identity", cmd.RevocationID)
		}
		return Revocation{}, fmt.Errorf("capability: insert skill grant revocation: %w", err)
	}
	event := governanceAuditIntent(now, contracts.AuditEvent{
		Event: "skill_grant_revoked", Outcome: "revoked", Reason: "revoked",
		TargetKind: "grant", TargetID: string(cmd.GrantID),
		SkillID: grant.Ref.ToolName, Version: grant.Ref.Version,
		Digest: grant.Ref.Digest, Scope: grant.Scope, Actor: actor.Subject,
	})
	if err := ensureSkillOutbox(ctx, tx, event); err != nil {
		return Revocation{}, err
	}
	return inserted, nil
}
