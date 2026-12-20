// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Sentinel errors returned by the authority. Callers should match them with
// errors.Is (or errors.As for *AlreadyRevokedError). Infrastructure failures
// (connection, cancellation, unexpected SQL errors) are returned as wrapped
// errors that match none of these sentinels and must be treated as
// authority-unavailable.
var (
	// ErrInvalidInput marks malformed governance command input, or a target
	// role rejected by GrantAppRole provisioning. Invalid Authorize input is a
	// deterministic decision reason (capability_input_invalid), not this error.
	ErrInvalidInput = errors.New("capability: invalid input")
	// ErrConflict marks a reused stable ID with different request fields, or a
	// different ReleaseID colliding with a registered natural key.
	ErrConflict = errors.New("capability: conflicting request for an existing identity")
	// ErrAlreadyRevoked marks a revocation request for a target that already has
	// a revocation under a different stable revocation ID. The error value is
	// always an *AlreadyRevokedError carrying the existing revocation.
	ErrAlreadyRevoked = errors.New("capability: target already revoked")
	// ErrMissingRole marks a governance actor that lacks the command's role.
	ErrMissingRole = errors.New("capability: actor lacks required governance role")
	// ErrSelfReview marks a review whose reviewer is the release registrant.
	ErrSelfReview = errors.New("capability: reviewer must differ from release registrant")
	// ErrSelfGrant marks a grant whose grantor is also its beneficiary.
	ErrSelfGrant = errors.New("capability: grantor cannot be the grant beneficiary")
	// ErrIndependentApprovalRequired marks a skill grant attempted before an
	// independent approved review exists (or after the effective review expired).
	ErrIndependentApprovalRequired = errors.New("capability: independent approved review is required for a skill grant")
	// ErrGrantorNotIndependent marks a skill grant whose grantor is also the
	// release registrant or the approving reviewer.
	ErrGrantorNotIndependent = errors.New("capability: skill grantor must differ from the registrant and approving reviewer")
	// ErrReleaseNotFound marks a command that references an unknown release.
	ErrReleaseNotFound = errors.New("capability: release not found")
	// ErrGrantNotFound marks a revocation command that references an unknown grant.
	ErrGrantNotFound = errors.New("capability: grant not found")
	// ErrDigestMismatch marks a review or grant whose digests do not equal the
	// registered release's immutable digests.
	ErrDigestMismatch = errors.New("capability: digest does not match registered release")
	// ErrSupersedesInvalid marks supersedes_review_id that does not name an
	// earlier review of the same release.
	ErrSupersedesInvalid = errors.New("capability: supersedes_review_id must name a review of the same release")
	// ErrF4NotApplicable marks an attempt to populate an F4 review metadata field
	// for a builtin-source review. Builtin reviews store those columns as NULL.
	ErrF4NotApplicable = errors.New("capability: F4 review field is not applicable to builtin reviews")
	// ErrSchemaMissing marks a missing capability schema or migration ledger.
	ErrSchemaMissing = errors.New("capability: schema is missing or not migrated")
	// ErrSchemaVersionMismatch marks a schema whose ledger version is not the
	// version this binary expects.
	ErrSchemaVersionMismatch = errors.New("capability: schema version mismatch")
	// ErrAuditSinkRequired marks a skill governance write attempted without a
	// configured durable audit sink. No fact is written.
	ErrAuditSinkRequired = errors.New("capability: skill governance requires a durable audit sink")
	// ErrAuditDeliveryPending marks a skill governance command whose fact and
	// durable audit intent committed but whose immediate delivery failed. The
	// idempotent FlushSkillAudit call delivers the pending intent later.
	ErrAuditDeliveryPending = errors.New("capability: skill audit delivery pending")
)

// AlreadyRevokedError reports that a target already has a revocation row. It
// carries the existing revocation identity and still matches
// errors.Is(err, ErrAlreadyRevoked).
type AlreadyRevokedError struct {
	TargetKind   RevocationTargetKind
	TargetID     string
	RevocationID contracts.RevocationID
}

func (e *AlreadyRevokedError) Error() string {
	return fmt.Sprintf("capability: %s %q is already revoked by %q", e.TargetKind, e.TargetID, e.RevocationID)
}

// Unwrap makes errors.Is(err, ErrAlreadyRevoked) succeed.
func (e *AlreadyRevokedError) Unwrap() error { return ErrAlreadyRevoked }

func invalidInput(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, args...))
}

func conflict(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConflict, fmt.Sprintf(format, args...))
}

func schemaMismatch(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSchemaVersionMismatch, fmt.Sprintf(format, args...))
}
