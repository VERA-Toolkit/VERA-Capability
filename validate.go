// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func isBlank(s string) bool { return strings.TrimSpace(s) == "" }

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

// canonicalRoles gives role sets their canonical form. Roles are opaque
// strings, so they are not trimmed: blank entries are rejected, duplicates are
// removed and the set is sorted. Idempotency and DB rows use this ordering.
func canonicalRoles(roles []string) ([]string, error) {
	out := make([]string, 0, len(roles))
	seen := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if isBlank(role) {
			return nil, invalidInput("roles must not contain blank entries")
		}
		if _, ok := seen[role]; ok {
			continue
		}
		seen[role] = struct{}{}
		out = append(out, role)
	}
	sort.Strings(out)
	return out, nil
}

func validateActor(actor TrustedActor, requiredRole string) ([]string, error) {
	if isBlank(actor.Subject) {
		return nil, invalidInput("actor.subject is required")
	}
	roles, err := canonicalRoles(actor.Roles)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(roles, requiredRole) {
		return nil, fmt.Errorf("%w: %q requires %q", ErrMissingRole, actor.Subject, requiredRole)
	}
	return roles, nil
}

func validateCaller(caller contracts.TrustedCaller) error {
	if isBlank(caller.Subject) {
		return invalidInput("caller.subject is required")
	}
	if isBlank(caller.Scope) {
		return invalidInput("caller.scope is required")
	}
	if len(caller.Roles) == 0 {
		return invalidInput("caller.roles must not be empty")
	}
	for _, role := range caller.Roles {
		if isBlank(role) {
			return invalidInput("caller.roles must not contain blank entries")
		}
	}
	return nil
}

func validateCapabilityRef(ref contracts.CapabilityToolRef) error {
	if err := ref.Validate(); err != nil {
		return invalidInput("ref: %v", err)
	}
	fields := []struct {
		name  string
		value string
	}{
		{"ref.server_id", ref.ServerID},
		{"ref.version", ref.Version},
		{"ref.tool_name", ref.ToolName},
		{"ref.digest", ref.Digest},
	}
	for _, f := range fields {
		if isBlank(f.value) {
			return invalidInput("%s must not be blank", f.name)
		}
	}
	return nil
}

func validateReleaseCommand(cmd RegisterReleaseCommand) error {
	if isBlank(string(cmd.ReleaseID)) {
		return invalidInput("release_id is required")
	}
	m := cmd.Manifest
	if err := validateCapabilityRef(m.Ref); err != nil {
		return err
	}
	if m.CapabilityType != CapabilityTypeTool {
		return invalidInput("capability_type must be %q", CapabilityTypeTool)
	}
	if isBlank(m.CapabilityID) {
		return invalidInput("capability_id is required")
	}
	if m.CapabilityID != m.Ref.ToolName {
		return invalidInput("capability_id must equal ref.tool_name for single-tool releases")
	}
	if m.SourceKind != SourceKindBuiltin {
		return invalidInput("source_kind must be %q", SourceKindBuiltin)
	}
	if m.Skill != nil {
		return invalidInput("skill manifest must be nil for tool releases")
	}
	if isBlank(m.Owner) {
		return invalidInput("owner is required")
	}
	if isBlank(m.ReleaseDigest) {
		return invalidInput("release_digest is required")
	}
	if err := contracts.ValidateCapabilityAlias(m.DisplayAlias); err != nil {
		return invalidInput("display_alias: %v", err)
	}
	return nil
}

func validateReviewCommand(cmd RecordReviewCommand) error {
	if isBlank(string(cmd.ReviewID)) {
		return invalidInput("review_id is required")
	}
	if isBlank(string(cmd.ReleaseID)) {
		return invalidInput("release_id is required")
	}
	if isBlank(cmd.ReleaseDigest) {
		return invalidInput("release_digest is required")
	}
	if isBlank(cmd.ToolDigest) {
		return invalidInput("tool_digest is required")
	}
	switch cmd.Verdict {
	case VerdictApproved, VerdictRejected:
	default:
		return invalidInput("verdict must be %q or %q", VerdictApproved, VerdictRejected)
	}
	if isBlank(cmd.RuleVersion) {
		return invalidInput("rule_version is required")
	}
	if isBlank(cmd.EvidenceDigest) {
		return invalidInput("evidence_digest is required")
	}
	if cmd.SupersedesReviewID != nil {
		id := *cmd.SupersedesReviewID
		if isBlank(string(id)) {
			return invalidInput("supersedes_review_id must not be blank when present")
		}
		if id == cmd.ReviewID {
			return fmt.Errorf("%w: a review cannot supersede itself", ErrSupersedesInvalid)
		}
	}
	f4 := []struct {
		name  string
		value *string
	}{
		{"asset_digest", cmd.AssetDigest},
		{"asset_snapshot_ref", cmd.AssetSnapshotRef},
		{"supplier_ref", cmd.SupplierRef},
		{"transport_kind", cmd.TransportKind},
		{"credential_ref", cmd.CredentialRef},
		{"conditions", cmd.Conditions},
	}
	for _, field := range f4 {
		if field.value != nil {
			return fmt.Errorf("%w: %s must be NULL for a builtin review", ErrF4NotApplicable, field.name)
		}
	}
	return nil
}

func validateGrantCommand(cmd GrantCommand) error {
	if isBlank(string(cmd.GrantID)) {
		return invalidInput("grant_id is required")
	}
	switch cmd.SubjectKind {
	case SubjectActor, SubjectRole:
	default:
		return invalidInput("subject_kind must be %q or %q", SubjectActor, SubjectRole)
	}
	if isBlank(cmd.Subject) || hasWildcard(cmd.Subject) {
		return invalidInput("subject must be non-blank and must not contain '*' or '?'")
	}
	if isBlank(cmd.Scope) || hasWildcard(cmd.Scope) {
		return invalidInput("scope must be non-blank and must not contain '*' or '?'")
	}
	if err := validateCapabilityRef(cmd.Ref); err != nil {
		return err
	}
	if cmd.SubKey != ToolSubKey(cmd.Ref.ToolName) {
		return invalidInput("sub_key must equal %q", ToolSubKey(cmd.Ref.ToolName))
	}
	return nil
}

func validateRevocation(revocationID contracts.RevocationID, targetID, reason string) error {
	if isBlank(string(revocationID)) {
		return invalidInput("revocation_id is required")
	}
	if isBlank(targetID) {
		return invalidInput("revocation target_id is required")
	}
	if isBlank(reason) {
		return invalidInput("revocation reason must contain a non-whitespace character")
	}
	if len(reason) > MaxRevocationReasonBytes {
		return invalidInput("revocation reason must be at most %d bytes", MaxRevocationReasonBytes)
	}
	return nil
}

func checkNotSelfGrant(actorName string, roles []string, cmd GrantCommand) error {
	switch cmd.SubjectKind {
	case SubjectActor:
		if actorName == cmd.Subject {
			return fmt.Errorf("%w: actor %q cannot grant to itself", ErrSelfGrant, actorName)
		}
	case SubjectRole:
		if slices.Contains(roles, cmd.Subject) {
			return fmt.Errorf("%w: grantor roles include the beneficiary role %q", ErrSelfGrant, cmd.Subject)
		}
	}
	return nil
}

// canonicalTime is the single precision rule used for authority-generated
// timestamps and valid_until: UTC, truncated to PostgreSQL's microsecond
// resolution. This keeps in-memory receipts identical to rows read back.
func canonicalTime(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func canonicalTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := canonicalTime(*t)
	return &c
}
