// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// First-slice governance role names. agent-runtime is intentionally not a
// governance role: it is only a Grant subject/role, never a write permission.
const (
	RoleRegistrar = "capability-registrar"
	RoleReviewer  = "capability-reviewer"
	RoleGrantor   = "capability-grantor"
	RoleRevoker   = "capability-revoker"
)

// First-slice closed values and binding rules.
const (
	// CapabilityTypeTool is the builtin tool capability type.
	CapabilityTypeTool = "tool"
	// CapabilityTypeSkill is the SL2-b skill release capability type.
	CapabilityTypeSkill = "skill"
	// SourceKindBuiltin is the only source_kind accepted for builtin tools.
	SourceKindBuiltin = "builtin"
	// SourceKindLocal is the controlled local-asset source_kind accepted for
	// skill releases in the SL2-b first slice.
	SourceKindLocal = "local"
	// SubKeyPrefix is prepended to a tool name to form the exact sub_key
	// ("tool:<tool_name>"). The DB CHECK grants_sub_key_exact pins the same rule.
	SubKeyPrefix = "tool:"
	// MaxRevocationReasonBytes bounds Revocation.Reason. A reason must also
	// contain at least one non-whitespace character.
	MaxRevocationReasonBytes = 1024
	// MaxSkillSubjectBytes and MaxSkillScopeBytes bound skill grant subjects
	// and scopes (byte length, non-blank and wildcard-free). The DB CHECK
	// constraints pin the same bounds for skill_grants.
	MaxSkillSubjectBytes = 255
	MaxSkillScopeBytes   = 1024
)

// TrustedActor aliases the CA-1 contracts type. The module must not declare a
// second TrustedActor shape; composition roots pass the host-authenticated
// governance actor here, never model or HTTP request input.
type TrustedActor = contracts.TrustedActor

// ToolSubKey returns the exact first-slice sub_key for a tool name.
func ToolSubKey(toolName string) string { return SubKeyPrefix + toolName }

// SkillSubKey returns the version-level sub_key of a skill release. The tool
// contract keeps ToolSubKey unchanged; skill authorization/lookup uses
// AuthorizeSkill with this empty sub_key.
func SkillSubKey() string { return "" }

// Authority is the full capability authority surface. Runtime code must be
// given only contracts.CapabilityAuthorizer; the governance methods are for
// composition roots, maintenance entry points and tests.
type Authority interface {
	contracts.CapabilityAuthorizer
	RegisterRelease(ctx context.Context, actor TrustedActor, cmd RegisterReleaseCommand) (Release, error)
	RecordReview(ctx context.Context, actor TrustedActor, cmd RecordReviewCommand) (ReviewRecord, error)
	Grant(ctx context.Context, actor TrustedActor, cmd GrantCommand) (Grant, error)
	RevokeRelease(ctx context.Context, actor TrustedActor, cmd RevokeReleaseCommand) (Revocation, error)
	RevokeGrant(ctx context.Context, actor TrustedActor, cmd RevokeGrantCommand) (Revocation, error)
}

// ReleaseManifest is the immutable manifest of one single-tool builtin Release.
// Ref carries server_id, opaque version, tool_name and the opaque tool digest
// (stored as capability.releases.tool_digest). DisplayAlias is presentation
// only and never part of an authorization key.
type ReleaseManifest struct {
	Ref            contracts.CapabilityToolRef `json:"ref"`
	ReleaseDigest  string                      `json:"release_digest"`
	CapabilityType string                      `json:"capability_type"`
	CapabilityID   string                      `json:"capability_id"`
	SourceKind     string                      `json:"source_kind"`
	Owner          string                      `json:"owner"`
	DisplayAlias   string                      `json:"display_alias,omitempty"`
	// Skill is the immutable content/provenance/scan manifest of a type=skill
	// release. The legacy tool releases table never stores it; Skill facts live
	// in the additive capability.skill_releases table.
	Skill *contracts.SkillManifest `json:"skill,omitempty"`
}

// RegisterReleaseCommand appends one Release. ReleaseID is the caller-owned
// stable identifier and the first field by design.
type RegisterReleaseCommand struct {
	ReleaseID contracts.ReleaseID `json:"release_id"`
	Manifest  ReleaseManifest     `json:"manifest"`
}

// Release is one stored capability.releases row.
type Release struct {
	ReleaseID         contracts.ReleaseID `json:"release_id"`
	Manifest          ReleaseManifest     `json:"manifest"`
	RegisteredByActor string              `json:"registered_by_actor"`
	RegisteredByRoles []string            `json:"registered_by_roles"`
	RegisteredAt      time.Time           `json:"registered_at"`
}

// ReviewVerdict is the closed verdict vocabulary of a ReviewRecord.
type ReviewVerdict string

const (
	// VerdictApproved approves the exact release digests of the review.
	VerdictApproved ReviewVerdict = "approved"
	// VerdictRejected rejects the exact release digests of the review.
	VerdictRejected ReviewVerdict = "rejected"
)

// RecordReviewCommand appends one ReviewRecord bound to a Release and its
// digests. The F4 metadata pointers must be nil for builtin reviews (stored as
// SQL NULL, never fabricated); they are carried now so future sources can use
// the same columns without a shape change. ValidUntil is an optional half-open
// upper bound: the review is expired once ObservedAt >= ValidUntil.
type RecordReviewCommand struct {
	ReviewID           contracts.ReviewID  `json:"review_id"`
	ReleaseID          contracts.ReleaseID `json:"release_id"`
	ReleaseDigest      string              `json:"release_digest"`
	ToolDigest         string              `json:"tool_digest"`
	Verdict            ReviewVerdict       `json:"verdict"`
	RuleVersion        string              `json:"rule_version"`
	EvidenceDigest     string              `json:"evidence_digest"`
	AssetDigest        *string             `json:"asset_digest,omitempty"`
	AssetSnapshotRef   *string             `json:"asset_snapshot_ref,omitempty"`
	SupplierRef        *string             `json:"supplier_ref,omitempty"`
	TransportKind      *string             `json:"transport_kind,omitempty"`
	CredentialRef      *string             `json:"credential_ref,omitempty"`
	Conditions         *string             `json:"conditions,omitempty"`
	ValidUntil         *time.Time          `json:"valid_until,omitempty"`
	SupersedesReviewID *contracts.ReviewID `json:"supersedes_review_id,omitempty"`
}

// ReviewRecord is one stored capability.reviews row. ReviewSeq and ReviewedAt
// are authority-generated and never part of an idempotency request comparison.
type ReviewRecord struct {
	ReviewSeq          int64               `json:"review_seq"`
	ReviewID           contracts.ReviewID  `json:"review_id"`
	ReleaseID          contracts.ReleaseID `json:"release_id"`
	ReleaseDigest      string              `json:"release_digest"`
	ToolDigest         string              `json:"tool_digest"`
	AssetDigest        *string             `json:"asset_digest,omitempty"`
	AssetSnapshotRef   *string             `json:"asset_snapshot_ref,omitempty"`
	SourceKind         string              `json:"source_kind"`
	Owner              string              `json:"owner"`
	SupplierRef        *string             `json:"supplier_ref,omitempty"`
	TransportKind      *string             `json:"transport_kind,omitempty"`
	CredentialRef      *string             `json:"credential_ref,omitempty"`
	ReviewerActor      string              `json:"reviewer_actor"`
	ReviewerRoles      []string            `json:"reviewer_roles"`
	Verdict            ReviewVerdict       `json:"verdict"`
	RuleVersion        string              `json:"rule_version"`
	EvidenceDigest     string              `json:"evidence_digest"`
	Conditions         *string             `json:"conditions,omitempty"`
	ValidUntil         *time.Time          `json:"valid_until,omitempty"`
	SupersedesReviewID *contracts.ReviewID `json:"supersedes_review_id,omitempty"`
	ReviewedAt         time.Time           `json:"reviewed_at"`
}

// SubjectKind says whether a Grant's subject is a single actor or a role.
type SubjectKind string

const (
	// SubjectActor grants directly to the actor named by Subject.
	SubjectActor SubjectKind = "actor"
	// SubjectRole grants to every caller whose Roles contain Subject.
	SubjectRole SubjectKind = "role"
)

// GrantCommand appends one exact Grant for the Release referenced by Ref and
// SubKey. Subject, Scope, Ref and SubKey are matched exactly; wildcards are
// rejected at input validation and there is no version range.
type GrantCommand struct {
	GrantID     contracts.GrantID           `json:"grant_id"`
	SubjectKind SubjectKind                 `json:"subject_kind"`
	Subject     string                      `json:"subject"`
	Scope       string                      `json:"scope"`
	Ref         contracts.CapabilityToolRef `json:"ref"`
	SubKey      string                      `json:"sub_key"`
}

// Grant is one stored capability.grants row.
type Grant struct {
	GrantID        contracts.GrantID           `json:"grant_id"`
	SubjectKind    SubjectKind                 `json:"subject_kind"`
	Subject        string                      `json:"subject"`
	Scope          string                      `json:"scope"`
	Ref            contracts.CapabilityToolRef `json:"ref"`
	SubKey         string                      `json:"sub_key"`
	GrantedByActor string                      `json:"granted_by_actor"`
	GrantedByRoles []string                    `json:"granted_by_roles"`
	GrantedAt      time.Time                   `json:"granted_at"`
}

// RevocationTargetKind is the closed target kind of a Revocation.
type RevocationTargetKind string

const (
	// RevokeTargetRelease soft-revokes a Release and every Grant under it.
	RevokeTargetRelease RevocationTargetKind = "release"
	// RevokeTargetGrant soft-revokes one Grant row only.
	RevokeTargetGrant RevocationTargetKind = "grant"
)

// RevokeReleaseCommand appends one revocation of a Release.
type RevokeReleaseCommand struct {
	RevocationID contracts.RevocationID `json:"revocation_id"`
	ReleaseID    contracts.ReleaseID    `json:"release_id"`
	Reason       string                 `json:"reason"`
}

// RevokeGrantCommand appends one revocation of a single Grant row.
type RevokeGrantCommand struct {
	RevocationID contracts.RevocationID `json:"revocation_id"`
	GrantID      contracts.GrantID      `json:"grant_id"`
	Reason       string                 `json:"reason"`
}

// Revocation is one stored capability.revocations row.
type Revocation struct {
	RevocationID contracts.RevocationID `json:"revocation_id"`
	TargetKind   RevocationTargetKind   `json:"target_kind"`
	TargetID     string                 `json:"target_id"`
	Actor        string                 `json:"actor"`
	ActorRoles   []string               `json:"actor_roles"`
	Reason       string                 `json:"reason"`
	RevokedAt    time.Time              `json:"revoked_at"`
}
