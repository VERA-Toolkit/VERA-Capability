// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"fmt"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func validateSkillReleaseCommand(cmd RegisterReleaseCommand) error {
	if isBlank(string(cmd.ReleaseID)) {
		return invalidInput("release_id is required")
	}
	m := cmd.Manifest
	if err := validateCapabilityRef(m.Ref); err != nil {
		return err
	}
	if m.CapabilityType != CapabilityTypeSkill {
		return invalidInput("capability_type must be %q for skill releases", CapabilityTypeSkill)
	}
	if m.SourceKind != SourceKindLocal {
		return invalidInput("source_kind must be %q for skill releases", SourceKindLocal)
	}
	if m.Skill == nil {
		return invalidInput("skill manifest is required for skill releases")
	}
	if err := m.Skill.Validate(); err != nil {
		return invalidInput("skill manifest: %v", err)
	}
	if m.CapabilityID != m.Skill.SkillID || m.Ref.ToolName != m.Skill.SkillID {
		return invalidInput("skill_id must equal capability_id and ref.tool_name")
	}
	if m.Ref.Version != m.Skill.Version {
		return invalidInput("ref.version must equal skill.version")
	}
	if m.Owner != m.Skill.Owner {
		return invalidInput("owner must equal skill.owner")
	}
	digest, err := m.Skill.Digest()
	if err != nil {
		return invalidInput("skill manifest digest: %v", err)
	}
	if m.ReleaseDigest != digest || m.Ref.Digest != digest {
		return invalidInput("release_digest and ref.digest must equal the canonical skill manifest digest")
	}
	if err := contracts.ValidateCapabilityAlias(m.DisplayAlias); err != nil {
		return invalidInput("display_alias: %v", err)
	}
	return nil
}

func validateSkillReviewCommand(cmd RecordReviewCommand, rel Release) error {
	if isBlank(string(cmd.ReviewID)) || isBlank(string(cmd.ReleaseID)) {
		return invalidInput("review_id and release_id are required")
	}
	if cmd.ReleaseDigest != rel.Manifest.ReleaseDigest || cmd.ToolDigest != rel.Manifest.Ref.Digest {
		return fmt.Errorf("%w: skill review digests do not match release %q", ErrDigestMismatch, cmd.ReleaseID)
	}
	if cmd.AssetDigest == nil || *cmd.AssetDigest != rel.Manifest.ReleaseDigest {
		return invalidInput("skill review asset_digest must equal the release manifest digest")
	}
	if cmd.Verdict != VerdictApproved && cmd.Verdict != VerdictRejected {
		return invalidInput("verdict must be approved or rejected")
	}
	if isBlank(cmd.RuleVersion) || isBlank(cmd.EvidenceDigest) {
		return invalidInput("rule_version and evidence_digest are required")
	}
	if cmd.SupersedesReviewID != nil && *cmd.SupersedesReviewID == cmd.ReviewID {
		return invalidInput("supersedes_review_id must not equal review_id")
	}
	if cmd.SupplierRef != nil && rel.Manifest.Skill != nil && *cmd.SupplierRef != rel.Manifest.Skill.Supplier {
		return invalidInput("supplier_ref must equal skill.supplier")
	}
	return nil
}

func validateSkillGrantCommand(cmd GrantCommand, rel Release) error {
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
	if len(cmd.Subject) > MaxSkillSubjectBytes {
		return invalidInput("subject must be at most %d bytes", MaxSkillSubjectBytes)
	}
	if isBlank(cmd.Scope) || hasWildcard(cmd.Scope) {
		return invalidInput("scope must be non-blank and must not contain '*' or '?'")
	}
	if len(cmd.Scope) > MaxSkillScopeBytes {
		return invalidInput("scope must be at most %d bytes", MaxSkillScopeBytes)
	}
	if cmd.Ref != rel.Manifest.Ref {
		return invalidInput("grant ref must equal the skill release ref")
	}
	if cmd.SubKey != SkillSubKey() {
		return invalidInput("skill grant sub_key must equal %q", SkillSubKey())
	}
	return nil
}
