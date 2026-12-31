// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Additive skill asset vocabulary. The existing tool-only constants
// (CapabilityTypeTool, SourceKindBuiltin, SubKeyPrefix, ToolSubKey) keep their
// values and meaning; these constants extend the closed sets.
const (
	// CapabilityTypeSkill is the additive capability_type for skill releases.
	CapabilityTypeSkill = "skill"
	// SourceKindDepartment is the source_kind paired with skill releases in
	// the core: internally authored department skills only.
	SourceKindDepartment = "department"
	// SkillSubKeyPrefix is prepended to a skill name to form the exact
	// sub_key ("skill:<skill_name>"), mirroring SubKeyPrefix for tools.
	SkillSubKeyPrefix = "skill:"
)

// SkillSubKey returns the exact sub_key for a skill name.
func SkillSubKey(skillName string) string { return SkillSubKeyPrefix + skillName }

// Additive MCP asset vocabulary. The existing tool and skill constants keep
// their values and meaning; these constants extend the closed sets.
const (
	// CapabilityTypeMCP is the additive capability_type for MCP releases.
	CapabilityTypeMCP = "mcp"
	// SourceKindOperations is the source_kind for an operationally hosted MCP
	// server release.
	SourceKindOperations = "operations"
	// SourceKindSupplier is the source_kind for a supplier-provided MCP server
	// release.
	SourceKindSupplier = "supplier"
	// MCPSubKeyPrefix is prepended to an MCP tool name to form the exact
	// sub_key ("mcp:<tool_name>"), mirroring SubKeyPrefix for tools.
	MCPSubKeyPrefix = "mcp:"
	// MaxMCPQualifiedToolNameBytes bounds the full model-visible qualified name
	// "mcp:<server_id>:<tool_name>". It matches the existing bounded tool-name
	// slot in the runtime, so a registration that would be truncated is
	// refused instead of being truncated at use time.
	MaxMCPQualifiedToolNameBytes = 64
)

// MCPSubKey returns the exact sub_key for an MCP tool name.
func MCPSubKey(toolName string) string { return MCPSubKeyPrefix + toolName }

// MCPCapabilityID returns the neutral capability identity for one MCP tool
// row. The server id and tool name are each restricted to a character set
// that excludes ':', so the identity is unambiguous and unique across servers
// while preserving the existing (capability_type, capability_id, version) key.
func MCPCapabilityID(serverID, toolName string) string { return serverID + ":" + toolName }

// MCPQualifiedToolName returns the stable qualified tool name exposed to the
// model for one MCP tool.
func MCPQualifiedToolName(serverID, toolName string) string {
	return MCPSubKeyPrefix + serverID + ":" + toolName
}

// ValidateMCPToolIdentity checks the bounded MCP identity grammar: each part
// starts with an ASCII letter or digit, continues with ASCII letters, digits,
// '_', '-' or '.', and the full qualified name is at most
// MaxMCPQualifiedToolNameBytes bytes.
func ValidateMCPToolIdentity(serverID, toolName string) error {
	if !validMCPNamePart(serverID) {
		return invalidInput("server_id must match [A-Za-z0-9][A-Za-z0-9_.-]*")
	}
	if !validMCPNamePart(toolName) {
		return invalidInput("tool_name must match [A-Za-z0-9][A-Za-z0-9_.-]*")
	}
	if len(MCPQualifiedToolName(serverID, toolName)) > MaxMCPQualifiedToolNameBytes {
		return invalidInput("qualified mcp tool name must be at most %d bytes", MaxMCPQualifiedToolNameBytes)
	}
	return nil
}

func validMCPNamePart(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter && !isDigit {
				return false
			}
			continue
		}
		if !isLetter && !isDigit && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// LifecycleState is the closed asset lifecycle vocabulary: active or revoked.
// Lifecycle is derived from the append-only facts (a release is active until a
// revocation targets it) and has no other states or scheduled transitions.
type LifecycleState string

const (
	// LifecycleActive marks a release that has no revocation recorded.
	LifecycleActive LifecycleState = "active"
	// LifecycleRevoked marks a release with a recorded soft revocation.
	LifecycleRevoked LifecycleState = "revoked"
)

// SkillSource is the closed provenance vocabulary of skill assets admitted by
// the core. External sources are out of scope and are rejected.
type SkillSource string

// SkillSourceDepartment marks an internally authored department skill.
const SkillSourceDepartment SkillSource = "department"

// CapabilityRef is the neutral, type-tagged identity of one capability asset
// release. Unlike contracts.CapabilityToolRef it is not bound to tools: Type
// is the closed capability_type value ("tool", "skill" or "mcp"), ID is the
// asset name (the tool name for tools, the asset name for skills, and
// "<server_id>:<tool_name>" for MCP tool rows), Version is the opaque release
// version and Digest is the opaque asset digest (the body digest for skills,
// the tool digest for MCP rows). A display alias is never part of this
// identity.
type CapabilityRef struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Validate checks the closed asset type and non-blank identity fields.
func (r CapabilityRef) Validate() error {
	switch r.Type {
	case CapabilityTypeTool, CapabilityTypeSkill, CapabilityTypeMCP:
	default:
		return invalidInput("ref.type must be %q, %q or %q", CapabilityTypeTool, CapabilityTypeSkill, CapabilityTypeMCP)
	}
	fields := []struct {
		name  string
		value string
	}{
		{"ref.id", r.ID},
		{"ref.version", r.Version},
		{"ref.digest", r.Digest},
	}
	for _, f := range fields {
		if isBlank(f.value) {
			return invalidInput("%s must not be blank", f.name)
		}
	}
	return nil
}

// CapabilityRefFromToolRef converts the tool-only contracts ref into the
// neutral ref with Type = "tool". The server_id is not part of the neutral
// identity because (capability_type, capability_id, version) is already the
// release's natural capability-version key.
func CapabilityRefFromToolRef(ref contracts.CapabilityToolRef) CapabilityRef {
	return CapabilityRef{
		Type:    CapabilityTypeTool,
		ID:      ref.ToolName,
		Version: ref.Version,
		Digest:  ref.Digest,
	}
}

// CapabilityAsset is the minimal neutral view of one capability asset release
// used by discovery and loader ports. It carries no body content and grants no
// permission: availability is always decided by an authorization decision.
type CapabilityAsset interface {
	Ref() CapabilityRef
	State() LifecycleState
}

// SkillAsset is the minimal shape of a skill asset release admitted by the
// core. BodyDigest is the content-addressed digest of the skill body or
// manifest (stored as the release asset digest); Source is the department
// self-produced marker; Lifecycle is active until the release is revoked.
type SkillAsset struct {
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	BodyDigest string         `json:"body_digest"`
	Source     SkillSource    `json:"source"`
	Lifecycle  LifecycleState `json:"lifecycle"`
}

// Ref implements CapabilityAsset.
func (s SkillAsset) Ref() CapabilityRef {
	return CapabilityRef{
		Type:    CapabilityTypeSkill,
		ID:      s.Name,
		Version: s.Version,
		Digest:  s.BodyDigest,
	}
}

// State implements CapabilityAsset.
func (s SkillAsset) State() LifecycleState { return s.Lifecycle }

// Validate checks the minimal skill shape: non-blank name, version and body
// digest, the department self-produced source marker and the closed
// active|revoked lifecycle.
func (s SkillAsset) Validate() error {
	if isBlank(s.Name) {
		return invalidInput("skill name is required")
	}
	if isBlank(s.Version) {
		return invalidInput("skill version is required")
	}
	if isBlank(s.BodyDigest) {
		return invalidInput("skill body_digest is required")
	}
	if s.Source != SkillSourceDepartment {
		return invalidInput("skill source must be %q", SkillSourceDepartment)
	}
	switch s.Lifecycle {
	case LifecycleActive, LifecycleRevoked:
	default:
		return invalidInput("skill lifecycle must be %q or %q", LifecycleActive, LifecycleRevoked)
	}
	return nil
}

// CapabilityDecision is the neutral read-side decision echo for one
// (caller, CapabilityRef, subKey) request. It mirrors
// contracts.AuthorizationDecision with a neutral Ref; the decision order,
// reason vocabulary and bound identifiers are identical.
type CapabilityDecision struct {
	Allowed    bool                          `json:"allowed"`
	Reason     contracts.AuthorizationReason `json:"reason"`
	GrantID    contracts.GrantID             `json:"grant_id,omitempty"`
	ReleaseID  contracts.ReleaseID           `json:"release_id,omitempty"`
	ReviewID   contracts.ReviewID            `json:"review_id,omitempty"`
	ObservedAt time.Time                     `json:"observed_at"`
	Ref        CapabilityRef                 `json:"ref"`
	SubKey     string                        `json:"sub_key"`
}

// CapabilityAssetAuthorizer is the type-routed read-side port, additive to
// contracts.CapabilityAuthorizer. The tool port keeps its exact signature and
// behavior. This port routes tool and skill references through the same
// authority facts and decision order; skill references are refused as
// capability_input_invalid while WithSkillType is disabled.
type CapabilityAssetAuthorizer interface {
	AuthorizeCapability(ctx context.Context, caller contracts.TrustedCaller, ref CapabilityRef, subKey string) (CapabilityDecision, error)
}
