// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Database-free contract and validation checks for the additive skill asset
// type. They live in the package (not capability_test) so both the exported
// neutral shapes and the unexported command validators are exercised without
// PostgreSQL.

func skillBaseManifest() ReleaseManifest {
	return ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "department", Version: "v1", ToolName: "release-notes", Digest: "sha256:skill-body-v1",
		},
		ReleaseDigest:  "sha256:release-skill-v1",
		CapabilityType: CapabilityTypeSkill,
		CapabilityID:   "release-notes",
		SourceKind:     SourceKindDepartment,
		Owner:          "dept:platform",
	}
}

func toolBaseManifest() ReleaseManifest {
	return ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "sha256:tool-read-v1",
		},
		ReleaseDigest:  "sha256:release-read-v1",
		CapabilityType: CapabilityTypeTool,
		CapabilityID:   "read_file",
		SourceKind:     SourceKindBuiltin,
		Owner:          "vera-agent",
		DisplayAlias:   "Read File",
	}
}

func requireInvalidInput(t *testing.T, err error, context string) {
	t.Helper()
	if err == nil || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("%s: error = %v, want ErrInvalidInput", context, err)
	}
}

func TestSkillAssetContract(t *testing.T) {
	if CapabilityTypeSkill != "skill" || SourceKindDepartment != "department" || SkillSubKeyPrefix != "skill:" {
		t.Fatalf("unexpected additive skill constants")
	}
	if got := SkillSubKey("release-notes"); got != "skill:release-notes" {
		t.Fatalf("SkillSubKey = %q, want skill:release-notes", got)
	}

	validRefs := []CapabilityRef{
		{Type: CapabilityTypeTool, ID: "read_file", Version: "v1", Digest: "sha256:tool"},
		{Type: CapabilityTypeSkill, ID: "release-notes", Version: "v1", Digest: "sha256:body"},
		{Type: CapabilityTypeMCP, ID: "search:query", Version: "v1", Digest: "sha256:tool"},
	}
	for _, ref := range validRefs {
		if err := ref.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v, want nil", ref, err)
		}
	}
	badRefs := []CapabilityRef{
		{Type: "plugin", ID: "x", Version: "v1", Digest: "sha256:d"},
		{Type: "", ID: "x", Version: "v1", Digest: "sha256:d"},
		{Type: CapabilityTypeSkill, ID: " ", Version: "v1", Digest: "sha256:d"},
		{Type: CapabilityTypeSkill, ID: "x", Version: "", Digest: "sha256:d"},
		{Type: CapabilityTypeSkill, ID: "x", Version: "v1", Digest: "  "},
	}
	for _, ref := range badRefs {
		requireInvalidInput(t, ref.Validate(), "CapabilityRef.Validate")
	}

	toolRef := contracts.CapabilityToolRef{ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "sha256:tool"}
	neutral := CapabilityRefFromToolRef(toolRef)
	want := CapabilityRef{Type: CapabilityTypeTool, ID: "read_file", Version: "v1", Digest: "sha256:tool"}
	if neutral != want {
		t.Fatalf("CapabilityRefFromToolRef = %+v, want %+v", neutral, want)
	}

	skill := SkillAsset{
		Name: "release-notes", Version: "v1", BodyDigest: "sha256:body",
		Source: SkillSourceDepartment, Lifecycle: LifecycleActive,
	}
	if err := skill.Validate(); err != nil {
		t.Fatalf("valid SkillAsset.Validate = %v", err)
	}
	if got := skill.Ref(); got != (CapabilityRef{Type: CapabilityTypeSkill, ID: "release-notes", Version: "v1", Digest: "sha256:body"}) {
		t.Fatalf("SkillAsset.Ref = %+v", got)
	}
	var asset CapabilityAsset = skill
	if asset.State() != LifecycleActive {
		t.Fatalf("SkillAsset.State = %q, want active", asset.State())
	}
	revoked := skill
	revoked.Lifecycle = LifecycleRevoked
	if err := revoked.Validate(); err != nil {
		t.Fatalf("revoked SkillAsset.Validate = %v", err)
	}
	if asset := CapabilityAsset(revoked); asset.State() != LifecycleRevoked {
		t.Fatalf("revoked SkillAsset.State = %q, want revoked", asset.State())
	}

	badSkills := []struct {
		name   string
		mutate func(*SkillAsset)
	}{
		{"blank name", func(s *SkillAsset) { s.Name = " " }},
		{"blank version", func(s *SkillAsset) { s.Version = "" }},
		{"blank body digest", func(s *SkillAsset) { s.BodyDigest = "  " }},
		{"external source", func(s *SkillAsset) { s.Source = "external" }},
		{"builtin source", func(s *SkillAsset) { s.Source = SkillSource(SourceKindBuiltin) }},
		{"unknown lifecycle", func(s *SkillAsset) { s.Lifecycle = "archived" }},
		{"empty lifecycle", func(s *SkillAsset) { s.Lifecycle = "" }},
	}
	for _, tc := range badSkills {
		candidate := skill
		tc.mutate(&candidate)
		requireInvalidInput(t, candidate.Validate(), "SkillAsset.Validate "+tc.name)
	}
}

func TestValidateReleaseCommandSkillGate(t *testing.T) {
	cases := []struct {
		name         string
		skillEnabled bool
		mutate       func(*RegisterReleaseCommand)
		wantErr      bool
		wantContains string
	}{
		{"tool default accepted flag off", false, func(*RegisterReleaseCommand) {}, false, ""},
		{"tool default accepted flag on", true, func(*RegisterReleaseCommand) {}, false, ""},
		{"skill rejected flag off with legacy message", false, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
		}, true, `capability_type must be "tool"`},
		{"skill accepted flag on", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
		}, false, ""},
		{"skill builtin source rejected flag on", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.SourceKind = SourceKindBuiltin
		}, true, "source_kind"},
		{"tool department source rejected flag on", true, func(c *RegisterReleaseCommand) {
			c.Manifest.SourceKind = SourceKindDepartment
		}, true, "source_kind"},
		{"unknown type rejected flag off", false, func(c *RegisterReleaseCommand) {
			c.Manifest.CapabilityType = "mcp"
		}, true, `capability_type must be "tool"`},
		{"unknown type rejected flag on", true, func(c *RegisterReleaseCommand) {
			c.Manifest.CapabilityType = "mcp"
		}, true, `capability_type must be "tool" or "skill"`},
		{"skill missing version rejected", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.Ref.Version = ""
		}, true, "version"},
		{"skill missing name rejected", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.CapabilityID = ""
			c.Manifest.Ref.ToolName = ""
		}, true, ""},
		{"skill id mismatch rejected", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.CapabilityID = "other-skill"
		}, true, "capability_id"},
		{"skill blank digest rejected", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.Ref.Digest = " "
		}, true, "ref.digest"},
		{"skill missing release digest rejected", true, func(c *RegisterReleaseCommand) {
			c.Manifest = skillBaseManifest()
			c.Manifest.ReleaseDigest = ""
		}, true, "release_digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := RegisterReleaseCommand{ReleaseID: "rel-1", Manifest: toolBaseManifest()}
			tc.mutate(&cmd)
			err := validateReleaseCommand(cmd, tc.skillEnabled)
			if tc.wantErr {
				requireInvalidInput(t, err, tc.name)
				if tc.wantContains != "" && !strings.Contains(err.Error(), tc.wantContains) {
					t.Fatalf("%s: error %q does not contain %q", tc.name, err.Error(), tc.wantContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error %v", tc.name, err)
			}
		})
	}
}

func TestValidateGrantCommandSkillGate(t *testing.T) {
	ref := toolBaseManifest().Ref
	cases := []struct {
		name         string
		skillEnabled bool
		subKey       string
		wantErr      bool
		wantContains string
	}{
		{"tool sub_key accepted flag off", false, ToolSubKey(ref.ToolName), false, ""},
		{"tool sub_key accepted flag on", true, ToolSubKey(ref.ToolName), false, ""},
		{"skill sub_key rejected flag off with legacy message", false, SkillSubKey(ref.ToolName), true, `sub_key must equal "tool:read_file"`},
		{"skill sub_key shape accepted flag on", true, SkillSubKey(ref.ToolName), false, ""},
		{"unknown sub_key rejected flag off", false, "asset:read_file", true, `sub_key must equal "tool:read_file"`},
		{"unknown sub_key rejected flag on", true, "asset:read_file", true, `sub_key must equal "tool:read_file" or "skill:read_file"`},
		{"blank subject rejected", true, ToolSubKey(ref.ToolName), true, "subject"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := GrantCommand{
				GrantID: "grant-1", SubjectKind: SubjectActor, Subject: "service:agent",
				Scope: "scope-alpha", Ref: ref, SubKey: tc.subKey,
			}
			if tc.name == "blank subject rejected" {
				cmd.Subject = " "
			}
			err := validateGrantCommand(cmd, tc.skillEnabled)
			if tc.wantErr {
				requireInvalidInput(t, err, tc.name)
				if !strings.Contains(err.Error(), tc.wantContains) {
					t.Fatalf("%s: error %q does not contain %q", tc.name, err.Error(), tc.wantContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error %v", tc.name, err)
			}
		})
	}
}

func TestValidateGrantSubKeyForType(t *testing.T) {
	if err := validateGrantSubKeyForType(CapabilityTypeTool, "tool:read_file", "read_file"); err != nil {
		t.Fatalf("tool sub_key rejected: %v", err)
	}
	if err := validateGrantSubKeyForType(CapabilityTypeSkill, "skill:release-notes", "release-notes"); err != nil {
		t.Fatalf("skill sub_key rejected: %v", err)
	}
	requireInvalidInput(t, validateGrantSubKeyForType(CapabilityTypeTool, "skill:read_file", "read_file"), "tool release with skill sub_key")
	requireInvalidInput(t, validateGrantSubKeyForType(CapabilityTypeSkill, "tool:release-notes", "release-notes"), "skill release with tool sub_key")
	if err := validateGrantSubKeyForType(CapabilityTypeMCP, "mcp:search", "search"); err != nil {
		t.Fatalf("mcp sub_key rejected: %v", err)
	}
	requireInvalidInput(t, validateGrantSubKeyForType(CapabilityTypeMCP, "mcp:other", "search"), "mcp release with wrong tool sub_key")
	requireInvalidInput(t, validateGrantSubKeyForType(CapabilityTypeMCP, "tool:search", "search"), "mcp release with tool sub_key")
	requireInvalidInput(t, validateGrantSubKeyForType("plugin", "tool:x", "x"), "unknown release type")
}

func TestValidateAuthorizeCapabilityInput(t *testing.T) {
	caller := contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"agent-runtime"}, Scope: "scope-alpha"}
	toolRef := CapabilityRef{Type: CapabilityTypeTool, ID: "read_file", Version: "v1", Digest: "sha256:tool"}
	skillRef := CapabilityRef{Type: CapabilityTypeSkill, ID: "release-notes", Version: "v1", Digest: "sha256:body"}

	if err := validateAuthorizeCapabilityInput(caller, toolRef, "tool:read_file", false); err != nil {
		t.Fatalf("tool ref flag off rejected: %v", err)
	}
	if err := validateAuthorizeCapabilityInput(caller, toolRef, "tool:read_file", true); err != nil {
		t.Fatalf("tool ref flag on rejected: %v", err)
	}
	requireInvalidInput(t, validateAuthorizeCapabilityInput(caller, toolRef, "skill:read_file", true), "tool ref with skill sub_key")
	requireInvalidInput(t, validateAuthorizeCapabilityInput(caller, skillRef, "skill:release-notes", false), "skill ref flag off")
	if err := validateAuthorizeCapabilityInput(caller, skillRef, "skill:release-notes", true); err != nil {
		t.Fatalf("skill ref flag on rejected: %v", err)
	}
	requireInvalidInput(t, validateAuthorizeCapabilityInput(caller, skillRef, "tool:release-notes", true), "skill ref with tool sub_key")
	requireInvalidInput(t, validateAuthorizeCapabilityInput(caller, CapabilityRef{Type: "plugin", ID: "x", Version: "v1", Digest: "d"}, "skill:x", true), "unknown ref type")
	requireInvalidInput(t, validateAuthorizeCapabilityInput(caller, CapabilityRef{Type: CapabilityTypeSkill, ID: "x", Version: "v1"}, "skill:x", true), "blank digest")
	requireInvalidInput(t, validateAuthorizeCapabilityInput(contracts.TrustedCaller{}, skillRef, "skill:release-notes", true), "missing caller")
}
