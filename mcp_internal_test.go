// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Database-free contract and validation checks for the additive MCP capability
// type. They live in the package so both the exported neutral shapes and the
// unexported command validators are exercised without PostgreSQL.

func mcpBaseRegisterCommand() RegisterMCPServerReleaseCommand {
	return RegisterMCPServerReleaseCommand{
		ReleaseID:     "rel-mcp-v1",
		ServerID:      "searchsvc",
		Version:       "v1",
		ReleaseDigest: "sha256:mcp-snapshot-v1",
		SourceKind:    SourceKindOperations,
		Owner:         "team:platform",
		DisplayAlias:  "Search Suite",
		Tools: []MCPToolSpec{
			{ToolName: "search", ToolDigest: "sha256:tool-search-v1"},
			{ToolName: "index_doc", ToolDigest: "sha256:tool-index-v1"},
		},
	}
}

func mcpReviewCmd() RecordReviewCommand {
	snapshot := "snapshot://mcp/searchsvc/v1"
	return RecordReviewCommand{
		ReviewID:         "review-mcp-search-v1",
		ReleaseID:        "rel-mcp-v1:search",
		ReleaseDigest:    "sha256:mcp-snapshot-v1",
		ToolDigest:       "sha256:tool-search-v1",
		Verdict:          VerdictApproved,
		RuleVersion:      "mcp-review-v1",
		EvidenceDigest:   "sha256:evidence-v1",
		AssetSnapshotRef: &snapshot,
	}
}

func TestMCPAssetContract(t *testing.T) {
	if CapabilityTypeMCP != "mcp" || SourceKindOperations != "operations" ||
		SourceKindSupplier != "supplier" || MCPSubKeyPrefix != "mcp:" {
		t.Fatalf("unexpected additive MCP constants")
	}
	if got := MCPSubKey("search"); got != "mcp:search" {
		t.Fatalf("MCPSubKey = %q, want mcp:search", got)
	}
	if got := MCPCapabilityID("searchsvc", "search"); got != "searchsvc:search" {
		t.Fatalf("MCPCapabilityID = %q, want searchsvc:search", got)
	}
	if got := MCPQualifiedToolName("searchsvc", "search"); got != "mcp:searchsvc:search" {
		t.Fatalf("MCPQualifiedToolName = %q, want mcp:searchsvc:search", got)
	}

	valid := []struct{ server, tool string }{
		{"searchsvc", "search"},
		{"a_b.c-d", "tool_1.x-y"},
		{strings.Repeat("a", 30), strings.Repeat("b", 29)},
	}
	for _, tc := range valid {
		if err := ValidateMCPToolIdentity(tc.server, tc.tool); err != nil {
			t.Fatalf("ValidateMCPToolIdentity(%q, %q) = %v, want nil", tc.server, tc.tool, err)
		}
	}
	invalid := []struct{ server, tool string }{
		{"", "search"},
		{"searchsvc", ""},
		{"-leading", "search"},
		{"searchsvc", ".leading"},
		{"bad server", "search"},
		{"svc:colon", "search"},
		{"searchsvc", "bad/tool"},
		{strings.Repeat("a", 30), strings.Repeat("b", 30)},
	}
	for _, tc := range invalid {
		requireInvalidInput(t, ValidateMCPToolIdentity(tc.server, tc.tool),
			"ValidateMCPToolIdentity("+tc.server+", "+tc.tool+")")
	}
}

func TestValidateMCPServerReleaseCommandGateAndFields(t *testing.T) {
	var disabledErr error = validateMCPServerReleaseCommand(mcpBaseRegisterCommand(), false)
	if disabledErr == nil || !strings.Contains(disabledErr.Error(), `capability_type "mcp" is not enabled`) {
		t.Fatalf("flag-off error = %v, want capability_type mcp is not enabled", disabledErr)
	}
	if err := validateMCPServerReleaseCommand(mcpBaseRegisterCommand(), true); err != nil {
		t.Fatalf("valid MCP server release rejected: %v", err)
	}
	supplier := mcpBaseRegisterCommand()
	supplier.SourceKind = SourceKindSupplier
	if err := validateMCPServerReleaseCommand(supplier, true); err != nil {
		t.Fatalf("supplier MCP server release rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*RegisterMCPServerReleaseCommand)
	}{
		{"blank release_id", func(c *RegisterMCPServerReleaseCommand) { c.ReleaseID = " " }},
		{"blank server_id", func(c *RegisterMCPServerReleaseCommand) { c.ServerID = " " }},
		{"blank version", func(c *RegisterMCPServerReleaseCommand) { c.Version = " " }},
		{"blank release_digest", func(c *RegisterMCPServerReleaseCommand) { c.ReleaseDigest = " " }},
		{"blank owner", func(c *RegisterMCPServerReleaseCommand) { c.Owner = " " }},
		{"department source", func(c *RegisterMCPServerReleaseCommand) { c.SourceKind = SourceKindDepartment }},
		{"builtin source", func(c *RegisterMCPServerReleaseCommand) { c.SourceKind = SourceKindBuiltin }},
		{"empty tools", func(c *RegisterMCPServerReleaseCommand) { c.Tools = nil }},
		{"duplicate tool", func(c *RegisterMCPServerReleaseCommand) {
			c.Tools = append(c.Tools, MCPToolSpec{ToolName: "search", ToolDigest: "sha256:other"})
		}},
		{"blank tool digest", func(c *RegisterMCPServerReleaseCommand) { c.Tools[0].ToolDigest = " " }},
		{"invalid tool name", func(c *RegisterMCPServerReleaseCommand) { c.Tools[0].ToolName = "bad tool" }},
		{"qualified name over 64 bytes", func(c *RegisterMCPServerReleaseCommand) {
			c.ServerID = strings.Repeat("a", 30)
			c.Tools = []MCPToolSpec{{ToolName: strings.Repeat("b", 30), ToolDigest: "sha256:tool-v1"}}
		}},
		{"alias over 64 bytes", func(c *RegisterMCPServerReleaseCommand) { c.DisplayAlias = strings.Repeat("x", 65) }},
	}
	for _, tc := range cases {
		cmd := mcpBaseRegisterCommand()
		tc.mutate(&cmd)
		requireInvalidInput(t, validateMCPServerReleaseCommand(cmd, true), "MCP register "+tc.name)
	}
}

func TestValidateReleaseCommandMCPGate(t *testing.T) {
	manifest := ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1",
		},
		ReleaseDigest:  "sha256:mcp-snapshot-v1",
		CapabilityType: CapabilityTypeMCP,
		CapabilityID:   MCPCapabilityID("searchsvc", "search"),
		SourceKind:     SourceKindOperations,
		Owner:          "team:platform",
	}
	cmd := RegisterReleaseCommand{ReleaseID: "rel-mcp-v1:search", Manifest: manifest}
	flagOff := validateReleaseCommandWithFlags(cmd, true, false)
	if flagOff == nil || !strings.Contains(flagOff.Error(), `capability_type must be "tool" or "skill"`) {
		t.Fatalf("MCP single-release flag-off error = %v", flagOff)
	}
	flagOn := validateReleaseCommandWithFlags(cmd, true, true)
	requireInvalidInput(t, flagOn, "MCP single-release path with flag on")
	if !strings.Contains(flagOn.Error(), "RegisterMCPServerRelease") {
		t.Fatalf("MCP single-release flag-on error = %v, want RegisterMCPServerRelease hint", flagOn)
	}
}

func TestValidateGrantCommandMCPSubKeyGate(t *testing.T) {
	cmd := GrantCommand{
		GrantID: "grant-mcp-search", SubjectKind: SubjectRole, Subject: "agent-runtime",
		Scope: "scope-alpha", Ref: contracts.CapabilityToolRef{
			ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1",
		}, SubKey: "mcp:search",
	}
	flagOff := validateGrantCommandWithFlags(cmd, false, false)
	if flagOff == nil || !strings.Contains(flagOff.Error(), `sub_key must equal "tool:search"`) {
		t.Fatalf("MCP grant flag-off error = %v", flagOff)
	}
	if err := validateGrantCommandWithFlags(cmd, false, true); err != nil {
		t.Fatalf("MCP grant on tool+mcp flags rejected: %v", err)
	}
	if err := validateGrantCommandWithFlags(cmd, true, true); err != nil {
		t.Fatalf("MCP grant on all flags rejected: %v", err)
	}
	toolCmd := cmd
	toolCmd.SubKey = "tool:search"
	if err := validateGrantCommandWithFlags(toolCmd, false, true); err != nil {
		t.Fatalf("tool grant on tool+mcp flags rejected: %v", err)
	}
	skillCmd := cmd
	skillCmd.SubKey = "skill:search"
	requireInvalidInput(t, validateGrantCommandWithFlags(skillCmd, false, true), "skill sub_key with skill flag off")
}

func TestValidateAuthorizeInputAndCapabilityMCPGate(t *testing.T) {
	caller := contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"agent-runtime"}, Scope: "scope-alpha"}
	ref := contracts.CapabilityToolRef{
		ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1",
	}
	if err := validateAuthorizeInputWithFlags(caller, ref, "mcp:search", true); err != nil {
		t.Fatalf("MCP authorize input flag on rejected: %v", err)
	}
	requireInvalidInput(t, validateAuthorizeInputWithFlags(caller, ref, "mcp:search", false), "MCP authorize input flag off")
	if err := validateAuthorizeInputWithFlags(caller, ref, "tool:search", false); err != nil {
		t.Fatalf("tool authorize input flag off rejected: %v", err)
	}
	requireInvalidInput(t, validateAuthorizeInputWithFlags(caller, ref, "mcp:other", true), "MCP authorize input wrong sub_key")

	capRef := CapabilityRef{
		Type: CapabilityTypeMCP, ID: "searchsvc:search", Version: "v1", Digest: "sha256:tool-search-v1",
	}
	if err := capRef.Validate(); err != nil {
		t.Fatalf("MCP CapabilityRef.Validate rejected: %v", err)
	}
	if err := validateAuthorizeCapabilityInputWithFlags(caller, capRef, "mcp:search", true, true); err != nil {
		t.Fatalf("MCP capability authorize input flag on rejected: %v", err)
	}
	requireInvalidInput(t, validateAuthorizeCapabilityInputWithFlags(caller, capRef, "mcp:search", true, false), "MCP capability authorize input flag off")
	requireInvalidInput(t, validateAuthorizeCapabilityInputWithFlags(caller, capRef, "mcp:other", true, true), "MCP capability wrong sub_key")
	badID := capRef
	badID.ID = "searchsvc"
	requireInvalidInput(t, validateAuthorizeCapabilityInputWithFlags(caller, badID, "mcp:search", true, true), "MCP capability id without colon")
}

func TestValidateReviewCommandForReleaseTypeMCP(t *testing.T) {
	if err := validateReviewCommandForReleaseType(mcpReviewCmd(), CapabilityTypeMCP, true); err != nil {
		t.Fatalf("valid MCP review rejected: %v", err)
	}
	requireInvalidInput(t, validateReviewCommandForReleaseType(mcpReviewCmd(), CapabilityTypeMCP, false), "MCP review flag off")

	withoutSnapshot := mcpReviewCmd()
	withoutSnapshot.AssetSnapshotRef = nil
	requireInvalidInput(t, validateReviewCommandForReleaseType(withoutSnapshot, CapabilityTypeMCP, true), "MCP review without snapshot")

	blankSnapshot := mcpReviewCmd()
	blank := " "
	blankSnapshot.AssetSnapshotRef = &blank
	requireInvalidInput(t, validateReviewCommandForReleaseType(blankSnapshot, CapabilityTypeMCP, true), "MCP review with blank snapshot")

	transport := "http"
	digest := "sha256:asset-v1"
	withF4 := mcpReviewCmd()
	withF4.TransportKind = &transport
	withF4.AssetDigest = &digest
	withF4.SupplierRef = nil
	if err := validateReviewCommandForReleaseType(withF4, CapabilityTypeMCP, true); err != nil {
		t.Fatalf("MCP review with F4 fields rejected: %v", err)
	}
	blankTransport := " "
	badF4 := mcpReviewCmd()
	badF4.TransportKind = &blankTransport
	requireInvalidInput(t, validateReviewCommandForReleaseType(badF4, CapabilityTypeMCP, true), "MCP review with blank F4 field")

	// Tool and skill reviews keep the legacy NULL-only F4 rule.
	err := validateReviewCommandForReleaseType(withF4, CapabilityTypeTool, true)
	if !errors.Is(err, ErrF4NotApplicable) {
		t.Fatalf("tool review with F4 fields error = %v, want ErrF4NotApplicable", err)
	}
}
