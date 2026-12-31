// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"fmt"
	"slices"
	"sort"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// mcpToolReleaseID derives the immutable per-tool release id from the server
// release id and tool name. It is deterministic so an identical server release
// request is idempotent on replay.
func mcpToolReleaseID(serverReleaseID contracts.ReleaseID, toolName string) contracts.ReleaseID {
	return contracts.ReleaseID(string(serverReleaseID) + ":" + toolName)
}

// mcpRevocationID derives the immutable per-tool revocation id from the
// server-version revocation id and tool name.
func mcpRevocationID(base contracts.RevocationID, toolName string) contracts.RevocationID {
	return contracts.RevocationID(string(base) + ":" + toolName)
}

func sortedMCPTools(tools []MCPToolSpec) []MCPToolSpec {
	out := slices.Clone(tools)
	sort.Slice(out, func(i, j int) bool { return out[i].ToolName < out[j].ToolName })
	return out
}

func mcpToolManifest(cmd RegisterMCPServerReleaseCommand, tool MCPToolSpec) ReleaseManifest {
	return ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: cmd.ServerID,
			Version:  cmd.Version,
			ToolName: tool.ToolName,
			Digest:   tool.ToolDigest,
		},
		ReleaseDigest:  cmd.ReleaseDigest,
		CapabilityType: CapabilityTypeMCP,
		CapabilityID:   MCPCapabilityID(cmd.ServerID, tool.ToolName),
		SourceKind:     cmd.SourceKind,
		Owner:          cmd.Owner,
		DisplayAlias:   cmd.DisplayAlias,
	}
}

func mcpToolReleaseMatches(existing Release, actor TrustedActor, roles []string,
	cmd RegisterMCPServerReleaseCommand, tool MCPToolSpec) bool {
	return existing.ReleaseID == mcpToolReleaseID(cmd.ReleaseID, tool.ToolName) &&
		existing.Manifest == mcpToolManifest(cmd, tool) &&
		existing.RegisteredByActor == actor.Subject &&
		slices.Equal(existing.RegisteredByRoles, roles)
}

func mcpReceiptFromReleases(cmd RegisterMCPServerReleaseCommand, releases []Release) MCPServerRelease {
	return MCPServerRelease{
		ReleaseID:     cmd.ReleaseID,
		ServerID:      cmd.ServerID,
		Version:       cmd.Version,
		ReleaseDigest: cmd.ReleaseDigest,
		SourceKind:    cmd.SourceKind,
		Owner:         cmd.Owner,
		DisplayAlias:  cmd.DisplayAlias,
		Releases:      releases,
	}
}

// readMCPServerReleases settles an all-existing server release into its
// receipt. It returns found=false only when none of the derived release ids
// exist; a partial or mismatching set is a conflict because the registration
// transaction is all-or-nothing.
func readMCPServerReleases(ctx context.Context, q rowQuerier, actor TrustedActor, roles []string,
	cmd RegisterMCPServerReleaseCommand, tools []MCPToolSpec) (MCPServerRelease, bool, error) {
	releases := make([]Release, 0, len(tools))
	existingCount := 0
	for _, tool := range tools {
		rel, found, err := queryRelease(ctx, q, selectReleaseByIDSQL,
			string(mcpToolReleaseID(cmd.ReleaseID, tool.ToolName)))
		if err != nil {
			return MCPServerRelease{}, false, err
		}
		if found {
			existingCount++
			if !mcpToolReleaseMatches(rel, actor, roles, cmd, tool) {
				return MCPServerRelease{}, false, conflict(
					"release %q already exists with different request fields", rel.ReleaseID)
			}
			releases = append(releases, rel)
		}
	}
	if existingCount == 0 {
		return MCPServerRelease{}, false, nil
	}
	if existingCount != len(tools) {
		return MCPServerRelease{}, false, conflict(
			"release %q is only partially registered; refusing to mix fact sets", cmd.ReleaseID)
	}
	return mcpReceiptFromReleases(cmd, releases), true, nil
}

// RegisterMCPServerRelease appends one immutable MCP server release expanded
// into one release row per declared tool, all in a single transaction. It
// requires the capability-registrar role. An identical replay returns the
// original rows; any differing field, partial fact set or natural-key collision
// returns ErrConflict with zero new rows.
func (s *Store) RegisterMCPServerRelease(ctx context.Context, actor TrustedActor,
	cmd RegisterMCPServerReleaseCommand) (MCPServerRelease, error) {
	roles, err := validateActor(actor, RoleRegistrar)
	if err != nil {
		return MCPServerRelease{}, err
	}
	if err := validateMCPServerReleaseCommand(cmd, s.mcpTypeEnabled); err != nil {
		return MCPServerRelease{}, err
	}
	tools := sortedMCPTools(cmd.Tools)
	now := s.now()
	var out MCPServerRelease
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		settled, found, err := readMCPServerReleases(ctx, tx, actor, roles, cmd, tools)
		if err != nil {
			return err
		}
		if found {
			out = settled
			return nil
		}
		for _, tool := range tools {
			manifest := mcpToolManifest(cmd, tool)
			relID := mcpToolReleaseID(cmd.ReleaseID, tool.ToolName)
			existing, exists, err := queryRelease(ctx, tx, selectReleaseByNaturalKeySQL,
				cmd.ServerID, cmd.Version, tool.ToolName)
			if err != nil {
				return err
			}
			if exists {
				return conflict("release natural key (%q, %q, %q) is already registered by %q",
					cmd.ServerID, cmd.Version, tool.ToolName, existing.ReleaseID)
			}
			existing, exists, err = queryRelease(ctx, tx, selectReleaseByCapabilityVersionSQL,
				manifest.CapabilityType, manifest.CapabilityID, manifest.Ref.Version)
			if err != nil {
				return err
			}
			if exists {
				return conflict("capability_version key (%q, %q, %q) is already registered by %q",
					manifest.CapabilityType, manifest.CapabilityID, manifest.Ref.Version, existing.ReleaseID)
			}
			inserted, err := scanRelease(tx.QueryRow(ctx, insertReleaseSQL,
				string(relID), manifest.CapabilityType, manifest.CapabilityID,
				manifest.Ref.Version, manifest.Ref.ServerID, manifest.Ref.ToolName,
				manifest.Ref.Digest, manifest.ReleaseDigest, manifest.SourceKind,
				manifest.Owner, nullableAlias(manifest.DisplayAlias), actor.Subject, roles, now))
			if err != nil {
				return fmt.Errorf("capability: insert release %q: %w", relID, err)
			}
			out.Releases = append(out.Releases, inserted)
		}
		out = mcpReceiptFromReleases(cmd, out.Releases)
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			settled, found, readErr := readMCPServerReleases(ctx, s.pool, actor, roles, cmd, tools)
			if readErr != nil {
				return MCPServerRelease{}, readErr
			}
			if found {
				return settled, nil
			}
			return MCPServerRelease{}, conflict(
				"release %q collides with an existing release", cmd.ReleaseID)
		}
		return MCPServerRelease{}, err
	}
	return out, nil
}

type releaseLister interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

const selectReleasesByServerVersionSQL = `SELECT ` + releaseColumns + ` FROM capability.releases
	WHERE server_id = $1 AND version = $2 ORDER BY tool_name`

func queryReleasesByServerVersion(ctx context.Context, q releaseLister, serverID, version string) ([]Release, error) {
	rows, err := q.Query(ctx, selectReleasesByServerVersionSQL, serverID, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Release
	for rows.Next() {
		rel, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rel)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeMCPServerVersion soft-revokes every per-tool release row of one MCP
// server version in a single transaction. It requires capability-revoker. Same
// revocation id and request returns the original rows; a differing field or an
// already revoked row returns the same conflict/already-revoked errors as
// RevokeRelease, and no partial revocation is committed.
func (s *Store) RevokeMCPServerVersion(ctx context.Context, actor TrustedActor,
	cmd RevokeMCPServerVersionCommand) ([]Revocation, error) {
	roles, err := validateActor(actor, RoleRevoker)
	if err != nil {
		return nil, err
	}
	if err := validateMCPServerVersionRevocation(cmd); err != nil {
		return nil, err
	}
	if !s.mcpTypeEnabled {
		return nil, invalidInput("capability_type %q is not enabled", CapabilityTypeMCP)
	}
	now := s.now()
	var out []Revocation
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		releases, err := queryReleasesByServerVersion(ctx, tx, cmd.ServerID, cmd.Version)
		if err != nil {
			return err
		}
		if len(releases) == 0 {
			return fmt.Errorf("%w: (%q, %q)", ErrReleaseNotFound, cmd.ServerID, cmd.Version)
		}
		for _, rel := range releases {
			if rel.Manifest.CapabilityType != CapabilityTypeMCP {
				return invalidInput("release %q is %q, not %q",
					rel.ReleaseID, rel.Manifest.CapabilityType, CapabilityTypeMCP)
			}
			if err := lockRevocationTarget(ctx, tx, RevokeTargetRelease, string(rel.ReleaseID)); err != nil {
				return err
			}
		}
		revocations := make([]Revocation, 0, len(releases))
		for _, rel := range releases {
			revID := mcpRevocationID(cmd.RevocationID, rel.Manifest.Ref.ToolName)
			req := revokeRequest{
				revocationID: revID,
				targetKind:   RevokeTargetRelease,
				targetID:     string(rel.ReleaseID),
				reason:       cmd.Reason,
			}
			existing, found, err := queryRevocationByID(ctx, tx, revID)
			if err != nil {
				return err
			}
			if found {
				if !revocationMatches(existing, actor, roles, req) {
					return conflict("revocation %q already exists with different request fields", revID)
				}
				revocations = append(revocations, existing)
				continue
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
			revocations = append(revocations, inserted)
		}
		out = revocations
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			return s.resolveMCPRevokeUnique(ctx, actor, roles, cmd)
		}
		if pgErrorCode(err) == "23503" {
			return nil, fmt.Errorf("%w: (%q, %q)", ErrReleaseNotFound, cmd.ServerID, cmd.Version)
		}
		return nil, err
	}
	return out, nil
}

func (s *Store) resolveMCPRevokeUnique(ctx context.Context, actor TrustedActor, roles []string,
	cmd RevokeMCPServerVersionCommand) ([]Revocation, error) {
	releases, err := queryReleasesByServerVersion(ctx, s.pool, cmd.ServerID, cmd.Version)
	if err != nil {
		return nil, err
	}
	if len(releases) == 0 {
		return nil, fmt.Errorf("%w: (%q, %q)", ErrReleaseNotFound, cmd.ServerID, cmd.Version)
	}
	out := make([]Revocation, 0, len(releases))
	for _, rel := range releases {
		revID := mcpRevocationID(cmd.RevocationID, rel.Manifest.Ref.ToolName)
		existing, found, err := queryRevocationByID(ctx, s.pool, revID)
		if err != nil {
			return nil, err
		}
		if !found {
			// A concurrent differing request revoked this target first.
			targetExisting, targetFound, targetErr := queryRevocationByTarget(ctx, s.pool,
				RevokeTargetRelease, string(rel.ReleaseID))
			if targetErr != nil {
				return nil, targetErr
			}
			if targetFound {
				return nil, &AlreadyRevokedError{
					TargetKind: RevokeTargetRelease, TargetID: string(rel.ReleaseID),
					RevocationID: targetExisting.RevocationID,
				}
			}
			return nil, conflict("revocation %q collides with an existing identity", cmd.RevocationID)
		}
		req := revokeRequest{
			revocationID: revID, targetKind: RevokeTargetRelease,
			targetID: string(rel.ReleaseID), reason: cmd.Reason,
		}
		if !revocationMatches(existing, actor, roles, req) {
			return nil, conflict("revocation %q already exists with different request fields", revID)
		}
		out = append(out, existing)
	}
	return out, nil
}

// MCPReleaseRecord is one MCP per-tool release fact with its derived
// lifecycle state. It is a read-only projection: availability is still decided
// by Authorize or AuthorizeCapability.
type MCPReleaseRecord struct {
	ReleaseID     contracts.ReleaseID `json:"release_id"`
	ServerID      string              `json:"server_id"`
	Version       string              `json:"version"`
	ToolName      string              `json:"tool_name"`
	ToolDigest    string              `json:"tool_digest"`
	ReleaseDigest string              `json:"release_digest"`
	SourceKind    string              `json:"source_kind"`
	Owner         string              `json:"owner"`
	Lifecycle     LifecycleState      `json:"lifecycle"`
}

const listMCPReleasesSQL = `
SELECT r.release_id, r.server_id, r.version, r.tool_name, r.tool_digest,
       r.release_digest, r.source_kind, r.owner,
       EXISTS (
           SELECT 1 FROM capability.revocations rv
           WHERE rv.target_kind = 'release' AND rv.target_id = r.release_id
       ) AS revoked
FROM capability.releases r
WHERE r.capability_type = 'mcp'
ORDER BY r.server_id ASC, r.version ASC, r.tool_name ASC, r.release_id ASC`

// ListMCPReleases returns every MCP per-tool release (active and revoked) in a
// deterministic order. With the MCP type flag off it refuses with
// ErrInvalidInput, matching the flag gate of every other MCP path.
func (s *Store) ListMCPReleases(ctx context.Context) ([]MCPReleaseRecord, error) {
	if !s.mcpTypeEnabled {
		return nil, invalidInput("capability_type %q is not enabled", CapabilityTypeMCP)
	}
	rows, err := s.pool.Query(ctx, listMCPReleasesSQL)
	if err != nil {
		return nil, fmt.Errorf("capability: list mcp releases: %w", err)
	}
	defer rows.Close()
	out := make([]MCPReleaseRecord, 0)
	for rows.Next() {
		var (
			rec                             MCPReleaseRecord
			releaseID, serverID, version    string
			toolName, toolDigest, relDigest string
			sourceKind, owner               string
			revoked                         bool
		)
		if err := rows.Scan(&releaseID, &serverID, &version, &toolName, &toolDigest,
			&relDigest, &sourceKind, &owner, &revoked); err != nil {
			return nil, fmt.Errorf("capability: scan mcp release: %w", err)
		}
		lifecycle := LifecycleActive
		if revoked {
			lifecycle = LifecycleRevoked
		}
		rec = MCPReleaseRecord{
			ReleaseID:     contracts.ReleaseID(releaseID),
			ServerID:      serverID,
			Version:       version,
			ToolName:      toolName,
			ToolDigest:    toolDigest,
			ReleaseDigest: relDigest,
			SourceKind:    sourceKind,
			Owner:         owner,
			Lifecycle:     lifecycle,
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: list mcp releases: %w", err)
	}
	return out, nil
}
