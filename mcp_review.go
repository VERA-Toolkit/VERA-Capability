// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// MCPReviewState aliases the closed derived state vocabulary owned by
// contracts: the state of one MCP release's latest review. Only
// MCPReviewStateApproved should be treated as reviewed for exposure;
// availability is still decided by Authorize/AuthorizeCapability.
type MCPReviewState = contracts.MCPReviewState

const (
	MCPReviewStateMissing    = contracts.MCPReviewStateMissing
	MCPReviewStateRejected   = contracts.MCPReviewStateRejected
	MCPReviewStateMismatched = contracts.MCPReviewStateMismatched
	MCPReviewStateExpired    = contracts.MCPReviewStateExpired
	MCPReviewStateMalformed  = contracts.MCPReviewStateMalformed
	MCPReviewStateApproved   = contracts.MCPReviewStateApproved
)

// MCPReleaseReviewRecord is one MCP per-tool release fact plus the derived
// state of its latest ReviewRecord (highest review_seq). It is a read-only
// additive projection over the existing append-only tables.
type MCPReleaseReviewRecord struct {
	ReleaseID     contracts.ReleaseID `json:"release_id"`
	ServerID      string              `json:"server_id"`
	Version       string              `json:"version"`
	ToolName      string              `json:"tool_name"`
	ToolDigest    string              `json:"tool_digest"`
	ReleaseDigest string              `json:"release_digest"`
	// SnapshotDigest is the server-level reviewed snapshot digest shared by
	// every per-tool release row of one server version. It is the same value
	// as ReleaseDigest, exposed under an explicit name for runtime snapshot
	// verification (instructions + complete tool list + per-tool descriptors).
	SnapshotDigest      string             `json:"snapshot_digest"`
	SourceKind          string             `json:"source_kind"`
	Owner               string             `json:"owner"`
	Lifecycle           LifecycleState     `json:"lifecycle"`
	ReviewID            contracts.ReviewID `json:"review_id,omitempty"`
	ReviewVerdict       string             `json:"review_verdict,omitempty"`
	ReviewReleaseDigest string             `json:"review_release_digest,omitempty"`
	ReviewToolDigest    string             `json:"review_tool_digest,omitempty"`
	ReviewValidUntil    *time.Time         `json:"review_valid_until,omitempty"`
	ReviewState         MCPReviewState     `json:"review_state"`
}

const listMCPReleaseReviewRecordsSQL = `
SELECT r.release_id, r.server_id, r.version, r.tool_name, r.tool_digest,
       r.release_digest, r.source_kind, r.owner,
       EXISTS (
           SELECT 1 FROM capability.revocations rv
           WHERE rv.target_kind = 'release' AND rv.target_id = r.release_id
       ) AS revoked,
       lr.review_id, lr.verdict, lr.release_digest, lr.tool_digest, lr.reviewer_actor, lr.valid_until,
       r.registered_by_actor
FROM capability.releases r
LEFT JOIN LATERAL (
    SELECT rv.review_id, rv.verdict, rv.release_digest, rv.tool_digest, rv.reviewer_actor, rv.valid_until
    FROM capability.reviews rv
    WHERE rv.release_id = r.release_id
    ORDER BY rv.review_seq DESC
    LIMIT 1
) lr ON true
WHERE r.capability_type = 'mcp'
ORDER BY r.server_id ASC, r.version ASC, r.tool_name ASC, r.release_id ASC`

// deriveMCPReviewState classifies the latest review of one release. A review
// with mismatched digests or a self-review is malformed; an approved review
// beyond valid_until is expired.
func deriveMCPReviewState(verdict, reviewReleaseDigest, reviewToolDigest, releaseDigest, toolDigest, reviewer, registrant string, validUntil *time.Time, now time.Time) MCPReviewState {
	if verdict == "" {
		return MCPReviewStateMissing
	}
	if reviewer != "" && reviewer == registrant {
		return MCPReviewStateMalformed
	}
	switch ReviewVerdict(verdict) {
	case VerdictRejected:
		return MCPReviewStateRejected
	case VerdictApproved:
	default:
		return MCPReviewStateMalformed
	}
	if reviewReleaseDigest != releaseDigest || reviewToolDigest != toolDigest {
		return MCPReviewStateMismatched
	}
	if validUntil != nil && !validUntil.After(now) {
		return MCPReviewStateExpired
	}
	return MCPReviewStateApproved
}

// ListMCPReleaseReviewStates returns every MCP per-tool release (active and
// revoked) with the derived state of its latest review, in deterministic
// order. It is additive to ListMCPReleases and shares its flag gate: with the
// MCP type flag off it refuses with ErrInvalidInput.
func (s *Store) ListMCPReleaseReviewStates(ctx context.Context) ([]MCPReleaseReviewRecord, error) {
	if !s.mcpTypeEnabled {
		return nil, invalidInput("capability_type %q is not enabled", CapabilityTypeMCP)
	}
	rows, err := s.pool.Query(ctx, listMCPReleaseReviewRecordsSQL)
	if err != nil {
		return nil, fmt.Errorf("capability: list mcp release review states: %w", err)
	}
	defer rows.Close()
	now := s.now().UTC()
	out := make([]MCPReleaseReviewRecord, 0)
	for rows.Next() {
		var (
			releaseID, serverID, version    string
			toolName, toolDigest, relDigest string
			sourceKind, owner               string
			registeredByActor               string
			revoked                         bool
			reviewID                        sql.NullString
			verdict                         sql.NullString
			reviewRelDigest                 sql.NullString
			reviewToolDigest                sql.NullString
			reviewerActor                   sql.NullString
			validUntil                      sql.NullTime
		)
		if err := rows.Scan(&releaseID, &serverID, &version, &toolName, &toolDigest,
			&relDigest, &sourceKind, &owner, &revoked,
			&reviewID, &verdict, &reviewRelDigest, &reviewToolDigest, &reviewerActor, &validUntil,
			&registeredByActor); err != nil {
			return nil, fmt.Errorf("capability: scan mcp release review state: %w", err)
		}
		lifecycle := LifecycleActive
		if revoked {
			lifecycle = LifecycleRevoked
		}
		var validPtr *time.Time
		if validUntil.Valid {
			v := validUntil.Time.UTC()
			validPtr = &v
		}
		rec := MCPReleaseReviewRecord{
			ReleaseID:           contracts.ReleaseID(releaseID),
			ServerID:            serverID,
			Version:             version,
			ToolName:            toolName,
			ToolDigest:          toolDigest,
			ReleaseDigest:       relDigest,
			SnapshotDigest:      relDigest,
			SourceKind:          sourceKind,
			Owner:               owner,
			Lifecycle:           lifecycle,
			ReviewID:            contracts.ReviewID(reviewID.String),
			ReviewVerdict:       verdict.String,
			ReviewReleaseDigest: reviewRelDigest.String,
			ReviewToolDigest:    reviewToolDigest.String,
			ReviewValidUntil:    validPtr,
			ReviewState: deriveMCPReviewState(verdict.String, reviewRelDigest.String, reviewToolDigest.String,
				relDigest, toolDigest, reviewerActor.String, registeredByActor, validPtr, now),
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: list mcp release review states: %w", err)
	}
	return out, nil
}
