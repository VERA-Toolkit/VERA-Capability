// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"fmt"
)

// listSkillReleasesSQL reads every skill release fact with its derived
// lifecycle. It is a single statement over the existing append-only tables:
// no new table, column or state is introduced, and the rows are the same
// authority facts the authorization read path consults.
const listSkillReleasesSQL = `
SELECT r.capability_id, r.version, r.tool_digest, r.source_kind,
       EXISTS (
           SELECT 1 FROM capability.revocations rv
           WHERE rv.target_kind = 'release' AND rv.target_id = r.release_id
       ) AS revoked
FROM capability.releases r
WHERE r.capability_type = 'skill'
ORDER BY r.capability_id ASC, r.version ASC, r.release_id ASC`

// ListSkillReleases returns every skill release (active and revoked) in a
// deterministic bounded order (capability_id, version, release_id). The
// lifecycle is derived from the append-only revocation facts exactly like the
// authorization decision path. It is read-only, carries no body content and
// grants nothing: availability is still decided by AuthorizeCapability. With
// the skill type flag off it refuses with ErrInvalidInput, matching the flag
// gate of every other skill path.
func (s *Store) ListSkillReleases(ctx context.Context) ([]SkillAsset, error) {
	if !s.skillTypeEnabled {
		return nil, invalidInput("capability_type %q is not enabled", CapabilityTypeSkill)
	}
	rows, err := s.pool.Query(ctx, listSkillReleasesSQL)
	if err != nil {
		return nil, fmt.Errorf("capability: list skill releases: %w", err)
	}
	defer rows.Close()
	assets := make([]SkillAsset, 0)
	for rows.Next() {
		var (
			name, version, digest, sourceKind string
			revoked                           bool
		)
		if err := rows.Scan(&name, &version, &digest, &sourceKind, &revoked); err != nil {
			return nil, fmt.Errorf("capability: scan skill release: %w", err)
		}
		lifecycle := LifecycleActive
		if revoked {
			lifecycle = LifecycleRevoked
		}
		assets = append(assets, SkillAsset{
			Name:       name,
			Version:    version,
			BodyDigest: digest,
			Source:     SkillSource(sourceKind),
			Lifecycle:  lifecycle,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: list skill releases: %w", err)
	}
	return assets, nil
}
