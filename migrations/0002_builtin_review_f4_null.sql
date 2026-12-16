-- SPDX-License-Identifier: Apache-2.0
-- 0002_builtin_review_f4_null.sql
--
-- First-slice builtin ReviewRecords store the F4-only metadata columns as
-- explicit SQL NULL. Future non-builtin sources can relax this constraint in a
-- new additive migration when they actually populate those columns.

ALTER TABLE capability.reviews
    ADD CONSTRAINT reviews_builtin_f4_null CHECK (
        source_kind <> 'builtin' OR (
            asset_digest IS NULL
            AND asset_snapshot_ref IS NULL
            AND supplier_ref IS NULL
            AND transport_kind IS NULL
            AND credential_ref IS NULL
            AND conditions IS NULL
        )
    );
