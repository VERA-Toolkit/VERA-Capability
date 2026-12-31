-- SPDX-License-Identifier: Apache-2.0
-- 0004_mcp_capability_type.sql
--
-- Additive extension of the capability schema to accept the MCP capability
-- type alongside tool and skill. Existing tool and skill facts and their
-- invariants are preserved: the relaxed checks only admit paired
-- (capability_type = 'mcp', source_kind in ('operations', 'supplier')) rows.
--
-- For MCP rows one registered server release expands into per-tool release
-- rows sharing the same release_digest (the reviewed server snapshot digest).
-- The neutral capability identity for an MCP row is
-- capability_id = server_id || ':' || tool_name, keeping the existing
-- capability-version natural key unique across servers while
-- (server_id, version, tool_name) stays the per-tool natural key used by
-- grants. The grant sub_key shape gains the 'mcp:' prefix and the existing
-- grant guard trigger already pins sub_key = release_type || ':' || tool_name.

ALTER TABLE capability.releases
    DROP CONSTRAINT releases_capability_type_closed,
    ADD CONSTRAINT releases_capability_type_closed
        CHECK (capability_type IN ('tool', 'skill', 'mcp'));

ALTER TABLE capability.releases
    DROP CONSTRAINT releases_source_kind_closed,
    ADD CONSTRAINT releases_source_kind_closed CHECK (
        (capability_type = 'tool' AND source_kind = 'builtin')
        OR (capability_type = 'skill' AND source_kind = 'department')
        OR (capability_type = 'mcp' AND source_kind IN ('operations', 'supplier'))
    );

ALTER TABLE capability.releases
    DROP CONSTRAINT releases_capability_id_is_tool_name,
    ADD CONSTRAINT releases_capability_id_shape CHECK (
        (capability_type IN ('tool', 'skill') AND capability_id = tool_name)
        OR (capability_type = 'mcp' AND capability_id = server_id || ':' || tool_name)
    );

ALTER TABLE capability.reviews
    DROP CONSTRAINT reviews_source_kind_closed,
    ADD CONSTRAINT reviews_source_kind_closed
        CHECK (source_kind IN ('builtin', 'department', 'operations', 'supplier'));

ALTER TABLE capability.reviews
    ADD CONSTRAINT reviews_mcp_snapshot_bound CHECK (
        source_kind NOT IN ('operations', 'supplier')
        OR (asset_snapshot_ref IS NOT NULL AND btrim(asset_snapshot_ref) <> '')
    );

ALTER TABLE capability.grants
    DROP CONSTRAINT grants_sub_key_shape,
    ADD CONSTRAINT grants_sub_key_shape CHECK (
        sub_key = 'tool:' || tool_name
        OR sub_key = 'skill:' || tool_name
        OR sub_key = 'mcp:' || tool_name
    );
