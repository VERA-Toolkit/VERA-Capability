-- SPDX-License-Identifier: Apache-2.0
-- 0003_skill_capability_type.sql
--
-- Additive extension of the capability schema to accept the skill asset type
-- alongside tool. Existing tool facts and their invariants are preserved: the
-- relaxed checks only admit the paired
-- (capability_type = 'skill', source_kind = 'department') rows, and the grant
-- guard keeps per-type sub_key exactness at the database level.
--
-- For skill rows the existing single-asset columns carry the neutral asset
-- identity: capability_id = tool_name = asset name, tool_digest = content
-- addressed body digest, and server_id = origin namespace. The natural keys
-- (server_id, version, tool_name) and (capability_type, capability_id, version)
-- and the grants foreign key therefore keep working unchanged for both types.

ALTER TABLE capability.releases
    DROP CONSTRAINT releases_capability_type_tool,
    ADD CONSTRAINT releases_capability_type_closed
        CHECK (capability_type IN ('tool', 'skill'));

ALTER TABLE capability.releases
    DROP CONSTRAINT releases_source_kind_builtin,
    ADD CONSTRAINT releases_source_kind_closed CHECK (
        (capability_type = 'tool' AND source_kind = 'builtin')
        OR (capability_type = 'skill' AND source_kind = 'department')
    );

ALTER TABLE capability.reviews
    DROP CONSTRAINT reviews_source_kind_builtin,
    ADD CONSTRAINT reviews_source_kind_closed
        CHECK (source_kind IN ('builtin', 'department'));

ALTER TABLE capability.grants
    DROP CONSTRAINT grants_sub_key_exact,
    ADD CONSTRAINT grants_sub_key_shape
        CHECK (sub_key = 'tool:' || tool_name OR sub_key = 'skill:' || tool_name);

-- A grant must carry the exact sub_key prefix of the release it references
-- ('tool:<name>' for tool releases, 'skill:<name>' for skill releases). The
-- CHECK above only sees the grant row; this trigger binds the prefix to the
-- referenced release's capability_type.
CREATE FUNCTION capability.guard_grant_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    rel_type text;
BEGIN
    SELECT r.capability_type INTO rel_type
      FROM capability.releases r
     WHERE r.server_id = NEW.server_id
       AND r.version = NEW.version
       AND r.tool_name = NEW.tool_name;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'capability.grants: release (%, %, %) does not exist',
            NEW.server_id, NEW.version, NEW.tool_name
            USING ERRCODE = '23503';
    END IF;

    IF NEW.sub_key <> rel_type || ':' || NEW.tool_name THEN
        RAISE EXCEPTION 'capability.grants: sub_key % does not match % release %',
            NEW.sub_key, rel_type, NEW.tool_name
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER grants_guard_insert
    BEFORE INSERT ON capability.grants
    FOR EACH ROW EXECUTE FUNCTION capability.guard_grant_insert();
