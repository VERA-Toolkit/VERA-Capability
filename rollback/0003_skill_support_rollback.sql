-- SPDX-License-Identifier: Apache-2.0
-- Rollback for 0003_skill_support.sql. Not embedded in the forward migration set.
-- Refuses destructive downgrade when any skill fact or audit intent exists: the
-- append-only facts are never deleted by a rollback. On an empty skill schema
-- it drops only the additive objects (new tables, guards, cross-table collision
-- triggers on the v2 tables, and ledger row 3); v2 tool tables, constraints,
-- original triggers/functions and rows are untouched.

BEGIN;

-- Same-transaction exclusive lock: the non-empty check and every drop below
-- happen while concurrent skill writes are blocked; once the check sees an
-- empty schema no fact can be committed before the drops complete.
LOCK TABLE capability.skill_releases, capability.skill_reviews,
    capability.skill_grants, capability.skill_revocations,
    capability.skill_audit_outbox, capability.skill_audit_delivered
    IN ACCESS EXCLUSIVE MODE;

DO $rollback$
BEGIN
    IF to_regclass('capability.skill_releases') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_releases) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_releases is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
    IF to_regclass('capability.skill_reviews') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_reviews) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_reviews is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
    IF to_regclass('capability.skill_grants') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_grants) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_grants is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
    IF to_regclass('capability.skill_revocations') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_revocations) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_revocations is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
    IF to_regclass('capability.skill_audit_outbox') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_audit_outbox) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_audit_outbox is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
    IF to_regclass('capability.skill_audit_delivered') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM capability.skill_audit_delivered) THEN
            RAISE EXCEPTION 'capability rollback 0003 refused: skill_audit_delivered is not empty (non-destructive downgrade required)'
                USING ERRCODE = '2BP01';
        END IF;
    END IF;
END
$rollback$;

DROP TRIGGER IF EXISTS releases_guard_cross_collision ON capability.releases;
DROP TRIGGER IF EXISTS reviews_guard_cross_collision ON capability.reviews;
DROP TRIGGER IF EXISTS grants_guard_cross_collision ON capability.grants;
DROP TRIGGER IF EXISTS revocations_guard_cross_collision ON capability.revocations;
DROP FUNCTION IF EXISTS capability.guard_tool_release_cross_collision();
DROP FUNCTION IF EXISTS capability.guard_tool_review_cross_collision();
DROP FUNCTION IF EXISTS capability.guard_tool_grant_cross_collision();
DROP FUNCTION IF EXISTS capability.guard_tool_revocation_cross_collision();

DROP TABLE IF EXISTS capability.skill_audit_delivered;
DROP TABLE IF EXISTS capability.skill_audit_outbox;
DROP TABLE IF EXISTS capability.skill_revocations;
DROP TABLE IF EXISTS capability.skill_grants;
DROP TABLE IF EXISTS capability.skill_reviews;
DROP TABLE IF EXISTS capability.skill_releases;
DROP FUNCTION IF EXISTS capability.guard_skill_release_insert();
DROP FUNCTION IF EXISTS capability.guard_skill_review_insert();
DROP FUNCTION IF EXISTS capability.guard_skill_grant_insert();
DROP FUNCTION IF EXISTS capability.guard_skill_revocation_insert();
DELETE FROM capability.schema_migrations WHERE version = 3 AND name = 'skill_support';

COMMIT;
