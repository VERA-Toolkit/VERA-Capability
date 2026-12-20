-- SPDX-License-Identifier: Apache-2.0
-- 0003_skill_support.sql
--
-- Pure additive SL2-b skill authority facts. The v2 tool tables, constraints,
-- triggers and functions are NEVER altered here. Skill releases/reviews/grants/
-- revocations live in their own tables with their own guards. Rollback removes
-- only these new objects and ledger row 3 (see rollback/0003_skill_support_rollback.sql).

CREATE TABLE capability.skill_releases (
    release_id             text        NOT NULL,
    skill_id               text        NOT NULL,
    version                text        NOT NULL,
    server_id              text        NOT NULL,
    skill_digest           text        NOT NULL,
    owner                  text        NOT NULL,
    supplier               text        NOT NULL,
    source_uri             text        NOT NULL,
    source_kind            text        NOT NULL,
    scan_rule_version      text        NOT NULL,
    scan_verdict           text        NOT NULL,
    scan_evidence_digest   text        NOT NULL,
    skill_manifest         jsonb       NOT NULL,
    display_alias          text        NULL,
    registered_by_actor    text        NOT NULL,
    registered_by_roles    text[]      NOT NULL,
    registered_at          timestamptz NOT NULL,
    CONSTRAINT skill_releases_pk PRIMARY KEY (release_id),
    CONSTRAINT skill_releases_natural_key UNIQUE (server_id, version, skill_id),
    CONSTRAINT skill_releases_digest_key UNIQUE (server_id, version, skill_id, skill_digest),
    CONSTRAINT skill_releases_id_nonblank CHECK (btrim(release_id) <> ''),
    CONSTRAINT skill_releases_skill_id_nonblank CHECK (btrim(skill_id) <> ''),
    CONSTRAINT skill_releases_version_nonblank CHECK (btrim(version) <> ''),
    CONSTRAINT skill_releases_server_nonblank CHECK (btrim(server_id) <> ''),
    CONSTRAINT skill_releases_digest_shape CHECK (skill_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT skill_releases_owner_nonblank CHECK (btrim(owner) <> ''),
    CONSTRAINT skill_releases_supplier_nonblank CHECK (btrim(supplier) <> ''),
    CONSTRAINT skill_releases_source_nonblank CHECK (btrim(source_uri) <> ''),
    CONSTRAINT skill_releases_source_kind_local CHECK (source_kind = 'local'),
    CONSTRAINT skill_releases_scan_rule_nonblank CHECK (btrim(scan_rule_version) <> ''),
    CONSTRAINT skill_releases_scan_verdict_closed CHECK (scan_verdict IN ('clean', 'annotated')),
    CONSTRAINT skill_releases_scan_digest_shape CHECK (scan_evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT skill_releases_alias_bounded CHECK (
        display_alias IS NULL OR octet_length(display_alias) BETWEEN 1 AND 64
    ),
    CONSTRAINT skill_releases_registrar_nonblank CHECK (btrim(registered_by_actor) <> ''),
    CONSTRAINT skill_releases_registrar_role CHECK ('capability-registrar' = ANY (registered_by_roles))
);

CREATE INDEX skill_releases_lookup_idx
    ON capability.skill_releases (server_id, version, skill_id, skill_digest);

CREATE TABLE capability.skill_reviews (
    review_seq           bigint      GENERATED ALWAYS AS IDENTITY,
    review_id            text        NOT NULL,
    release_id           text        NOT NULL,
    release_digest       text        NOT NULL,
    tool_digest          text        NOT NULL,
    asset_digest         text        NOT NULL,
    asset_snapshot_ref   text        NULL,
    source_kind          text        NOT NULL,
    owner                text        NOT NULL,
    supplier_ref         text        NULL,
    transport_kind       text        NULL,
    credential_ref       text        NULL,
    reviewer_actor       text        NOT NULL,
    reviewer_roles       text[]      NOT NULL,
    verdict              text        NOT NULL,
    rule_version         text        NOT NULL,
    evidence_digest      text        NOT NULL,
    conditions           text        NULL,
    valid_until          timestamptz NULL,
    supersedes_review_id text        NULL,
    reviewed_at          timestamptz NOT NULL,
    CONSTRAINT skill_reviews_pk PRIMARY KEY (review_seq),
    CONSTRAINT skill_reviews_review_id_key UNIQUE (review_id),
    CONSTRAINT skill_reviews_release_fk FOREIGN KEY (release_id)
        REFERENCES capability.skill_releases (release_id),
    CONSTRAINT skill_reviews_supersedes_fk FOREIGN KEY (supersedes_review_id)
        REFERENCES capability.skill_reviews (review_id),
    CONSTRAINT skill_reviews_review_id_nonblank CHECK (btrim(review_id) <> ''),
    CONSTRAINT skill_reviews_release_id_nonblank CHECK (btrim(release_id) <> ''),
    CONSTRAINT skill_reviews_digests_shape CHECK (
        release_digest ~ '^sha256:[0-9a-f]{64}$'
        AND tool_digest ~ '^sha256:[0-9a-f]{64}$'
        AND asset_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT skill_reviews_source_kind_local CHECK (source_kind = 'local'),
    CONSTRAINT skill_reviews_owner_nonblank CHECK (btrim(owner) <> ''),
    CONSTRAINT skill_reviews_reviewer_nonblank CHECK (btrim(reviewer_actor) <> ''),
    CONSTRAINT skill_reviews_reviewer_role CHECK ('capability-reviewer' = ANY (reviewer_roles)),
    CONSTRAINT skill_reviews_verdict_closed CHECK (verdict IN ('approved', 'rejected')),
    CONSTRAINT skill_reviews_rule_nonblank CHECK (btrim(rule_version) <> ''),
    CONSTRAINT skill_reviews_evidence_nonblank CHECK (btrim(evidence_digest) <> ''),
    CONSTRAINT skill_reviews_supersedes_not_self CHECK (
        supersedes_review_id IS NULL OR supersedes_review_id <> review_id
    )
);

CREATE INDEX skill_reviews_effective_idx
    ON capability.skill_reviews (release_id, review_seq DESC);

CREATE TABLE capability.skill_grants (
    grant_id         text        NOT NULL,
    subject_kind     text        NOT NULL,
    subject          text        NOT NULL,
    scope            text        NOT NULL,
    server_id        text        NOT NULL,
    version          text        NOT NULL,
    skill_id         text        NOT NULL,
    skill_digest     text        NOT NULL,
    sub_key          text        NOT NULL,
    granted_by_actor text        NOT NULL,
    granted_by_roles text[]      NOT NULL,
    granted_at       timestamptz NOT NULL,
    CONSTRAINT skill_grants_pk PRIMARY KEY (grant_id),
    CONSTRAINT skill_grants_release_fk FOREIGN KEY (server_id, version, skill_id, skill_digest)
        REFERENCES capability.skill_releases (server_id, version, skill_id, skill_digest),
    CONSTRAINT skill_grants_grant_id_nonblank CHECK (btrim(grant_id) <> ''),
    CONSTRAINT skill_grants_subject_kind_closed CHECK (subject_kind IN ('actor', 'role')),
    CONSTRAINT skill_grants_subject_exact CHECK (
        btrim(subject) <> '' AND position('*' in subject) = 0 AND position('?' in subject) = 0
    ),
    CONSTRAINT skill_grants_subject_bounded CHECK (octet_length(subject) BETWEEN 1 AND 255),
    CONSTRAINT skill_grants_scope_exact CHECK (
        btrim(scope) <> '' AND position('*' in scope) = 0 AND position('?' in scope) = 0
    ),
    CONSTRAINT skill_grants_scope_bounded CHECK (octet_length(scope) BETWEEN 1 AND 1024),
    CONSTRAINT skill_grants_server_nonblank CHECK (btrim(server_id) <> ''),
    CONSTRAINT skill_grants_version_nonblank CHECK (btrim(version) <> ''),
    CONSTRAINT skill_grants_skill_nonblank CHECK (btrim(skill_id) <> ''),
    CONSTRAINT skill_grants_digest_shape CHECK (skill_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT skill_grants_sub_key_empty CHECK (sub_key = ''),
    CONSTRAINT skill_grants_grantor_nonblank CHECK (btrim(granted_by_actor) <> ''),
    CONSTRAINT skill_grants_grantor_role CHECK ('capability-grantor' = ANY (granted_by_roles)),
    CONSTRAINT skill_grants_no_actor_self_grant CHECK (
        NOT (subject_kind = 'actor' AND granted_by_actor = subject)
    ),
    CONSTRAINT skill_grants_no_role_self_grant CHECK (
        NOT (subject_kind = 'role' AND subject = ANY (granted_by_roles))
    )
);

CREATE INDEX skill_grants_lookup_idx
    ON capability.skill_grants (server_id, version, skill_id, skill_digest, sub_key, scope);
CREATE INDEX skill_grants_subject_lookup_idx
    ON capability.skill_grants (subject_kind, subject, scope);

CREATE TABLE capability.skill_revocations (
    revocation_id text        NOT NULL,
    target_kind   text        NOT NULL,
    target_id     text        NOT NULL,
    actor         text        NOT NULL,
    actor_roles   text[]      NOT NULL,
    reason        text        NOT NULL,
    revoked_at    timestamptz NOT NULL,
    CONSTRAINT skill_revocations_pk PRIMARY KEY (revocation_id),
    CONSTRAINT skill_revocations_target_key UNIQUE (target_kind, target_id),
    CONSTRAINT skill_revocations_id_nonblank CHECK (btrim(revocation_id) <> ''),
    CONSTRAINT skill_revocations_target_kind_closed CHECK (target_kind IN ('release', 'grant')),
    CONSTRAINT skill_revocations_target_id_nonblank CHECK (btrim(target_id) <> ''),
    CONSTRAINT skill_revocations_actor_nonblank CHECK (btrim(actor) <> ''),
    CONSTRAINT skill_revocations_revoker_role CHECK ('capability-revoker' = ANY (actor_roles)),
    CONSTRAINT skill_revocations_reason_bounded CHECK (
        btrim(reason) <> '' AND octet_length(reason) <= 1024
    )
);

-- Durable audit intents (append-only outbox) and their append-only delivery
-- receipts. Skill governance facts and the audit intent are inserted in the
-- same transaction; delivery to the single sink is idempotent by event_id.
CREATE TABLE capability.skill_audit_outbox (
    seq        bigint      GENERATED ALWAYS AS IDENTITY,
    event_id   uuid        NOT NULL,
    event      jsonb       NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT skill_audit_outbox_pk PRIMARY KEY (event_id),
    CONSTRAINT skill_audit_outbox_event_object CHECK (jsonb_typeof(event) = 'object'),
    CONSTRAINT skill_audit_outbox_event_bounded CHECK (octet_length(event::text) <= 16384)
);

CREATE INDEX skill_audit_outbox_seq_idx
    ON capability.skill_audit_outbox (seq);

CREATE TABLE capability.skill_audit_delivered (
    event_id     uuid        NOT NULL,
    delivered_at timestamptz NOT NULL,
    CONSTRAINT skill_audit_delivered_pk PRIMARY KEY (event_id),
    CONSTRAINT skill_audit_delivered_outbox_fk FOREIGN KEY (event_id)
        REFERENCES capability.skill_audit_outbox (event_id)
);

CREATE TRIGGER skill_audit_outbox_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_audit_outbox
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_audit_outbox_reject_truncate
    BEFORE TRUNCATE ON capability.skill_audit_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_audit_delivered_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_audit_delivered
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_audit_delivered_reject_truncate
    BEFORE TRUNCATE ON capability.skill_audit_delivered
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

CREATE FUNCTION capability.guard_skill_release_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    m jsonb := NEW.skill_manifest;
BEGIN
    IF m IS NULL OR jsonb_typeof(m) <> 'object' THEN
        RAISE EXCEPTION 'capability.skill_releases: manifest must be an object'
            USING ERRCODE = '23514';
    END IF;
    IF coalesce(m->>'skill_id', '') <> NEW.skill_id
       OR coalesce(m->>'version', '') <> NEW.version
       OR coalesce(m->>'owner', '') <> NEW.owner
       OR coalesce(m->>'supplier', '') <> NEW.supplier
       OR coalesce(m->>'source_uri', '') <> NEW.source_uri
       OR coalesce(m->'scan'->>'rule_version', '') <> NEW.scan_rule_version
       OR coalesce(m->'scan'->>'verdict', '') <> NEW.scan_verdict
       OR coalesce(m->'scan'->>'evidence_digest', '') <> NEW.scan_evidence_digest THEN
        RAISE EXCEPTION 'capability.skill_releases: manifest fields must match the stored columns'
            USING ERRCODE = '23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-id:' || NEW.release_id, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-natural:' || NEW.server_id || E'\x1f' || NEW.version || E'\x1f' || NEW.skill_id, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-version:skill' || E'\x1f' || NEW.skill_id || E'\x1f' || NEW.version, 0));
    IF EXISTS (
        SELECT 1 FROM capability.releases o
         WHERE o.release_id = NEW.release_id
            OR (o.server_id = NEW.server_id AND o.version = NEW.version AND o.tool_name = NEW.skill_id)
            OR (o.capability_type = 'skill' AND o.capability_id = NEW.skill_id AND o.version = NEW.version)
    ) THEN
        RAISE EXCEPTION 'capability.skill_releases: cross-table release identity collides with a tool release'
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER skill_releases_guard_insert
    BEFORE INSERT ON capability.skill_releases
    FOR EACH ROW EXECUTE FUNCTION capability.guard_skill_release_insert();

CREATE FUNCTION capability.guard_skill_review_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    rel_actor   text;
    rel_digest  text;
    rel_owner   text;
    rel_supplier text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:review-id:' || NEW.review_id, 0));
    IF EXISTS (SELECT 1 FROM capability.reviews o WHERE o.review_id = NEW.review_id) THEN
        RAISE EXCEPTION 'capability.skill_reviews: review_id collides with a tool review'
            USING ERRCODE = '23505';
    END IF;
    SELECT r.registered_by_actor, r.skill_digest, r.owner, r.supplier
      INTO rel_actor, rel_digest, rel_owner, rel_supplier
      FROM capability.skill_releases r
     WHERE r.release_id = NEW.release_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'capability.skill_reviews: release % does not exist', NEW.release_id
            USING ERRCODE = '23503';
    END IF;
    IF NEW.reviewer_actor = rel_actor THEN
        RAISE EXCEPTION 'capability.skill_reviews: reviewer_actor must differ from the release registrant'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.release_digest <> rel_digest OR NEW.tool_digest <> rel_digest
       OR NEW.asset_digest <> rel_digest THEN
        RAISE EXCEPTION 'capability.skill_reviews: review digests must bind the skill manifest digest'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.source_kind <> 'local' OR NEW.owner <> rel_owner THEN
        RAISE EXCEPTION 'capability.skill_reviews: source_kind/owner must match the skill release'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.supplier_ref IS NOT NULL AND NEW.supplier_ref <> rel_supplier THEN
        RAISE EXCEPTION 'capability.skill_reviews: supplier_ref must match the skill release supplier'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.supersedes_review_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM capability.skill_reviews r
         WHERE r.review_id = NEW.supersedes_review_id
           AND r.release_id = NEW.release_id
    ) THEN
        RAISE EXCEPTION 'capability.skill_reviews: supersedes_review_id must name a review of the same skill release'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER skill_reviews_guard_insert
    BEFORE INSERT ON capability.skill_reviews
    FOR EACH ROW EXECUTE FUNCTION capability.guard_skill_review_insert();

CREATE FUNCTION capability.guard_skill_grant_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    rel_actor    text;
    rel_digest   text;
    rev_id       text;
    rev_actor    text;
    rev_verdict  text;
    rev_valid    timestamptz;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:grant-id:' || NEW.grant_id, 0));
    IF EXISTS (SELECT 1 FROM capability.grants o WHERE o.grant_id = NEW.grant_id) THEN
        RAISE EXCEPTION 'capability.skill_grants: grant_id collides with a tool grant'
            USING ERRCODE = '23505';
    END IF;
    SELECT r.registered_by_actor, r.skill_digest
      INTO rel_actor, rel_digest
      FROM capability.skill_releases r
     WHERE r.server_id = NEW.server_id
       AND r.version = NEW.version
       AND r.skill_id = NEW.skill_id
       AND r.skill_digest = NEW.skill_digest;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'capability.skill_grants: skill release does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.granted_by_actor = rel_actor THEN
        RAISE EXCEPTION 'capability.skill_grants: grantor must differ from the release registrant'
            USING ERRCODE = '23514';
    END IF;
    SELECT r.review_id, r.reviewer_actor, r.verdict, r.valid_until
      INTO rev_id, rev_actor, rev_verdict, rev_valid
      FROM capability.skill_reviews r
     WHERE r.release_id = (SELECT release_id FROM capability.skill_releases
                           WHERE server_id = NEW.server_id AND version = NEW.version
                             AND skill_id = NEW.skill_id AND skill_digest = NEW.skill_digest)
     ORDER BY r.review_seq DESC
     LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'capability.skill_grants: independent approved review is required'
            USING ERRCODE = '23514';
    END IF;
    IF rev_verdict <> 'approved' THEN
        RAISE EXCEPTION 'capability.skill_grants: effective review is not approved'
            USING ERRCODE = '23514';
    END IF;
    IF rev_valid IS NOT NULL AND NEW.granted_at >= rev_valid THEN
        RAISE EXCEPTION 'capability.skill_grants: effective review is expired'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.granted_by_actor = rev_actor THEN
        RAISE EXCEPTION 'capability.skill_grants: grantor must differ from the approving reviewer'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.sub_key <> '' THEN
        RAISE EXCEPTION 'capability.skill_grants: skill sub_key must be empty'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER skill_grants_guard_insert
    BEFORE INSERT ON capability.skill_grants
    FOR EACH ROW EXECUTE FUNCTION capability.guard_skill_grant_insert();

CREATE FUNCTION capability.guard_skill_revocation_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:revocation-id:' || NEW.revocation_id, 0));
    IF EXISTS (SELECT 1 FROM capability.revocations o WHERE o.revocation_id = NEW.revocation_id) THEN
        RAISE EXCEPTION 'capability.skill_revocations: revocation_id collides with a tool revocation'
            USING ERRCODE = '23505';
    END IF;
    IF NEW.target_kind = 'release' THEN
        IF NOT EXISTS (SELECT 1 FROM capability.skill_releases WHERE release_id = NEW.target_id) THEN
            RAISE EXCEPTION 'capability.skill_revocations: release % does not exist', NEW.target_id
                USING ERRCODE = '23503';
        END IF;
    ELSIF NEW.target_kind = 'grant' THEN
        IF NOT EXISTS (SELECT 1 FROM capability.skill_grants WHERE grant_id = NEW.target_id) THEN
            RAISE EXCEPTION 'capability.skill_revocations: grant % does not exist', NEW.target_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER skill_revocations_guard_insert
    BEFORE INSERT ON capability.skill_revocations
    FOR EACH ROW EXECUTE FUNCTION capability.guard_skill_revocation_insert();

CREATE TRIGGER skill_releases_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_releases
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_releases_reject_truncate
    BEFORE TRUNCATE ON capability.skill_releases
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_reviews_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_reviews
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_reviews_reject_truncate
    BEFORE TRUNCATE ON capability.skill_reviews
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_grants_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_grants
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_grants_reject_truncate
    BEFORE TRUNCATE ON capability.skill_grants
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_revocations_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.skill_revocations
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER skill_revocations_reject_truncate
    BEFORE TRUNCATE ON capability.skill_revocations
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

-- Cross-table identity guards on the v2 tool tables. These are strictly
-- additive BEFORE INSERT triggers: the original v2 tables, constraints,
-- functions and rows are not altered and the guards are dropped by rollback.
-- Both sides take the same transaction-scoped advisory locks, so concurrent
-- inserts cannot both observe a collision-free snapshot.
CREATE FUNCTION capability.guard_tool_release_cross_collision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-id:' || NEW.release_id, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-natural:' || NEW.server_id || E'\x1f' || NEW.version || E'\x1f' || NEW.tool_name, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:release-version:' || NEW.capability_type || E'\x1f' || NEW.capability_id || E'\x1f' || NEW.version, 0));
    IF EXISTS (
        SELECT 1 FROM capability.skill_releases s
         WHERE s.release_id = NEW.release_id
            OR (s.server_id = NEW.server_id AND s.version = NEW.version AND s.skill_id = NEW.tool_name)
            OR (NEW.capability_type = 'skill' AND s.version = NEW.version AND s.skill_id = NEW.capability_id)
    ) THEN
        RAISE EXCEPTION 'capability.releases: cross-table release identity collides with a skill release'
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER releases_guard_cross_collision
    BEFORE INSERT ON capability.releases
    FOR EACH ROW EXECUTE FUNCTION capability.guard_tool_release_cross_collision();

CREATE FUNCTION capability.guard_tool_review_cross_collision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:review-id:' || NEW.review_id, 0));
    IF EXISTS (SELECT 1 FROM capability.skill_reviews s WHERE s.review_id = NEW.review_id) THEN
        RAISE EXCEPTION 'capability.reviews: review_id collides with a skill review'
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER reviews_guard_cross_collision
    BEFORE INSERT ON capability.reviews
    FOR EACH ROW EXECUTE FUNCTION capability.guard_tool_review_cross_collision();

CREATE FUNCTION capability.guard_tool_grant_cross_collision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:grant-id:' || NEW.grant_id, 0));
    IF EXISTS (SELECT 1 FROM capability.skill_grants s WHERE s.grant_id = NEW.grant_id) THEN
        RAISE EXCEPTION 'capability.grants: grant_id collides with a skill grant'
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER grants_guard_cross_collision
    BEFORE INSERT ON capability.grants
    FOR EACH ROW EXECUTE FUNCTION capability.guard_tool_grant_cross_collision();

CREATE FUNCTION capability.guard_tool_revocation_cross_collision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('capability.cross:revocation-id:' || NEW.revocation_id, 0));
    IF EXISTS (SELECT 1 FROM capability.skill_revocations s WHERE s.revocation_id = NEW.revocation_id) THEN
        RAISE EXCEPTION 'capability.revocations: revocation_id collides with a skill revocation'
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER revocations_guard_cross_collision
    BEFORE INSERT ON capability.revocations
    FOR EACH ROW EXECUTE FUNCTION capability.guard_tool_revocation_cross_collision();

REVOKE ALL PRIVILEGES ON TABLE
    capability.skill_releases, capability.skill_reviews, capability.skill_grants, capability.skill_revocations,
    capability.skill_audit_outbox, capability.skill_audit_delivered
    FROM PUBLIC;
