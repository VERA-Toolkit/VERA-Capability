-- SPDX-License-Identifier: Apache-2.0
-- 0001_capability_schema.sql
--
-- First-slice facts of the independent capability authority.
-- Schema, tables and triggers are owned by the vera-capability migrator and are
-- deliberately not part of agent.schema_migrations.
--
-- Every fact table is append-only. The app role is granted SELECT and INSERT
-- only (see Migrator.GrantAppRole); the triggers below are the second line of
-- defence and reject UPDATE / DELETE / TRUNCATE for every role, including the
-- table owner and any role that was accidentally granted wider privileges.

CREATE TABLE capability.releases (
    release_id          text        NOT NULL,
    capability_type     text        NOT NULL,
    capability_id       text        NOT NULL,
    version             text        NOT NULL,
    server_id           text        NOT NULL,
    tool_name           text        NOT NULL,
    tool_digest         text        NOT NULL,
    release_digest      text        NOT NULL,
    source_kind         text        NOT NULL,
    owner               text        NOT NULL,
    display_alias       text        NULL,
    registered_by_actor text        NOT NULL,
    registered_by_roles text[]      NOT NULL,
    registered_at       timestamptz NOT NULL,
    CONSTRAINT releases_pk PRIMARY KEY (release_id),
    CONSTRAINT releases_id_nonblank CHECK (btrim(release_id) <> ''),
    CONSTRAINT releases_capability_type_tool CHECK (capability_type = 'tool'),
    CONSTRAINT releases_capability_id_nonblank CHECK (btrim(capability_id) <> ''),
    CONSTRAINT releases_capability_id_is_tool_name CHECK (capability_id = tool_name),
    CONSTRAINT releases_version_nonblank CHECK (btrim(version) <> ''),
    CONSTRAINT releases_server_id_nonblank CHECK (btrim(server_id) <> ''),
    CONSTRAINT releases_tool_name_nonblank CHECK (btrim(tool_name) <> ''),
    CONSTRAINT releases_tool_digest_nonblank CHECK (btrim(tool_digest) <> ''),
    CONSTRAINT releases_release_digest_nonblank CHECK (btrim(release_digest) <> ''),
    CONSTRAINT releases_source_kind_builtin CHECK (source_kind = 'builtin'),
    CONSTRAINT releases_owner_nonblank CHECK (btrim(owner) <> ''),
    CONSTRAINT releases_alias_bounded CHECK (
        display_alias IS NULL OR octet_length(display_alias) BETWEEN 1 AND 64
    ),
    CONSTRAINT releases_registered_by_actor_nonblank CHECK (btrim(registered_by_actor) <> ''),
    CONSTRAINT releases_registrar_role CHECK (
        'capability-registrar' = ANY (registered_by_roles)
    ),
    CONSTRAINT releases_natural_key UNIQUE (server_id, version, tool_name),
    CONSTRAINT releases_capability_version_key UNIQUE (capability_type, capability_id, version)
);

CREATE INDEX releases_lookup_idx
    ON capability.releases (server_id, version, tool_name, tool_digest);

CREATE TABLE capability.reviews (
    review_seq           bigint      GENERATED ALWAYS AS IDENTITY,
    review_id            text        NOT NULL,
    release_id           text        NOT NULL,
    release_digest       text        NOT NULL,
    tool_digest          text        NOT NULL,
    asset_digest         text        NULL,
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
    CONSTRAINT reviews_pk PRIMARY KEY (review_seq),
    CONSTRAINT reviews_review_id_key UNIQUE (review_id),
    CONSTRAINT reviews_release_fk FOREIGN KEY (release_id)
        REFERENCES capability.releases (release_id),
    CONSTRAINT reviews_supersedes_fk FOREIGN KEY (supersedes_review_id)
        REFERENCES capability.reviews (review_id),
    CONSTRAINT reviews_review_id_nonblank CHECK (btrim(review_id) <> ''),
    CONSTRAINT reviews_release_id_nonblank CHECK (btrim(release_id) <> ''),
    CONSTRAINT reviews_release_digest_nonblank CHECK (btrim(release_digest) <> ''),
    CONSTRAINT reviews_tool_digest_nonblank CHECK (btrim(tool_digest) <> ''),
    CONSTRAINT reviews_source_kind_builtin CHECK (source_kind = 'builtin'),
    CONSTRAINT reviews_owner_nonblank CHECK (btrim(owner) <> ''),
    CONSTRAINT reviews_reviewer_actor_nonblank CHECK (btrim(reviewer_actor) <> ''),
    CONSTRAINT reviews_reviewer_role CHECK ('capability-reviewer' = ANY (reviewer_roles)),
    CONSTRAINT reviews_verdict_closed CHECK (verdict IN ('approved', 'rejected')),
    CONSTRAINT reviews_rule_version_nonblank CHECK (btrim(rule_version) <> ''),
    CONSTRAINT reviews_evidence_digest_nonblank CHECK (btrim(evidence_digest) <> ''),
    CONSTRAINT reviews_supersedes_not_self CHECK (
        supersedes_review_id IS NULL OR supersedes_review_id <> review_id
    )
);

CREATE INDEX reviews_effective_idx
    ON capability.reviews (release_id, review_seq DESC);

CREATE TABLE capability.grants (
    grant_id         text        NOT NULL,
    subject_kind     text        NOT NULL,
    subject          text        NOT NULL,
    scope            text        NOT NULL,
    server_id        text        NOT NULL,
    version          text        NOT NULL,
    tool_name        text        NOT NULL,
    tool_digest      text        NOT NULL,
    sub_key          text        NOT NULL,
    granted_by_actor text        NOT NULL,
    granted_by_roles text[]      NOT NULL,
    granted_at       timestamptz NOT NULL,
    CONSTRAINT grants_pk PRIMARY KEY (grant_id),
    CONSTRAINT grants_release_fk FOREIGN KEY (server_id, version, tool_name)
        REFERENCES capability.releases (server_id, version, tool_name),
    CONSTRAINT grants_grant_id_nonblank CHECK (btrim(grant_id) <> ''),
    CONSTRAINT grants_subject_kind_closed CHECK (subject_kind IN ('actor', 'role')),
    CONSTRAINT grants_subject_exact CHECK (
        btrim(subject) <> '' AND position('*' in subject) = 0 AND position('?' in subject) = 0
    ),
    CONSTRAINT grants_scope_exact CHECK (
        btrim(scope) <> '' AND position('*' in scope) = 0 AND position('?' in scope) = 0
    ),
    CONSTRAINT grants_server_id_nonblank CHECK (btrim(server_id) <> ''),
    CONSTRAINT grants_version_nonblank CHECK (btrim(version) <> ''),
    CONSTRAINT grants_tool_name_nonblank CHECK (btrim(tool_name) <> ''),
    CONSTRAINT grants_tool_digest_nonblank CHECK (btrim(tool_digest) <> ''),
    CONSTRAINT grants_sub_key_exact CHECK (sub_key = 'tool:' || tool_name),
    CONSTRAINT grants_granted_by_actor_nonblank CHECK (btrim(granted_by_actor) <> ''),
    CONSTRAINT grants_grantor_role CHECK ('capability-grantor' = ANY (granted_by_roles)),
    CONSTRAINT grants_no_actor_self_grant CHECK (
        NOT (subject_kind = 'actor' AND granted_by_actor = subject)
    ),
    CONSTRAINT grants_no_role_self_grant CHECK (
        NOT (subject_kind = 'role' AND subject = ANY (granted_by_roles))
    )
);

CREATE INDEX grants_lookup_idx
    ON capability.grants (server_id, version, tool_name, tool_digest, sub_key, scope);
CREATE INDEX grants_subject_lookup_idx
    ON capability.grants (subject_kind, subject, scope);

CREATE TABLE capability.revocations (
    revocation_id text        NOT NULL,
    target_kind   text        NOT NULL,
    target_id     text        NOT NULL,
    actor         text        NOT NULL,
    actor_roles   text[]      NOT NULL,
    reason        text        NOT NULL,
    revoked_at    timestamptz NOT NULL,
    CONSTRAINT revocations_pk PRIMARY KEY (revocation_id),
    CONSTRAINT revocations_target_key UNIQUE (target_kind, target_id),
    CONSTRAINT revocations_id_nonblank CHECK (btrim(revocation_id) <> ''),
    CONSTRAINT revocations_target_kind_closed CHECK (target_kind IN ('release', 'grant')),
    CONSTRAINT revocations_target_id_nonblank CHECK (btrim(target_id) <> ''),
    CONSTRAINT revocations_actor_nonblank CHECK (btrim(actor) <> ''),
    CONSTRAINT revocations_revoker_role CHECK ('capability-revoker' = ANY (actor_roles)),
    CONSTRAINT revocations_reason_bounded CHECK (
        btrim(reason) <> '' AND octet_length(reason) <= 1024
    )
);

-- Self-review, digest binding and supersedes chain are normally rejected by the
-- governance commands inside the same transaction. This trigger keeps the same
-- invariants for any INSERT that reaches PostgreSQL directly.
CREATE FUNCTION capability.guard_review_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    rel_actor       text;
    rel_digest      text;
    rel_tool_digest text;
    rel_source_kind text;
    rel_owner       text;
BEGIN
    SELECT r.registered_by_actor, r.release_digest, r.tool_digest, r.source_kind, r.owner
      INTO rel_actor, rel_digest, rel_tool_digest, rel_source_kind, rel_owner
      FROM capability.releases r
     WHERE r.release_id = NEW.release_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'capability.reviews: release % does not exist', NEW.release_id
            USING ERRCODE = '23503';
    END IF;

    IF NEW.reviewer_actor = rel_actor THEN
        RAISE EXCEPTION 'capability.reviews: reviewer_actor must differ from the release registrant'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.release_digest <> rel_digest OR NEW.tool_digest <> rel_tool_digest THEN
        RAISE EXCEPTION 'capability.reviews: review digests do not match release %', NEW.release_id
            USING ERRCODE = '23514';
    END IF;

    IF NEW.source_kind <> rel_source_kind OR NEW.owner <> rel_owner THEN
        RAISE EXCEPTION 'capability.reviews: source_kind and owner must be copied from the release'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.supersedes_review_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
          FROM capability.reviews r
         WHERE r.review_id = NEW.supersedes_review_id
           AND r.release_id = NEW.release_id
    ) THEN
        RAISE EXCEPTION 'capability.reviews: supersedes_review_id must name a review of the same release'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER reviews_guard_insert
    BEFORE INSERT ON capability.reviews
    FOR EACH ROW EXECUTE FUNCTION capability.guard_review_insert();

-- Revocations are polymorphic (release or grant); keep their targets real for
-- direct INSERTs as well as for the command path.
CREATE FUNCTION capability.guard_revocation_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.target_kind = 'release' THEN
        IF NOT EXISTS (
            SELECT 1 FROM capability.releases WHERE release_id = NEW.target_id
        ) THEN
            RAISE EXCEPTION 'capability.revocations: release % does not exist', NEW.target_id
                USING ERRCODE = '23503';
        END IF;
    ELSIF NEW.target_kind = 'grant' THEN
        IF NOT EXISTS (
            SELECT 1 FROM capability.grants WHERE grant_id = NEW.target_id
        ) THEN
            RAISE EXCEPTION 'capability.revocations: grant % does not exist', NEW.target_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER revocations_guard_insert
    BEFORE INSERT ON capability.revocations
    FOR EACH ROW EXECUTE FUNCTION capability.guard_revocation_insert();

-- Second line of defence for append-only facts.
CREATE FUNCTION capability.reject_fact_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'capability.% is append-only: % is not permitted', TG_TABLE_NAME, TG_OP
        USING ERRCODE = '42501';
    RETURN NULL;
END;
$$;

CREATE TRIGGER releases_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.releases
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER releases_reject_truncate
    BEFORE TRUNCATE ON capability.releases
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

CREATE TRIGGER reviews_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.reviews
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER reviews_reject_truncate
    BEFORE TRUNCATE ON capability.reviews
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

CREATE TRIGGER grants_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.grants
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER grants_reject_truncate
    BEFORE TRUNCATE ON capability.grants
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

CREATE TRIGGER revocations_reject_update_delete
    BEFORE UPDATE OR DELETE ON capability.revocations
    FOR EACH ROW EXECUTE FUNCTION capability.reject_fact_mutation();
CREATE TRIGGER revocations_reject_truncate
    BEFORE TRUNCATE ON capability.revocations
    FOR EACH STATEMENT EXECUTE FUNCTION capability.reject_fact_mutation();

REVOKE ALL PRIVILEGES ON TABLE
    capability.releases, capability.reviews, capability.grants, capability.revocations
    FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE capability.schema_migrations FROM PUBLIC;
