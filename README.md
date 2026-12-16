# VERA-Capability

Independent capability authority for VERA's first slice: immutable builtin-tool
Releases, append-only ReviewRecords, Grants and Revocations, plus the single
read-side `Authorize` decision, all backed by its own PostgreSQL schema
`capability`, migration ledger and migrator.

**Status: CA-2 implementation slice (2026-12-16).** It implements the authority
module and PostgreSQL persistence described by the main-repository design
proposal `docs/specs/capability-authority-first-slice.md` v2.1 (§2, §2.3, §2.4,
§2.5, §4.2 CA-2). That document is a candidate proposal, not an owner-frozen
specification; the deviations, implementation choices and open blockers are
listed below and are not claimed as frozen.

This repository deliberately does **not** contain or change:

- the agent-side static builtin adapter (`internal/capabilitybuiltin`), runtime
  wiring/mode switch/direct-route guard (CA-3), or any code from `vera-agent` /
  `vera-router`;
- an HTTP or CLI governance surface, audit/journal projection, MCP/Skill
  multi-tool Release tables, grant conditions/expiry or tool execution.

CA-3 is expected to consume only `contracts.CapabilityAuthorizer` from this
module; `Authority` (the governance write surface) belongs to a composition root
or maintenance entry point, never to runtime/model callers.

## Dependency pin and provenance

- Module: `github.com/VERA-Toolkit/VERA-Capability` (Go 1.27.4).
- Contracts dependency: `github.com/VERA-Toolkit/VERA-Core
  v0.0.0-20261216054047-283567fa3ac2` — the CA-1 commit `283567fa3ac2` on
  `VERA-Core` `origin/develop`. The earlier pin floating in the initial task
  note (`v0.0.0-20261216020036-104c61269ea0`) predates CA-1 and lacks
  `TrustedCaller` / `TrustedActor` / `AuthorizationDecision` /
  `CapabilityAuthorizer`; the lead approved switching to the CA-1 pseudo-version
  for this module. This is a pin deviation from the initial task text, recorded
  here and in the implementation receipt.
- `TrustedActor` is a Go type alias of `contracts.TrustedActor`. This module
  defines no second copy of `TrustedActor`, `TrustedCaller`,
  `CapabilityToolRef`, `AuthorizationDecision`, the authorization reason
  vocabulary or the ID types.
- Other dependencies: `github.com/jackc/pgx/v5` (PostgreSQL driver/pool).
  Imports are limited to the standard library, `contracts` and pgx; the module
  never imports agent/router/`internal`/`kernel`/`group` code.

## Layout

| Path | Contents |
|---|---|
| `authority.go` | `Authority` interface, commands, records, constants, role names |
| `errors.go` | Sentinel errors and `AlreadyRevokedError` |
| `validate.go` | Command/Authorize input validation, canonical role/time helpers |
| `store.go` | `Open`, `WithClock`, `Close`, `CheckSchema` (startup version check) |
| `governance.go` | `RegisterRelease`, `RecordReview`, `Grant`, `RevokeRelease`, `RevokeGrant` |
| `authorize.go` | Single-statement `Authorize` and the fixed decision order |
| `rows.go` | SQL statements and row scanning |
| `migrate.go` | Embedded migration list, `Migrator.Up`, `Migrate`, `GrantAppRole` |
| `migrations/0001_capability_schema.sql` | First-slice `capability` schema, constraints and triggers |
| `*_test.go` | Database-free checks and real-PostgreSQL tests (per-test temporary databases) |

## Quick start

```sh
export GOWORK=off GOTOOLCHAIN=local
gofmt -l .
go vet ./...
go build ./...
go test ./... -count=1 -v
```

`scripts/check.sh` runs fmt/vet/test/build with `GOWORK=off`; a bare
`go test ./...` without PostgreSQL reports `SKIP` for the real-PG tests. Row
counts, status and decision behavior are accepted only from a real PostgreSQL
run with `VERA_TEST_PG_DSN` set (see Testing).

```go
store, err := capability.Open(ctx, appDSN, capability.WithClock(clock.Now))
if err != nil {
    return err // includes ErrSchemaMissing / ErrSchemaVersionMismatch: fail startup closed
}
defer store.Close()

// Runtime callers receive only contracts.CapabilityAuthorizer:
decision, err := store.Authorize(ctx, caller, ref, capability.ToolSubKey(ref.ToolName))
```

## Authority API

`Store` implements `Authority`:

```go
type Authority interface {
    contracts.CapabilityAuthorizer // Authorize(ctx, caller, ref, subKey)
    RegisterRelease(ctx, actor, RegisterReleaseCommand) (Release, error)
    RecordReview(ctx, actor, RecordReviewCommand) (ReviewRecord, error)
    Grant(ctx, actor, GrantCommand) (Grant, error)
    RevokeRelease(ctx, actor, RevokeReleaseCommand) (Revocation, error)
    RevokeGrant(ctx, actor, RevokeGrantCommand) (Revocation, error)
}
```

Every command's first field is the caller-supplied stable ID (`ReleaseID`,
`ReviewID`, `GrantID`, `RevocationID`). `actor` is a `contracts.TrustedActor`
supplied by the composition root; the authority never reads an actor or role
from a request body, a model field or a database lookup that the caller could
influence.

### Governance rules implemented

- **Role gates.** `RegisterRelease` requires `capability-registrar`;
  `RecordReview` requires `capability-reviewer`; `Grant` requires
  `capability-grantor`; `RevokeRelease` and `RevokeGrant` require
  `capability-revoker`. `agent-runtime` is not a governance role; it only
  appears as a Grant subject/role.
- **Recorded actor evidence.** Rows store the actor subject and the observed
  role set. Roles are canonicalized as a sorted, de-duplicated set (opaque
  strings, not trimmed); reordered or duplicate role entries are the same
  request, an extra/missing role is a different request.
- **Idempotency (stable IDs).** For all five commands, the same stable ID with
  the same request fields returns the original stored row and appends nothing.
  The same ID with any differing request field returns `ErrConflict` and writes
  nothing. Request fields include the IDs, target, manifest/ref/digests/alias,
  verdict, rule_version, evidence_digest, valid_until, supersedes, the F4
  metadata fields, subject/scope/sub_key and reason, plus the actor Subject and
  canonical Roles. Authority-generated columns (`registered_at`, `review_seq`,
  `reviewed_at`, `granted_at`, `revoked_at`, `ObservedAt`) never participate in
  the comparison; replays at a later injected clock return the original
  timestamps and sequence number.
- **Release natural keys.** Replaying the same `ReleaseID` with identical
  manifest and actor returns the original row. A different `ReleaseID` with the
  same `(server_id, version, tool_name)` or the same `(capability_type,
  capability_id, version)` is `ErrConflict`; so is the same ID with any changed
  manifest field or actor/roles. `capability_id` must equal `ref.tool_name`
  (single-tool Release), `capability_type` must be `tool`, `source_kind` must be
  `builtin`, and `display_alias` is 0..64 bytes (`""` is stored as SQL NULL).
  There is no update path for any Release field: changing an alias or digest
  requires a new Release with a new version (and its own review and grant).
- **Review binding.** The reviewer subject must differ from the Release's
  `registered_by_actor` (`ErrSelfReview`). `release_digest` and `tool_digest`
  must equal the Release's immutable values (`ErrDigestMismatch`). The Release
  must exist (`ErrReleaseNotFound`). `supersedes_review_id`, when present, must
  name an existing ReviewRecord of the same Release
  (`ErrSupersedesInvalid`); self-supersedes is rejected. The review copies
  `source_kind` and `owner` from the Release. F4 metadata fields
  (`asset_digest`, `asset_snapshot_ref`, `supplier_ref`, `transport_kind`,
  `credential_ref`, `conditions`) must be nil for a builtin review
  (`ErrF4NotApplicable`) and are stored as SQL NULL; they are present in the
  command/record and table columns for future sources but are not fabricated.
- **Review order.** Effective review = the row with the greatest `review_seq`
  for the Release. `reviewed_at` is evidence only and may go backwards or be
  equal; it never selects the effective review. `review_seq` is
  `GENERATED ALWAYS AS IDENTITY`; values are never reused and may have gaps
  after rolled-back transactions. Appends for one Release are serialized by a
  transaction-scoped PostgreSQL advisory lock (see Deviations) so append order
  equals commit-success order. A latest rejected review blocks even if older
  approved rows exist; a later approved review becomes effective without
  touching old rows.
- **Expiry.** `valid_until` is optional and half-open: the review is expired
  when `ObservedAt >= valid_until`. `ObservedAt` comes from the injected clock
  (default `time.Now`). `ReviewedAt` is never used for expiry.
- **Grant.** `subject_kind` is `actor` or `role`; `subject`, `scope`, `ref` and
  `sub_key` are exact strings. `sub_key` must equal `"tool:" + ref.tool_name`.
  Wildcard characters `*` and `?` are rejected in `subject` and `scope` with
  `ErrInvalidInput`; the database has matching CHECK constraints. The referenced
  Release must exist with the exact ref digest (`ErrReleaseNotFound` /
  `ErrDigestMismatch`). Granting to a revoked Release is allowed as a fact (a
  new row can be appended), but authorization stays `capability_release_revoked`
  until the Release facts themselves change (which only a new Release can do).
  Multiple Grant rows with the same key are allowed; each revocation targets one
  `grant_id`.
- **Self-grant.** Rejected in the command (`ErrSelfGrant`) and by table CHECK
  constraints, for both forms: `subject_kind='actor'` with
  `granted_by_actor = subject`, and `subject_kind='role'` with
  `subject = ANY(granted_by_roles)`. A grantor holding `agent-runtime` in its
  own roles therefore cannot grant the `agent-runtime` role; an independent
  grantor can. Existing-ID replay is checked before self-grant evaluation so a
  differing replay is reported as `ErrConflict`.
- **Revocation.** `RevokeRelease`/`RevokeGrant` append a soft revocation; no fact
  row is deleted or updated. The target must exist (`ErrReleaseNotFound` /
  `ErrGrantNotFound`). Same `revocation_id` and same target-kind/target/actor/
  roles/reason returns the original row; any difference is `ErrConflict`. A
  different `revocation_id` for a target that already has a revocation returns
  `*AlreadyRevokedError` (matches `errors.Is(err, ErrAlreadyRevoked)`) carrying
  the existing `RevocationID`, and appends nothing. A Release revocation blocks
  every Grant under that Release; a Grant revocation blocks only that row, so a
  new Grant row can restore access while the old row stays revoked.
- **DB defence in depth.** All four fact tables reject `UPDATE`, `DELETE` and
  `TRUNCATE` with SQLSTATE `42501` via `BEFORE` triggers for every role
  (including the owner). A `BEFORE INSERT` trigger on `reviews` repeats the
  self-review, digest-binding, source_kind/owner and same-release supersedes
  checks; a trigger on `revocations` requires the target to exist. The
  `grants` table has the same self-grant and `sub_key` CHECKs.

### Typed errors

All sentinel errors live in `errors.go` and are matched with `errors.Is`;
`AlreadyRevokedError` is matched with `errors.As`.

| Error | Meaning |
|---|---|
| `ErrInvalidInput` | Malformed command/Authorize input (blank required field, bad enum, alias too long, bad/wildcard subject or scope, wrong sub_key, ...) |
| `ErrConflict` | Reused stable ID or natural key with different request fields |
| `ErrAlreadyRevoked` | Target already revoked under a different revocation ID (`*AlreadyRevokedError` carries the existing one) |
| `ErrMissingRole` | Governance actor lacks the command's role |
| `ErrSelfReview` | Reviewer subject equals the Release registrant |
| `ErrSelfGrant` | Grantor is the beneficiary actor/role |
| `ErrReleaseNotFound` | Referenced/revoked Release does not exist |
| `ErrGrantNotFound` | Revoked Grant does not exist |
| `ErrDigestMismatch` | Review or Grant digests do not equal the registered Release's digests |
| `ErrSupersedesInvalid` | `supersedes_review_id` is missing, belongs to another Release, or is self |
| `ErrF4NotApplicable` | Non-nil F4 review metadata supplied for a builtin review |
| `ErrSchemaMissing` | `capability` schema / migration ledger absent (`Open`/`CheckSchema`) |
| `ErrSchemaVersionMismatch` | Ledger version differs from `SchemaVersion`, or unknown/newer migration rows exist |

Infrastructure failures (connection, cancellation, unexpected SQL error) are
returned as wrapped errors that match none of the sentinels and mean the
authority is unavailable.

## Authorize

`Authorize(ctx, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef,
subKey string) (contracts.AuthorizationDecision, error)` is read-only and has
no side effects. It returns the zero decision plus a non-nil error for storage
failures and for invalid inputs (see Open blockers); callers must check `error`
first and treat any non-nil error as unavailable/fail-closed, ignoring any
decision fields.

All facts for one call are read by **one SQL statement** (`authorize.go`), so
under PostgreSQL READ COMMITTED they come from one statement snapshot. There is
no cache and no multi-query assembly; each call sees only currently committed
facts.

Fixed decision order (all within the snapshot):

1. Validate input: `ref.Validate()` plus non-blank ref fields, non-blank
   `caller.Subject`, non-blank `caller.Scope`, non-empty `caller.Roles` with
   non-blank entries, and `subKey == "tool:" + ref.ToolName`. Failure returns the
   zero decision and an `ErrInvalidInput`-wrapped error (open blocker below).
2. Exact Release lookup on `(server_id, version, tool_name, tool_digest)`.
   Missing Release (including digest mismatch) → `capability_release_unknown`.
3. Release severity: a Release-targeted revocation exists →
   `capability_release_revoked`.
4. Effective Review = latest `review_seq` for that Release. None →
   `capability_review_missing`. Latest verdict `rejected` →
   `capability_review_rejected`. Latest verdict `approved` but
   `now >= valid_until` → `capability_review_expired`. Unknown stored verdict →
   error (fail closed). A latest review whose stored reviewer equals the
   Release registrant or whose stored digests differ from the Release's
   digests is a malformed fact → error with zero decision (fail closed), never
   an allow.
5. Matching Grants: exact ref tuple, `sub_key`, `scope` and caller Scope,
   `subject_kind='actor' AND subject=caller.Subject` OR
   `subject_kind='role' AND subject = ANY(caller.Roles)`, and the Grant must not
   be revoked. None matched → `capability_grant_missing`; matches exist but all
   are revoked → `capability_grant_revoked`.
6. Among active matching Grants pick the first by `(granted_at DESC, grant_id
   DESC)` as `GrantID`. Return `allowed` with `GrantID`, `ReleaseID`, `ReviewID`
   and `ObservedAt`.

`ObservedAt` is the canonical injected clock value for this call. Every decision
(with nil error) binds the exact `Ref` and `SubKey`; `Reason` is always a
member of the contracts closed vocabulary. Allow always carries all three
matched IDs.

Deny binds only objects determined up to the failing step:

| Reason | `ReleaseID` | `ReviewID` | `GrantID` |
|---|---|---|---|
| `allowed` | matched Release | matched effective Review | top active matching Grant |
| `capability_release_unknown` | — | — | — |
| `capability_release_revoked` | matched Release | — | — |
| `capability_review_missing` | matched Release | — | — |
| `capability_review_rejected` | matched Release | latest Review | — |
| `capability_review_expired` | matched Release | latest Review | — |
| `capability_grant_missing` | matched Release | latest Review | — |
| `capability_grant_revoked` | matched Release | latest Review | top matching (revoked) Grant by `(granted_at DESC, grant_id DESC)` |

`ReviewRecord.reviewer_actor != releases.registered_by_actor`, digest binding
and the same-Release supersedes link are enforced at write time by the command
and the DB trigger. In addition, `Authorize` re-verifies that the effective
review's reviewer differs from the Release registrant and that its stored
`release_digest`/`tool_digest` equal the Release's digests; a stored row that
violates these invariants (possible only after a superuser disables triggers)
is reported as an error with zero decision, never as an allow
(`TestCapabilityPGFailClosed` covers this corruption probe).

## PostgreSQL schema, migrations and roles

`capability` is owned by this module. It is not `agent`, has no foreign keys to
agent/exec/signal tables and never shares `agent.schema_migrations`.

| Table | Purpose / notable keys and constraints |
|---|---|
| `capability.schema_migrations` | `version` PK, `name`, `applied_at`; module-owned ledger (initial bootstrap creates it) |
| `capability.releases` | `release_id` PK; `capability_type='tool'`, `source_kind='builtin'`, `capability_id = tool_name`; non-blank fields; alias 1..64 bytes or NULL; registrar role recorded; `UNIQUE (server_id, version, tool_name)` and `UNIQUE (capability_type, capability_id, version)`; lookup index on the full ref |
| `capability.reviews` | `review_seq` identity PK; `review_id` UNIQUE; FK `release_id`; self-FK `supersedes_review_id`; both digests; all F4 nullable columns present (NULL for builtin); reviewer role recorded; verdict CHECK; non-blank rule/evidence; `supersedes <> review_id`; index `(release_id, review_seq DESC)` |
| `capability.grants` | `grant_id` PK; subject kind CHECK; exact non-wildcard subject/scope; `sub_key = 'tool:' || tool_name`; FK `(server_id, version, tool_name)` → releases; grantor/roles recorded; self-grant CHECKs; lookup indexes |
| `capability.revocations` | `revocation_id` PK; target kind `release`/`grant`; non-blank target; revoker role recorded; reason non-blank and ≤ 1024 bytes; `UNIQUE (target_kind, target_id)` |

Migrations are embedded (`migrations/*.sql`), versioned independently as
`SchemaVersion = 1`. `Migrate(ctx, dsn)` / `NewMigrator(dsn).Up(ctx)`:

- take a session advisory lock so concurrent migrators serialize;
- bootstrap `capability` schema and the migration ledger (`CREATE SCHEMA IF NOT
  EXISTS`, `CREATE TABLE IF NOT EXISTS`);
- reject ledger rows that are unknown/newer or whose name differs from the
  binary's migration (fail closed, never downgrade);
- apply each pending migration and insert its ledger row in one transaction;
- report `PreviousVersion`, final `Version` and the applied migrations.

`Open(ctx, dsn, opts...)` pings, then calls `CheckSchema`, which requires
`capability.schema_migrations` to exist and its max version to equal
`SchemaVersion`. Missing schema → `ErrSchemaMissing`; other versions →
`ErrSchemaVersionMismatch`; unreachable database → error. Callers must treat
any `Open` error as a startup failure. `WithClock(fn)` injects the authority
clock; `nil` is rejected.

### Runtime/app role

The migration/owner role runs `Migrator.Up` and `Migrator.GrantAppRole(appRole)`.
`GrantAppRole` requires the role to already exist and not own the schema/tables;
it revokes wider direct privileges and grants exactly:

- `USAGE` on schema `capability` (no `CREATE`);
- `SELECT, INSERT` on `releases`, `reviews`, `grants`, `revocations`;
- `SELECT` on `schema_migrations` (used by startup version verification).

The four fact tables remain append-only by privilege and by trigger. Identity
`review_seq` inserts work for the app role without sequence grants (PostgreSQL
identity columns do not require `USAGE` on the sequence for INSERT; this was
verified on PostgreSQL 16). Re-run `GrantAppRole` after future migrations.
Example provisioning (placeholders, no credentials belong in this repository):

```sql
-- as a cluster admin
CREATE ROLE vera_capability_app LOGIN PASSWORD '<secret from your secret store>';
-- connect as the migration/owner role, then call in Go:
--   m, _ := capability.NewMigrator(ownerDSN); _ = m.Up(ctx); _ = m.GrantAppRole(ctx, "vera_capability_app")
-- connect the authority as vera_capability_app and call capability.Open(ctx, appDSN)
```

`Open` and all five governance commands plus `Authorize` are exercised through
a real login role holding only those grants by
`TestCapabilityPGAppRolePrivileges`.

## Testing

Real PostgreSQL is the only acceptance backend. Unit tests cover only
database-free validation and migration metadata. PG tests are skipped when
`VERA_TEST_PG_DSN` is unset; a run with `SKIP > 0` is not a green acceptance
run.

```sh
export VERA_TEST_PG_DSN='postgres://<admin-user>:<password>@<host>:<port>/<existing-db>?sslmode=disable'
go test ./... -count=1 -v
```

- The DSN must be a `postgres://` URL. The role needs `CREATEDB` and
  `CREATEROLE`: every test creates its own uniquely named temporary database
  (`template0`), migrates it with the real migrator, creates/opens stores, then
  drops the database; the app-role test also creates a temporary login role
  with a random password and drops it (with `DROP OWNED BY`) at cleanup. No
  credentials are committed or hardcoded in tests or docs.
- Each test is isolated to its private database, so tests are safe to run
  repeatedly and in parallel packages.
- The tests were run on PostgreSQL 16.16 (container `vera-pg-ej1`, published on
  `0.0.0.0:55432`, accessed through the podman VM address
  `172.19.90.114:55432`) against a dedicated database `vera_capability`. No
  agent database or table was used.

Tests in this repository:

| Test | Focus |
|---|---|
| `TestCapabilityPGAuthorityLifecycle` | register → approve → grant → allow, close/reopen durability, original timestamps on seed replay, read-only Authorize |
| `TestCapabilityPGAppendOnlyAndImmutability` | owner + trigger and app-role privilege rejection of UPDATE/DELETE/TRUNCATE (SQLSTATE 42501), zero row change, natural-key conflicts, alias change only through a new Release, old rows preserved, alias bound |
| `TestCapabilityPGReviewSeqOrder` | reviewed_at rollback/same instant cannot beat review_seq, rejected/approved transitions, concurrent appends produce strictly increasing unique review_seq and the max-seq row is effective |
| `TestCapabilityPGRoleSeparationAndSelfGrant` | every command's role gate, self-review, actor/role self-grant command rejection, DB CHECK rejection of raw self-grant rows, direct-SQL self-review/digest/sub_key/wildcard rejection, independent grantor and role-subject grant |
| `TestCapabilityPGIdempotentCommands` | all five commands: same ID+fields replay returns original receipts/zero rows, changed field/actor/roles conflict; canonical role-set replay; different ReleaseID/natural key conflicts; different revocation ID reports `AlreadyRevokedError` with existing ID |
| `TestCapabilityPGReviewBindingAndExpiry` | digest mismatch, unknown release, invalid verdicts, F4 fields NULL and non-nil rejected, supersedes same-release chain, valid_until before/equal/after boundaries (half-open), new approved supersedes expiry/rejection, old rows immutable |
| `TestCapabilityPGNewVersionNoInheritance` | new version/digest and alias-only Release require their own review and grant; old facts never match; wrong scope/subject fail; alias is not identity |
| `TestCapabilityPGRevokeArms` | grant revocation leaves other grants, release revocation blocks all/new grants, tie-break `(granted_at DESC, grant_id DESC)`, new Grant restores only when Release stays unrevoked, reopen/re-seed does not revive, duplicate revocation returns existing ID, missing targets typed errors |
| `TestCapabilityPGFailClosed` | unknown refs, wrong digest/version/server/tool, invalid caller/ref/subKey inputs return zero decision + error, wrong scope denies, canceled context/closed store/missing table return zero decision + error, healthy store works afterwards |
| `TestCapabilityPGConcurrentRevokeVisibility` | uncommitted revocation/review invisible until commit, precheck allow then revocation before admission denies next read, concurrent Authorize during release revocation sees only the old allow state or new release_revoked (never allow after revoked), no stale cache |
| `TestCapabilityPGMigrationAndSchemaCheck` | fresh DB missing schema, migration result, table list, no agent schema, ledger future/empty version mismatch, second Migrate no-op |
| `TestCapabilityPGMigrationSerializes` | concurrent Migrate serializes to one applied migration/one ledger row; embedded migrations ordered and current |
| `TestCapabilityPGAppRolePrivileges` | catalog privilege checks, app-role Open + full lifecycle + revocation, app-role UPDATE/DELETE/TRUNCATE/DDL/ledger writes rejected with 42501 and zero changes, owner trigger rejection |
| `TestPublicValidationWithoutDatabase` | blank DSN validation, sub_key helper and first-slice constants |

Last recorded run (2026-12-16, Windows host, Go 1.27.5 toolchain for the
`go 1.27.4` module, PostgreSQL 16.16):

- `go test ./... -count=1 -v` with `VERA_TEST_PG_DSN` set:
  `PASS`, `ok github.com/VERA-Toolkit/VERA-Capability 15.554s`, 16
  `--- PASS` lines (14 top-level tests, 2 subtests), 0 `FAIL`, 0 `SKIP`.
- `CGO_ENABLED=1 go test -race ./... -count=1 -v` with the same DSN: `PASS`,
  `ok ... 14.398s`, 16 `PASS`, 0 `FAIL`, 0 `SKIP`, exit 0.
- `gofmt -l .` empty; `go vet ./...` clean; `go build ./...` clean.

No coverage percentage is claimed; the tests above are the evidence. Real-PG
acceptance requires `VERA_TEST_PG_DSN` to be set; without it the PG tests are
skipped and only the pure validation test runs.

## Deviations, implementation choices and open blockers

None of the items below is claimed as frozen owner/ADR text.

1. **Open blocker — invalid `Authorize` input reason code.** Design §2.3 step 1
   says an input-validation failure yields `Allowed=false` with a closed-set
   refusal reason, but the frozen contracts vocabulary contains only `allowed`
   plus the seven `capability_*` codes and names none for invalid input (CA-1's
   README also records this as an open handoff item). This implementation does
   not invent a new closed-set value and does not misreport an input error as a
   Release/Grant lookup result: invalid inputs return the **zero decision plus a
   non-nil error wrapping `ErrInvalidInput`**. Callers treat any non-nil error as
   authority-unavailable/fail-closed. Tests pin this behavior (`TestCapabilityPGFailClosed`).
   Lead/owner must still freeze either a new reason code or an explicit mapping
   to an existing code; if the decision returns a deny reason for invalid input
   instead, update `validateAuthorizeInput`/`Authorize` and that test.
2. **Pin deviation.** `go.mod` requires the CA-1 pseudo-version
   `v0.0.0-20261216054047-283567fa3ac2` rather than
   `v0.0.0-20261216020036-104c61269ea0`; the lead approved this during the task
   because only the former contains the CA-1 contracts this module consumes.
   The main repository's own dependency pins are not changed by this task.
3. **`SELECT ... FOR UPDATE` replaced by transaction advisory locks.** Design
   §2.2 says `RecordReview` locks the Release row with `SELECT ... FOR UPDATE`.
   PostgreSQL requires UPDATE privilege for row-locking clauses (verified for
   both `FOR UPDATE` and `FOR KEY SHARE` on PG16), which conflicts with the
   required SELECT/INSERT-only app role. Instead `RecordReview` takes
   `pg_advisory_xact_lock(hashtextextended('capability.review:' || release_id,
   0))` before checking the replay and inserting; the lock is held until commit
   or rollback, giving the same per-Release serialization and
   `review_seq`/commit ordering without widening privileges. `Revoke*` uses a
   target-keyed transaction advisory lock for the same reason. Hash collisions
   can only over-serialize unrelated keys; they cannot widen access.
4. **`sub_key = 'tool:<tool_name>'` rule (C2).** Implemented in Go input
   validation and in the `grants_sub_key_exact` DB CHECK. CA-1's README relays
   lead acceptance of this first-slice rule but notes no owner/ADR errata is on
   file; it is treated here as the implemented first-slice rule and is not
   claimed as owner-frozen. Changing the rule would require a new migration
   (the CHECK is in migration 0001), validation/Authorize tests.
5. **Additional constraints/rules chosen here (not design-mandated values).**
   - `capability_id = tool_name` CHECK for single-tool Releases.
   - Role sets are canonicalized sorted unique sets for idempotency and rows.
   - Display alias `""` → SQL NULL; non-NULL alias 1..64 bytes.
   - Non-nil F4 metadata for builtin reviews is rejected with
     `ErrF4NotApplicable` rather than silently stored.
   - Revocation reason must contain a non-whitespace character and be at most
     1024 bytes (`MaxRevocationReasonBytes`); all IDs/required fields reject
     whitespace-only values.
   - `*` and `?` are rejected in Grant `subject`/`scope`; exact matching has no
     wildcard or pattern semantics anywhere.
   - A Grant command requires the referenced Release to already exist with the
     exact ref digest (typed errors); Revoke commands require an existing
     target. Granting to a currently revoked Release is still allowed to append
     as a fact.
   - `grants` has a composite FK to `releases(server_id, version, tool_name)`;
     `reviews` has an FK to `releases(release_id)` and a self-FK for
     `supersedes_review_id`; `revocations` targets are checked by trigger and
     command because the target is polymorphic.
   - Reviews are also protected by a `BEFORE INSERT` trigger for self-review,
     digest binding, source_kind/owner and same-Release supersedes (beyond the
     command checks). Append-only `UPDATE`/`DELETE`/`TRUNCATE` triggers raise
     SQLSTATE `42501` for every role including the owner.
   - Authority timestamps (`registered_at`, `reviewed_at`, `granted_at`,
     `revoked_at`, `ObservedAt`) and `valid_until` are normalized to UTC and
     truncated to microseconds (PostgreSQL precision); `valid_until` is
     half-open. The clock is injected via `WithClock` (default `time.Now`).
   - An unknown/malformed stored verdict encountered by `Authorize` is an error
     (zero decision), never an allow.
6. **App role details.** The app role is granted only the privileges listed
   above; the migration/owner role is the DSN used for `Migrate` and
   `GrantAppRole`. Tests create a temporary LOGIN role (random password) so the
   privilege model is exercised through a real non-owner connection. Production
   credential/role provisioning is deployment-owned; no admin DSN is stored in
   this repository. The integration test harness requires `CREATEDB` and
   `CREATEROLE` from the `VERA_TEST_PG_DSN` role.
7. **Not implemented (by CA-2 scope / not claimed).** Agent-side builtin adapter
   and manifest/digest projection, runtime wiring and `VERA_AGENT_CAPABILITY_MODE`
   startup switch (CA-3), direct HTTP route guard, composition-root seed/CLI,
   audit/journal event projection, HTTP admin surface, MCP/Skill multi-tool
   release tables, F4 non-builtin sources, grant conditions/expiry, in-flight
   revocation, and any performance/caching claim. `Authorize` is always a single
   SQL round trip by design (no cache). The main repository was not modified.

## License

Apache License 2.0 (see `LICENSE`). The Go files and SQL migration carry SPDX
headers.
