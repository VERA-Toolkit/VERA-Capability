# VERA-Capability

Independent capability authority for VERA's first slice: immutable builtin-tool
Releases, append-only ReviewRecords, Grants and Revocations, plus the single
read-side `Authorize` decision, all backed by its own PostgreSQL schema
`capability`, migration ledger and migrator.

**Status: CA-2 implementation slice incl. review-fix revisions (2026-12-16),
plus additive skill asset type (2026-12-31), plus additive MCP asset type
(2026-12-31).**
It implements the authority
module and PostgreSQL persistence described by the main-repository design
proposal `docs/specs/capability-authority-first-slice.md` v2.1 (§2, §2.3, §2.4,
§2.5, §4.2 CA-2). That document is a candidate proposal, not an owner-frozen
specification; the deviations, implementation choices and pending errata are
listed below and are not claimed as frozen.

Migration 0003 extends the same tables and the same authority to the additive
`capability_type = 'skill'` (paired `source_kind = 'department'`) and adds
neutral asset ports (`CapabilityRef`, `CapabilityAsset`, `SkillAsset`,
`CapabilityAssetAuthorizer`). The skill path is a feature flag, disabled by
default: `WithSkillType(true)` enables it, and while it is disabled every
validation, governance and authorization path behaves exactly like the
tool-only slice.

Migration 0004 extends the same tables to the additive `capability_type =
'mcp'` (paired `source_kind IN ('operations','supplier')`). One registered MCP
server release expands atomically into one immutable per-tool release row per
declared tool, all sharing the server `release_digest`; grants carry the
`mcp:<tool_name>` sub_key and authorize the exact
`(server_id, version, tool_name)` triple; server-version soft revocation
appends one revocation per tool row in the same transaction. The MCP path is a
feature flag, disabled by default: `WithMCPType(true)` enables it, and while it
is disabled every validation, governance and authorization path behaves like
the tool/skill slice and rejects MCP commands or references fail-closed.

This repository deliberately does **not** contain or change:

- the agent-side static builtin adapter (`internal/capabilitybuiltin`), runtime
  wiring/mode switch/direct-route guard (CA-3), or any code from `vera-agent` /
  `vera-router`;
- an HTTP or CLI governance surface, audit/journal projection, a separate MCP
  registry/table set, a parallel skill registry/table set, grant conditions/expiry
  or tool execution.

CA-3 is expected to consume only `contracts.CapabilityAuthorizer` from this
module; `Authority` (the governance write surface) belongs to a composition root
or maintenance entry point, never to runtime/model callers.

## Dependency pin and provenance

- Module: `github.com/VERA-Toolkit/VERA-Capability` (Go 1.27.4).
- Contracts dependency: `github.com/VERA-Toolkit/VERA-Core
  v0.0.0-20261216071849-6a0e52c57f11` — commit
  `6a0e52c57f1164afa5e7e9243a3d4e2be030a018` on `VERA-Core` `origin/develop`
  (PR #5), which contains CA-1 plus the lead-frozen errata
  `AuthorizationReasonInputInvalid = "capability_input_invalid"` (nine-value
  closed authorization reason vocabulary). The initial task pin
  (`v0.0.0-20261216020036-104c61269ea0`) predated CA-1 and lacked
  `TrustedCaller` / `TrustedActor` / `AuthorizationDecision` /
  `CapabilityAuthorizer`; the lead first approved the CA-1 pin
  (`v0.0.0-20261216054047-283567fa3ac2`) and then directed this module to the
  contracts errata commit above. The main design document's errata is being
  supplemented by the lead; the main repository's own pins are not changed by
  this task.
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
| `asset.go` | Neutral asset contracts: `CapabilityRef`, `CapabilityAsset`, `SkillAsset`, `CapabilityDecision`, `CapabilityAssetAuthorizer`, skill constants |
| `errors.go` | Sentinel errors and `AlreadyRevokedError` |
| `validate.go` | Command/Authorize input validation, canonical role/time helpers |
| `store.go` | `Open`, `WithClock`, `WithSkillType`, `WithMCPType`, `Close`, `CheckSchema` (ledger + fact-table + exact migration-name startup check) |
| `governance.go` | `RegisterRelease`, `RecordReview`, `Grant`, `RevokeRelease`, `RevokeGrant` |
| `mcp.go` | `RegisterMCPServerRelease`, `RevokeMCPServerVersion`, `ListMCPReleases` (per-tool expansion, server-version revocation, read-only listing) |
| `authorize.go` | Single-statement `Authorize`, `AuthorizeCapability` and the fixed decision order |
| `rows.go` | SQL statements and row scanning |
| `migrate.go` | Embedded migration list, `Migrator.Up`, `Migrate`, `GrantAppRole` |
| `migrations/0001_capability_schema.sql` | First-slice `capability` schema, constraints and triggers |
| `migrations/0002_builtin_review_f4_null.sql` | DB CHECK: F4-only metadata columns are NULL for builtin reviews |
| `migrations/0003_skill_capability_type.sql` | Additive skill type: closed type/source pairing, sub_key shape and grant guard trigger |
| `migrations/0004_mcp_capability_type.sql` | Additive MCP type: closed type/source pairing, server-scoped capability id, MCP snapshot-bound reviews and `mcp:` sub_key shape |
| `*_test.go` | Database-free checks and real-PostgreSQL tests (per-test temporary databases) |

## Quick start

```sh
export GOWORK=off GOTOOLCHAIN=local
gofmt -l .
go vet ./...
go build ./...
go test ./... -count=1 -v
```

`scripts/check.sh` runs fmt/vet/build and the strict acceptance gate with
`GOWORK=off`: it requires `VERA_TEST_PG_DSN` (real PostgreSQL is the only
accepted backend), and requires exit 0, `FAIL=0`, `SKIP=0` and exactly the
expected number of `--- PASS:` lines (`VERA_CAPABILITY_EXPECTED_PASS`, default
67). Without `VERA_TEST_PG_DSN` the script exits non-zero; the opt-in
database-free check is `scripts/check.sh --unit` and is labelled "UNIT MODE
(not acceptance evidence)". A bare `go test ./...` without PostgreSQL reports
`SKIP` for the real-PG tests and is not acceptance evidence. Local CI is the only authority: run `bash scripts/check.sh` with a real
`VERA_TEST_PG_DSN` before pushing; GitHub Actions does not run code CI in this
repository. The script exits non-zero when `VERA_TEST_PG_DSN` is unset. Row counts,
status and decision behavior are accepted only from a real PostgreSQL run with
`VERA_TEST_PG_DSN` set (see Testing).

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
- **Check order: role gate and input validation precede idempotency.**
  Every governance command first validates the trusted actor's required role
  (`ErrMissingRole`) and the request's input shape (`ErrInvalidInput`), and
  only then decides replay vs conflict. A replay must therefore also pass the
  same role gate and still have a valid shape; a validly shaped same-ID
  request with different request fields returns `ErrConflict`, while an
  invalid changed field or a missing role returns the earlier typed error.
  Within the write transaction, existing-ID replay is checked before
  self-grant (`Grant`), self-review/digest/supersedes (`RecordReview`), and
  target existence/already-revoked (`Revoke*`). Concurrent identical requests
  converge to the original receipt: for `RegisterRelease`, natural-key or
  capability-version prechecks that observe a row with the same `ReleaseID`
  settle through the same-request comparison (matching → original receipt,
  differing → `ErrConflict`), and a race that reaches INSERT is settled by the
  unique-violation retry. A precheck hit with a different `ReleaseID` is
  `ErrConflict`. Of several concurrently registered different IDs sharing a
  natural key, exactly one wins and the rest get `ErrConflict`.
- **Release natural keys.** Replaying the same `ReleaseID` with identical
  manifest and actor returns the original row. A different `ReleaseID` with the
  same `(server_id, version, tool_name)` or the same `(capability_type,
  capability_id, version)` is `ErrConflict`; so is the same ID with any changed
  manifest field or actor/roles. `capability_id` must equal `ref.tool_name`
  (the asset name) in both types; `capability_type` is `tool` with
  `source_kind = builtin`, or, when `WithSkillType(true)` is set, `skill` with
  `source_kind = department`. `display_alias` is 0..64 bytes (`""` is stored as
  SQL NULL).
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
  `credential_ref`, `conditions`) must be nil for every review accepted today
  (`ErrF4NotApplicable`; the error message names the review source rather
  than `builtin`) and are stored as SQL NULL; migration 0002 adds the
  `reviews_builtin_f4_null` DB CHECK so a direct SQL INSERT cannot populate
  them on a builtin row either. The columns remain present for future sources
  but are not fabricated. The target Release and its type flag are checked
  before the idempotent replay lookup, so replaying a ReviewID recorded while
  the skill flag was on is refused with `ErrInvalidInput` on a flag-off
  binary instead of returning the stored row.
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
  `sub_key` are exact strings. `sub_key` must equal `"tool:" + ref.tool_name`
  for a tool Release, and `"skill:" + ref.tool_name` for a skill Release (only
  accepted while `WithSkillType(true)` is set). The prefix must match the
  referenced Release's `capability_type`; a mismatch is rejected with
  `ErrInvalidInput` and by the `grants_guard_insert` trigger. Wildcard characters `*` and `?` are rejected in `subject` and `scope` with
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
- **DB defence in depth — triggers are not an owner boundary.** While the
  `BEFORE` triggers are enabled, all four fact tables reject direct
  `UPDATE`, `DELETE` and `TRUNCATE` with SQLSTATE `42501` for both the table
  owner and any other role (owner direct DML is rejected with triggers
  enabled; tested). However an owner can `ALTER TABLE ... DISABLE TRIGGER`
  or `DROP TRIGGER` (and a schema/relation/routine owner can alter tables or
  replace guard functions), so the trigger is not a boundary against an
  owner. **The owner boundary is `GrantAppRole`: it rejects any target role
  that owns the capability schema, any relation or any routine in it**, so
  the SELECT/INSERT-only app role cannot disable or drop triggers. A
  `BEFORE INSERT` trigger on `reviews` repeats the self-review,
  digest-binding, source_kind/owner and same-release supersedes checks; a
  trigger on `revocations` requires the target to exist. The `grants` table
  has the same self-grant and `sub_key` CHECKs, and migration 0002's
  `reviews_builtin_f4_null` CHECK keeps F4 metadata NULL for builtin reviews.

### Typed errors

All sentinel errors live in `errors.go` and are matched with `errors.Is`;
`AlreadyRevokedError` is matched with `errors.As`.

| Error | Meaning |
|---|---|
| `ErrInvalidInput` | Malformed governance command input, or provisioning rejection by `GrantAppRole` (blank required field, bad enum, alias too long, bad/wildcard subject or scope, wrong sub_key, privileged/owner role, direct or inherited wider table/sequence privilege, ...). Invalid `Authorize` input is the decision reason `capability_input_invalid`, not an error. |
| `ErrConflict` | Reused stable ID or natural key with different request fields |
| `ErrAlreadyRevoked` | Target already revoked under a different revocation ID (`*AlreadyRevokedError` carries the existing one) |
| `ErrMissingRole` | Governance actor lacks the command's role |
| `ErrSelfReview` | Reviewer subject equals the Release registrant |
| `ErrSelfGrant` | Grantor is the beneficiary actor/role |
| `ErrReleaseNotFound` | Referenced/revoked Release does not exist |
| `ErrGrantNotFound` | Revoked Grant does not exist |
| `ErrDigestMismatch` | Review or Grant digests do not equal the registered Release's digests |
| `ErrSupersedesInvalid` | `supersedes_review_id` is missing, belongs to another Release, or is self |
| `ErrF4NotApplicable` | Non-nil F4 review metadata supplied for a review source that does not carry F4 metadata |
| `ErrSchemaMissing` | `capability` schema, migration ledger or one of the four fact tables is absent (`Open`/`CheckSchema`) |
| `ErrSchemaVersionMismatch` | Ledger rows differ from the embedded migrations (missing, extra, renamed or future version), or `SchemaVersion` disagrees with the embedded set |

Infrastructure failures (connection, cancellation, unexpected SQL error) are
returned as wrapped errors that match none of the sentinels and mean the
authority is unavailable.

## Authorize

`Authorize(ctx, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef,
subKey string) (contracts.AuthorizationDecision, error)` is read-only and has
no side effects. Invalid input is a deterministic refusal: `Allowed=false`,
`Reason=capability_input_invalid` (the contracts errata constant
`AuthorizationReasonInputInvalid`), a `nil` error, the canonical `ObservedAt`,
the requested `Ref` and `SubKey` echoed back, and all matched IDs empty. It is
never an authority-unavailable error. Storage failures still return the zero
decision plus a non-nil error; callers must check `error` first and treat any
non-nil error as unavailable/fail-closed, ignoring any decision fields.

All facts for one call are read by **one SQL statement** (`authorize.go`), so
under PostgreSQL READ COMMITTED they come from one statement snapshot. There is
no cache and no multi-query assembly; each call sees only currently committed
facts.

Fixed decision order (all within the snapshot):

1. Validate input: `ref.Validate()` plus non-blank ref fields, non-blank
   `caller.Subject`, non-blank `caller.Scope`, non-empty `caller.Roles` with
   non-blank entries, and `subKey == "tool:" + ref.ToolName`. Failure returns
   the deny decision with `Reason=capability_input_invalid`, `nil` error,
   `ObservedAt` set and the requested `Ref`/`SubKey` echoed (all matched IDs
   empty). No database lookup is performed for invalid input.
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
member of the contracts nine-value closed vocabulary (`allowed`, the seven
`capability_*` lookup/state codes and `capability_input_invalid`). Allow always
carries all three matched IDs.

Deny binds only objects determined up to the failing step:

| Reason | `ReleaseID` | `ReviewID` | `GrantID` |
|---|---|---|---|
| `capability_input_invalid` | — | — | — (Ref/SubKey/ObservedAt echoed; no lookup performed) |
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
violates these invariants (possible if an owner disables or drops the guard
triggers, or a superuser writes directly; the app role must never be an owner
— see `GrantAppRole`) is reported as an error with zero decision, never as an allow
(`TestCapabilityPGFailClosed` covers this corruption probe).

## Additive skill asset type and neutral ports

The same authority accepts `capability_type = 'skill'` behind the default-off
feature flag `WithSkillType(true)`:

- **Flag off (default).** `RegisterRelease` accepts only `tool` +
  `source_kind = builtin` (legacy error message), `Grant` accepts only the
  `tool:` sub_key, `RecordReview` resolves the target Release and refuses a
  skill row (including on idempotent replay), and `AuthorizeCapability`
  refuses skill references as `capability_input_invalid` with a nil error.
  Existing tool governance and `Authorize` behavior is unchanged.
- **Flag on.** `RegisterRelease` accepts `capability_type = 'skill'` paired
  with `source_kind = 'department'` and rejects unknown types, missing
  versions/digests and mismatched source kinds with `ErrInvalidInput`. Skill
  rows reuse the existing columns with asset semantics: `capability_id =
  tool_name =` skill name, `tool_digest =` content-addressed body digest,
  `server_id =` origin namespace. Review, grant, revoke and persistence are the
  same commands and tables (no second registry, whitelist or revocation file).
- **Lifecycle.** `active | revoked` only: a release is active until a
  `RevokeRelease` row targets it; revocation takes effect on the next
  `Authorize`/`AuthorizeCapability` call (`capability_release_revoked`). There
  is no other transition, hot upgrade or downgrade.
- **Registration is not availability.** A registered skill release is denied
  until approved by a separate reviewer and granted to the caller/scope; the
  skill grant `sub_key` is `skill:<skill-name>` and is pinned to the release
  type in Go and by the `grants_guard_insert` trigger.
- **Legacy port isolation.** `Authorize` (tool port) filters
  `capability_type = 'tool'`, so a skill release is never resolvable through
  the tool-only `contracts.CapabilityToolRef` even if its storage columns are
  spelled as a tool ref.

Neutral shapes in `asset.go` (additive; `contracts.CapabilityToolRef` and
`contracts.CapabilityAuthorizer` keep their signatures):

| Type | Meaning |
|---|---|
| `CapabilityRef` | neutral identity `{Type, ID, Version, Digest}`; `Type` is `tool` or `skill`; `CapabilityRefFromToolRef` maps the tool ref |
| `SkillAsset` | minimal skill shape `{Name, Version, BodyDigest, Source, Lifecycle}`; `Source` must be the department self-produced marker `department`; `Lifecycle` is `active` or `revoked`; `Validate()` checks the closed values |
| `CapabilityAsset` | interface `{Ref() CapabilityRef; State() LifecycleState}` implemented by `SkillAsset` |
| `CapabilityAssetAuthorizer` | type-routed read port `AuthorizeCapability(ctx, caller, CapabilityRef, subKey) (CapabilityDecision, error)`; same facts and fixed decision order as `Authorize`; `Store` implements it |
| `CapabilityDecision` | neutral decision mirroring `contracts.AuthorizationDecision` with a neutral `Ref` |

The neutral port's lookup uses the release's unique capability-version key
`(capability_type, capability_id, version)` plus the exact digest, and joins
grants through the matched release's natural key. The tool port remains a
single read-only SQL statement. The external-source vocabulary, D4 injection
gates and cross-repository promotion of these ports to `VERA-Core/contracts`
are not part of this increment.

## PostgreSQL schema, migrations and roles

`capability` is owned by this module. It is not `agent`, has no foreign keys to
agent/exec/signal tables and never shares `agent.schema_migrations`.

| Table | Purpose / notable keys and constraints |
|---|---|
| `capability.schema_migrations` | `version` PK, `name`, `applied_at`; module-owned ledger (initial bootstrap creates it) |
| `capability.releases` | `release_id` PK; `capability_type IN ('tool','skill','mcp')` paired with `source_kind` (`tool`+`builtin`, `skill`+`department`, `mcp`+`operations`/`supplier`); `capability_id = tool_name` for tool/skill and `server_id || ':' || tool_name` for mcp; non-blank fields; alias 1..64 bytes or NULL; registrar role recorded; `UNIQUE (server_id, version, tool_name)` and `UNIQUE (capability_type, capability_id, version)`; lookup index on the full ref |
| `capability.reviews` | `review_seq` identity PK; `review_id` UNIQUE; FK `release_id`; self-FK `supersedes_review_id`; both digests; all F4 nullable columns present (NULL for builtin, enforced by migration 0002 CHECK `reviews_builtin_f4_null`; the Go validator keeps them NULL for tool/skill reviews and permits them for MCP reviews, where migration 0004 CHECK `reviews_mcp_snapshot_bound` requires a non-blank `asset_snapshot_ref`); `source_kind IN ('builtin','department','operations','supplier')`; reviewer role recorded; verdict CHECK; non-blank rule/evidence; `supersedes <> review_id`; index `(release_id, review_seq DESC)` |
| `capability.grants` | `grant_id` PK; subject kind CHECK; exact non-wildcard subject/scope; `sub_key` shape `('tool:' || tool_name)`, `('skill:' || tool_name)` or `('mcp:' || tool_name)` with the `grants_guard_insert` trigger pinning the prefix to the referenced release's `capability_type`; FK `(server_id, version, tool_name)` → releases; grantor/roles recorded; self-grant CHECKs; lookup indexes |
| `capability.revocations` | `revocation_id` PK; target kind `release`/`grant`; non-blank target; revoker role recorded; reason non-blank and ≤ 1024 bytes; `UNIQUE (target_kind, target_id)` |

Migrations are embedded (`migrations/*.sql`), versioned independently as
`SchemaVersion = 4` (`0001_capability_schema`, `0002_builtin_review_f4_null`,
`0003_skill_capability_type`, `0004_mcp_capability_type`). Migration 0003 is
additive: it only relaxes the closed `capability_type`/`source_kind` checks to
admit the paired `(skill, department)` rows, relaxes the grant `sub_key` CHECK
to the two typed prefixes, and adds the `grants_guard_insert` trigger.
Migration 0004 is additive in the same way: it admits the paired
`(mcp, operations|supplier)` rows, widens the capability id shape for MCP rows
to `server_id || ':' || tool_name`, widens the review source-kind set, adds
the `reviews_mcp_snapshot_bound` CHECK and widens the grant `sub_key` shape to
include `mcp:<tool_name>`. Existing tool/skill rows and their constraints
remain valid unchanged, and an older binary fails closed on a newer ledger
with `ErrSchemaVersionMismatch`.
`Migrate(ctx, dsn)` / `NewMigrator(dsn).Up(ctx)`:

- take a session advisory lock so concurrent migrators serialize;
- bootstrap `capability` schema and the migration ledger (`CREATE SCHEMA IF NOT
  EXISTS`, `CREATE TABLE IF NOT EXISTS`);
- reject ledger rows that are unknown/newer or whose name differs from the
  binary's migration (fail closed, never downgrade);
- apply each pending migration and insert its ledger row in one transaction;
- report `PreviousVersion`, final `Version` and the applied migrations.

`Open(ctx, dsn, opts...)` pings, then calls `CheckSchema`, which verifies that
`capability.schema_migrations` and all four fact tables exist and that the
ledger contains exactly the embedded migrations with matching versions and
names (not merely `max(version)`): a missing schema/table/ledger →
`ErrSchemaMissing`; a missing, extra, renamed or future ledger row, or a
`SchemaVersion` mismatch → `ErrSchemaVersionMismatch`; unreachable database →
error. Callers must treat any `Open` error as a startup failure.
`WithClock(fn)` injects the authority clock; `nil` is rejected.

### Runtime/app role

The migration/owner role runs `Migrator.Up` and `Migrator.GrantAppRole(appRole)`.
`GrantAppRole` is one fail-closed transaction and grants exactly:

- `USAGE` on schema `capability` (no `CREATE`);
- `SELECT, INSERT` on `releases`, `reviews`, `grants`, `revocations`;
- `SELECT` on `schema_migrations` (used by startup version verification);
- no privilege on any sequence (`relkind='S'`) in schema `capability`:
  `USAGE`, `SELECT` and `UPDATE` (e.g. on `reviews_review_seq_seq`, the
  identity sequence of `reviews.review_seq`) are rejected if held by the
  target or any role in its membership closure; the app role needs none
  because identity `INSERT` works without them.

The sequence probe is generic over all `pg_class.relkind='S'` relations in
schema `capability` (currently only `reviews_review_seq_seq`), so future
sequences are covered. Direct `nextval`/`setval` through the clean app role's
own connection is denied with SQLSTATE `42501` (tested), while identity
`INSERT` keeps working.

Before any change it rejects the target role (with `ErrInvalidInput`) when it:

- does not exist, or is SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE or
  REPLICATION;
- owns the `capability` schema, any relation in it, or any routine in it
  (`pg_class`/`pg_proc` ownership: an owner could alter tables, disable
  triggers or replace guard functions);
- holds, directly or through its transitive role-membership closure
  (`pg_auth_members`, regardless of INHERIT/SET options), a wider privilege:
  `CREATE` on the schema; `UPDATE` (including column-level), `DELETE`,
  `TRUNCATE`, `REFERENCES` or `TRIGGER` on the four fact tables; or anything
  beyond `SELECT` (`INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`/`REFERENCES`/
  `TRIGGER`, including column-level) on `schema_migrations`; or `USAGE`,
  `SELECT` or `UPDATE` on any sequence in schema `capability`. The checks
  use `has_table_privilege`/`has_any_column_privilege`/
  `has_sequence_privilege`, so ownership, PUBLIC grants, superuser/BYPASSRLS
  and inherited privileges are included. A role with stray wider privileges
  is rejected rather than silently "repaired": revoke those grants/remove
  memberships manually first.

It then revokes all direct privileges on those objects from the target role
and applies the grants above. In the **same transaction** it re-checks the
target's exact effective privilege set (`SELECT`/`INSERT` true on all four
fact tables, `SELECT` true on the ledger, `USAGE` true on the schema; every
other privilege above false, and no `USAGE`/`SELECT`/`UPDATE` on any schema
sequence) and the membership-closure check (including sequence privileges).
Any missing or wider privilege rolls the whole transaction back (no partial
provisioning) and returns an `ErrInvalidInput`-wrapped error. Real-PG
regressions cover a non-superuser schema owner, a non-superuser table owner,
a member inheriting a column-level `UPDATE`, direct `DELETE`, sequence
`USAGE`/`SELECT`/`UPDATE` (direct and inherited), and a BYPASSRLS role.

Scope and post-apply rollback: the recursive closure follows explicit
`pg_auth_members` edges only. PostgreSQL **predefined roles and cluster-level
capabilities are not enumerated by the closure** beyond what the `has_*`
probes already reflect on the probed capability objects; keep the app role a
dedicated plain LOGIN role with no predefined-role memberships and no elevated
attributes. A PostgreSQL superuser can always bypass these application-level
checks. The post-apply verification (effective privileges of the target plus
the closure re-check) runs in the same transaction as REVOKE/GRANT; any error
returned from the `pgx.BeginFunc` callback rolls back every privilege change,
so partial provisioning cannot commit. That failure path is covered by the
single-transaction structure and the verifier SQL probes rather than by an
injected end-to-end fault (there is no test hook inside the transaction).

The four fact tables remain append-only by privilege and by trigger. Identity
`review_seq` inserts work for the app role without sequence grants (PostgreSQL
identity columns do not require `USAGE` on the sequence for INSERT; this was
verified on PostgreSQL 16). Re-run `GrantAppRole` after future migrations.
Example provisioning (placeholders, no credentials belong in this repository):

```sql
-- as a cluster admin
CREATE ROLE vera_capability_app LOGIN PASSWORD '<secret from your secret store>'
    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
-- connect as the migration/owner role, then call in Go:
--   m, _ := capability.NewMigrator(ownerDSN); _ = m.Up(ctx); _ = m.GrantAppRole(ctx, "vera_capability_app")
-- connect the authority as vera_capability_app and call capability.Open(ctx, appDSN)
```

`Open` and all five governance commands plus `Authorize` are exercised through
a real login role holding only those grants by
`TestCapabilityPGAppRolePrivileges`; the same test exercises the ownership,
membership, sequence-privilege and role-attribute rejections, and verifies
the clean app role holds no sequence privilege and is denied direct
`setval`/`nextval`.

## Testing

Real PostgreSQL is the only acceptance backend. Unit tests cover only
database-free validation and migration metadata. PG tests are skipped when
`VERA_TEST_PG_DSN` is unset; a run with `SKIP > 0` is not a green acceptance
run. The acceptance gate `scripts/check.sh` therefore exits non-zero when the
DSN is missing and otherwise requires exit 0 / FAIL=0 / SKIP=0 / exactly 67
`--- PASS:` lines (45 top-level tests + 22 subtests). `scripts/check.sh
--unit` is the explicit database-free, non-acceptance mode. Local CI is the
only authority: run the strict script with a real PostgreSQL DSN before
pushing; GitHub Actions does not run code CI in this repository. Invoking the
script without a DSN fails by design.

```sh
export VERA_TEST_PG_DSN='postgres://<admin-user>:<password>@<host>:<port>/<existing-db>?sslmode=disable'
bash scripts/check.sh                     # strict acceptance: fails without DSN/SKIP/exact PASS
go test ./... -count=1 -v                 # raw suite; PG tests SKIP without DSN (not acceptance)
bash scripts/check.sh --unit              # opt-in DB-free quick check (not acceptance)
```

- The DSN must be a `postgres://` URL. **Its role must be a superuser** (for
  the disposable local PostgreSQL instance, e.g. the `POSTGRES_USER` of the
  service container): tests create and drop uniquely named temporary databases
  (`template0`) and cluster-wide temporary LOGIN roles with random passwords,
  transfer ownership of the capability schema/table to non-superuser probe
  roles, `ALTER ROLE ... BYPASSRLS`, grant sequence privileges and disable
  triggers in the corruption-probe test. `CREATEDB`/`CREATEROLE` alone are
  not sufficient. Never point `VERA_TEST_PG_DSN` at a shared or production
  cluster. No credentials are committed or hardcoded in tests or docs.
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
| `TestCapabilityPGConcurrentSameRequestIdempotency` | M1 regressions: 24 rounds × 8 concurrent identical RegisterRelease requests all succeed with identical original receipts and one row per release; 4 rounds × 8 different-ID same-natural-key requests give exactly one winner and `ErrConflict` losers; concurrent identical RecordReview/Grant/RevokeGrant/RevokeRelease all succeed with original receipt/one row; concurrent distinct revocation IDs for one Grant give one winner and `*AlreadyRevokedError` losers carrying that ID |
| `TestCapabilityPGReviewAppendSerialization` | deterministic lock check: another transaction holds the same Release advisory xact lock; `pg_stat_activity` observes RecordReview blocked on the advisory lock; while blocked no new review row is committed AND the identity sequence state (`last_value`, `is_called`) is unchanged (so removing the lock or moving it after INSERT/nextval fails); after commit it completes with a seq above the prior review and the next append gets a strictly higher seq |
| `TestCapabilityPGReviewEffectiveSeqNotCommitOrder` | deterministic delayed-commit check in both verdict orientations: low-seq row commits after the high-seq row already committed; effective review/Authorize stays on max `review_seq` and never regresses to the late-committed lower seq |
| `TestCapabilityPGRoleSeparationAndSelfGrant` | every command's role gate, self-review, actor/role self-grant command rejection, DB CHECK rejection of raw self-grant rows, direct-SQL self-review/digest/sub_key/wildcard rejection, independent grantor and role-subject grant |
| `TestCapabilityPGIdempotentCommands` | all five commands: same ID+fields replay returns original receipts/zero rows, changed field/actor/roles conflict; canonical role-set replay; different ReleaseID/natural key conflicts; different revocation ID reports `AlreadyRevokedError` with existing ID |
| `TestCapabilityPGReviewBindingAndExpiry` | digest mismatch, unknown release, invalid verdicts, F4 fields NULL and non-nil rejected, direct-SQL F4 non-NULL rejected by migration-0002 CHECK, supersedes same-release chain, valid_until before/equal/after boundaries (half-open), new approved supersedes expiry/rejection, old rows immutable |
| `TestCapabilityPGNewVersionNoInheritance` | new version/digest and alias-only Release require their own review and grant; old facts never match; wrong scope/subject fail; alias is not identity |
| `TestCapabilityPGRevokeArms` | grant revocation leaves other grants, release revocation blocks all/new grants, tie-break `(granted_at DESC, grant_id DESC)`, new Grant restores only when Release stays unrevoked, reopen/re-seed does not revive, duplicate revocation returns existing ID, missing targets typed errors |
| `TestCapabilityPGFailClosed` | unknown refs/wrong digest/version/server/tool; invalid caller/ref/subKey inputs return `Allowed=false`, `Reason=capability_input_invalid`, nil error, echoed ref/subKey and ObservedAt, empty IDs; wrong scope denies; canceled context/closed store/missing table return zero decision + error; corrupt effective review facts (reviewer==registrant or digest mismatch) return error + zero decision; healthy store works afterwards |
| `TestCapabilityPGConcurrentRevokeVisibility` | uncommitted revocation/review invisible until commit, precheck allow then revocation before admission denies next read, concurrent Authorize during release revocation sees only the old allow state or new release_revoked (never allow after revoked), no stale cache |
| `TestCapabilityPGMigrationAndSchemaCheck` | fresh DB missing schema; all migrations applied with exact names; no agent schema; table list; ledger future/empty row, renamed ledger row and missing `grants` table all rejected by `Open` (`ErrSchemaVersionMismatch`/`ErrSchemaMissing`); second Migrate no-op |
| `TestCapabilityPGMigrationSerializes` | concurrent Migrate serializes to one application of every embedded migration and one ledger row per migration; embedded migrations ordered/current |
| `TestCapabilityPGAppRolePrivileges` | `GrantAppRole` rejects non-superuser schema owner, non-superuser table owner, a member inheriting column-level UPDATE, a direct DELETE grant, direct sequence USAGE/SELECT/UPDATE (zero partial provisioning and unchanged probe state), a member inheriting sequence USAGE, and a BYPASSRLS role; catalog privilege checks (including no sequence privileges for the clean app role); app-role Open + full lifecycle + revocation; app-role UPDATE/DELETE/TRUNCATE/DDL/ledger writes and `setval`/`nextval` rejected with 42501 and zero fact/sequence change; owner trigger rejection while triggers are enabled |
| `TestPublicValidationWithoutDatabase` | blank DSN validation, sub_key helper and first-slice constants |
| `TestCapabilityPGMCPRegisterExpandsPerToolReleases` | one MCP server release expands atomically into sorted per-tool release rows sharing the snapshot digest; identical replay returns original rows without new facts; changed field/natural-key conflicts; over-long qualified name refused without rows; supplier source kind accepted; raw SQL rejects unpaired source kind, wrong capability id shape, wrong grant sub_key and snapshot-less MCP review |
| `TestCapabilityPGMCPReviewGrantAuthorizeExactTool` | MCP review persists F4 fields and requires `asset_snapshot_ref`; replay idempotent; self-review refused; grant uses exact `(server_id, version, tool_name)` + `mcp:` sub_key; ungranted tool is `grant_missing`, wrong digest `release_unknown`, wrong sub_key refused; neutral `AuthorizeCapability` port authorizes the same tool; new version does not inherit grants; `ListMCPReleases` returns active rows |
| `TestCapabilityPGMCPRevokeVersionBlocksAllTools` | `RevokeMCPServerVersion` appends one release revocation per tool in one transaction, blocks both tools (`release_revoked` on both ports), derives revoked lifecycle in `ListMCPReleases`, is idempotent on replay, conflicts on changed reason, returns `*AlreadyRevokedError` for another id, refuses non-MCP or unknown versions, and facts survive a fresh store after restart |
| `TestCapabilityPGMCPRegisterRejectsConflictingToolSets` | after a full server release registration, a same-ReleaseID disjoint tool subset with a different digest, a different-ReleaseID disjoint tool set on the same `(server_id, version)`, a strict same-ReleaseID subset and a ReleaseID prefix borrowed by another server/version all return `ErrConflict` with zero new rows; an identical full-overlap replay still returns the original receipt |
| `TestCapabilityPGMCPFlagOffParity` | a default flag-off store rejects MCP register/authorize/neutral-authorize/list/revoke/grant/review as input invalid (including a `tool:` sub_key grant naming an existing MCP release), while the legacy tool register-review-grant-authorize flow still succeeds unchanged |

Last recorded run (2026-12-16, Windows host, Go 1.27.5 toolchain for the
`go 1.27.4` module, PostgreSQL 16.16):

- `go test ./... -count=1 -v` with `VERA_TEST_PG_DSN` set:
  `PASS`, `ok github.com/VERA-Toolkit/VERA-Capability 38.303s`, 19
  `--- PASS` lines (17 top-level tests, 2 subtests), 0 `FAIL`, 0 `SKIP`.
- `CGO_ENABLED=1 go test -race ./... -count=1 -v` with the same DSN: `PASS`,
  `ok ... 32.633s`, 19 `PASS`, 0 `FAIL`, 0 `SKIP`, exit 0.
- `gofmt -l .` empty; `go vet ./...` clean; `go build ./...` clean.
- `bash scripts/check.sh` with `VERA_TEST_PG_DSN` set: exit 0,
  `ACCEPTANCE PASS: exit=0 PASS=19 SKIP=0 FAIL=0` (`ok ... 16.221s`).
  Without the DSN: exit 2, `ACCEPTANCE FAILED: VERA_TEST_PG_DSN is required`.
  `bash scripts/check.sh --unit` (no DSN, opt-in): exit 0,
  `UNIT MODE (not acceptance evidence): exit=0 PASS=1 FAIL=0 SKIP=16`.
- Mutation checks on `TestCapabilityPGReviewAppendSerialization`: with the
  `lockReviewAppend` call disabled, it fails with "RecordReview did not block
  on the per-release advisory lock" (exit 1). With the lock call moved to
  after `insertReviewRow` (so INSERT/nextval happened before acquiring the
  lock), it fails with "review identity sequence advanced while RecordReview
  was blocked on the advisory lock: (last_value=1,is_called=true) ->
  (last_value=2,is_called=true)" (exit 1). Both mutations were reverted from
  backups; the restored file was SHA-256 verified identical before the final
  runs above.

No coverage percentage is claimed; the tests above are the evidence. Real-PG
acceptance requires `VERA_TEST_PG_DSN` to be set; without it the PG tests are
skipped and only the pure validation test runs.

## Deviations, implementation choices and pending errata

None of the items below is claimed as frozen owner/ADR text.

1. **Invalid `Authorize` input — resolved by contracts errata (no longer an open
   blocker).** Lead decision 2026-12-16: `VERA-Core` commit
   `6a0e52c57f1164afa5e7e9243a3d4e2be030a018` (PR #5) adds
   `AuthorizationReasonInputInvalid = "capability_input_invalid"` to the closed
   vocabulary (nine values). This module pins that commit's pseudo-version
   `v0.0.0-20261216071849-6a0e52c57f11`; `Authorize` returns `Allowed=false`,
   `Reason=capability_input_invalid`, `nil` error with `ObservedAt`, the
   requested `Ref`/`SubKey` echoed and all matched IDs empty for invalid
   caller/ref/subKey input (`TestCapabilityPGFailClosed`). Storage/query
   failures remain `(zero, error)` with error precedence. The main design
   document's errata is still being supplemented by the lead; it does not
   change this module's behavior.
2. **Dependency pin history.** The initial task pin
   `v0.0.0-20261216020036-104c61269ea0` predated CA-1; the lead approved the
   CA-1 pseudo-version `v0.0.0-20261216054047-283567fa3ac2` and then directed
   this module to the input-invalid errata commit
   `6a0e52c57f1164afa5e7e9243a3d4e2be030a018`
   (`v0.0.0-20261216071849-6a0e52c57f11`). The main repository's own dependency
   pins are not changed by this task.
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
   Deterministic evidence: `TestCapabilityPGReviewAppendSerialization` observes
   a RecordReview backend waiting on the advisory lock via `pg_stat_activity`
   with zero rows inserted while a raw lock holder is open, then completes with
   a positive seq after the holder commits and the next append gets a higher
   seq; removing the advisory lock call makes this test fail (mutation-checked).
   `TestCapabilityPGReviewEffectiveSeqNotCommitOrder` additionally commits a
   low-seq raw transaction after a high-seq row already committed in both
   verdict orientations and checks that SQL `max(review_seq)` and `Authorize`
   keep the high-seq review effective (the effective review never regresses to
   the late-committed lower seq).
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
     `ErrF4NotApplicable` rather than silently stored; migration 0002 adds
     `reviews_builtin_f4_null` so direct SQL cannot populate those columns on
     a builtin review either.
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
     SQLSTATE `42501` for every role including the owner while the triggers
     are enabled. An owner can disable or drop triggers (and owners can alter
     tables or replace guard functions), so triggers are not an owner
     boundary; `GrantAppRole` rejects every capability-schema/relation/
     routine owner to keep the app role unable to do so.
   - Authority timestamps (`registered_at`, `reviewed_at`, `granted_at`,
     `revoked_at`, `ObservedAt`) and `valid_until` are normalized to UTC and
     truncated to microseconds (PostgreSQL precision); `valid_until` is
     half-open. The clock is injected via `WithClock` (default `time.Now`).
   - An unknown/malformed stored verdict encountered by `Authorize` is an error
     (zero decision), never an allow.
6. **App role details and provisioning hardening.** The app role holds **only**
   the privileges listed above: `USAGE` on schema `capability`, `SELECT` and
   `INSERT` on the four fact tables, and `SELECT` on `schema_migrations`. It
   holds no `CREATE` on the schema and **no `USAGE`/`SELECT`/`UPDATE` on any
   sequence in the schema** (all sequence privileges are rejected for the
   target and its membership closure; identity `INSERT` needs none). The
   migration/owner role is the DSN used for `Migrate` and `GrantAppRole`.
   `GrantAppRole` validates, in one transaction, that the target role exists,
   is a plain non-privileged role (no SUPERUSER/BYPASSRLS/CREATEDB/CREATEROLE/
   REPLICATION), owns no schema, relation or routine in `capability`, and
   neither it nor any role in its transitive membership closure holds wider
   privileges (including inherited, column-level, PUBLIC and sequence
   privileges); it then REVOKEs/GRANTs and re-checks the exact effective
   privilege set and closure, rolling everything back on any mismatch. The
   closure walk covers explicit `pg_auth_members` only; PostgreSQL predefined
   roles and cluster-level capabilities are outside that walk beyond what the
   `has_*` probes reflect on capability objects, and a PostgreSQL superuser
   can always bypass these checks. A role that already carries stray wider
   privileges is rejected, not repaired; clean it up manually first. Tests
   create temporary LOGIN roles (random passwords) so the privilege model and
   the owner/member/sequence/attribute rejections are exercised through real
   non-superuser connections. Production credential/role provisioning is
   deployment-owned; no admin DSN is stored in this repository. **The
   integration test harness requires the `VERA_TEST_PG_DSN` role to be a
   superuser** on a disposable local PostgreSQL instance (it creates/drops
   temp databases and cluster-wide temp roles, transfers ownership,
   `ALTER ROLE ... BYPASSRLS`, grants sequence privileges and disables
   triggers in a corruption probe); `CREATEDB`/`CREATEROLE` alone are not
   sufficient.
7. **Not implemented (by CA-2 scope / not claimed).** Agent-side builtin adapter
   and manifest/digest projection, runtime wiring and `VERA_AGENT_CAPABILITY_MODE`
   startup switch (CA-3), direct HTTP route guard, composition-root seed/CLI,
   audit/journal event projection, HTTP admin surface, MCP multi-tool
   release tables, skill discovery/loader/agent wiring, external skill sources,
   F4 non-builtin sources, grant conditions/expiry, in-flight
   revocation, and any performance/caching claim. `Authorize` is always a single
   SQL round trip by design (no cache). The main repository was not modified.

8. **Additive skill asset type (2026-12-31, not claimed as frozen spec).**
   - The skill type is gated by `WithSkillType(bool)`, default `false`. The
     flag lives on the `Store`; schema migration 0003 is applied
     unconditionally and is additive, so a flag-off binary still uses the same
     tool-only behavior on the same schema.
   - `source_kind` admits only `department` for skills (core scope: internally
     authored department skills). External sources and their injection gates
     are deferred to a later additive change.
   - For skill rows the existing single-asset columns carry the asset
     identity (`capability_id = tool_name`, `tool_digest` = body digest,
     `server_id` = origin namespace); the column names remain for backward
     compatibility. `AssetDigest`/F4 metadata stays rejected for every review
     by the Go validator (no skill path populates it yet; migration 0002's
     `reviews_builtin_f4_null` already allows non-builtin rows to do so later).
   - The neutral `CapabilityRef`/`CapabilityAsset`/`SkillAsset`/
     `CapabilityAssetAuthorizer` shapes are declared in this module. Promoting
     the cross-module port to `VERA-Core/contracts` (for agent-side
     consumption) is a follow-up decision for the lead.
   - `SkillAsset.Lifecycle` is a value shape only; the stored lifecycle is
     derived from the append-only revocation facts (active until
     `RevokeRelease`), with no archive/review/expiry states.
   - **Read-only skill release listing (`ListSkillReleases`).** `Store.ListSkillReleases(ctx)`
     returns every skill release (`SkillAsset`: name, version, body digest,
     source, derived lifecycle) ordered by `(capability_id, version,
     release_id)`. It is one read-only query over the existing `releases` and
     `revocations` tables (no new table, column or state), excludes tool
     releases, derives `active`/`revoked` from the append-only revocation
     facts exactly like the authorization path, and refuses with
     `ErrInvalidInput` while `WithSkillType` is disabled. It carries no body
     content and grants nothing: availability is still decided by
     `AuthorizeCapability`.
   - **Restart persistence.** `TestCapabilityPGSkillRestartPersistence` closes
     every pool and reopens fresh authority instances: the persisted skill
     release, review and grant still authorize after the first restart, and a
     soft revocation is durable across a second restart (fresh instance refuses
     with `release_revoked`; `ListSkillReleases` reports the revoked
     lifecycle).
   - **Authorization refusal arms.** `TestCapabilityPGSkillAuthorizationRefusals`
     pins the skill refusals on the real authority: unknown release
     (`release_unknown`), reviewed release without a grant (`grant_missing`),
     wrong scope or subject (`grant_missing`), a new version without its own
     grant (no inheritance), a rejected review (`review_rejected`) and the
     self-review role gate.
   - **Rollback.** Migration 0003 ships no down migration and `Open` never
     reverses an applied migration. Rolling back the skill capability is the
     feature flag: deploy a binary without `WithSkillType(true)` (or revert
     the commit) and the authority returns to tool-only behavior on the same
     additive v3 schema. Skill rows written while the flag was on stay in
     place (append-only, never deleted) and are refused by the flag gate on
     every governance command and authorization decision; existing tool rows
     and constraints are unaffected. Reverting the schema itself is a manual
     operation (drop the `grants_guard_insert` trigger and restore the
     stricter pre-0003 CHECK constraints after removing skill rows); no
     script for it is shipped.

9. **Additive MCP asset type (2026-12-31, not claimed as frozen spec).**
   - The MCP type is gated by `WithMCPType(bool)`, default `false`; migration
     0004 is applied unconditionally and is additive. The usable rollback is
     the feature flag on the same v4 schema (a flag-off binary refuses every
     MCP command/reference fail-closed and keeps legacy tool/skill behavior).
     Reverting the binary alone requires matching schema state: a schema-v3
     binary fails closed on a v4 ledger with `ErrSchemaVersionMismatch`; facts
     stay append-only and are never deleted.
   - One server release is expanded into per-tool release rows in the same
     table (no separate server/tool registry tables). `ReleaseID` is the
     server release identity and each row derives `<ReleaseID>:<tool_name>`.
   - `source_kind` admits only `operations` and `supplier` for MCP; external
     supply-chain onboarding and review workflows are out of scope for this
     module.
   - MCP reviews bind the reviewed snapshot through `asset_snapshot_ref`
     (Go validator + migration-0004 CHECK); the other F4 evidence columns are
     optional non-blank metadata. MCP tool annotations and idempotency
     semantics are consumed elsewhere; this module stores declarations only.
   - `RevokeMCPServerVersion` appends one per-tool release revocation fact;
     it is not a separate revocation target kind, so the existing
     `authorizeSQL` release-revocation join blocks every tool of the version
     without special cases.

## Additive MCP asset type (feature-flagged)

The same authority accepts `capability_type = 'mcp'` behind the default-off
feature flag `WithMCPType(true)`:

- **Flag off (default).** `RegisterMCPServerRelease`, `RevokeMCPServerVersion`
  and `ListMCPReleases` fail with `ErrInvalidInput`; `Authorize` and
  `AuthorizeCapability` treat MCP references or `mcp:` sub_keys as input
  invalid (deterministic denial with a nil error); `Grant`/`RecordReview` on a
  stored MCP release are refused by the type gate even on replay. Tool and
  skill behavior is unchanged.
- **Flag on.** `RegisterMCPServerRelease(ctx, actor, cmd)` expands one server
  release into one immutable per-tool release row per declared tool in a
  single transaction. Each row uses `capability_id = server_id || ':' ||
  tool_name`, `tool_digest` = the tool digest, shared `release_digest` = the
  reviewed server snapshot digest, `source_kind` = `operations` or `supplier`,
  and derived `release_id = <server release_id>:<tool_name>`. The response
  `MCPServerRelease` carries the shared header and every row ordered by tool
  name. Identical replay returns the original rows; a differing field, partial
  fact set or natural-key collision is `ErrConflict` with zero new rows.
- **Bounded identity.** `server_id` and `tool_name` must each match
  `^[A-Za-z0-9][A-Za-z0-9_.-]*$` and the full qualified name
  `mcp:<server_id>:<tool_name>` must be at most 64 bytes; otherwise the
  registration is refused with `ErrInvalidInput` (never truncated).
  `MCPCapabilityID`, `MCPQualifiedToolName` and `MCPSubKey` expose the same
  derivations.
- **Reviews.** MCP reviews may populate the F4 evidence columns
  (`asset_digest`, `asset_snapshot_ref`, `supplier_ref`, `transport_kind`,
  `credential_ref`, `conditions`) and must provide a non-blank
  `asset_snapshot_ref` (enforced in Go and by the migration-0004 CHECK). Tool
  and skill reviews keep the NULL-only F4 rule.
- **Grants and authorization.** Grants use the unchanged exact
  `(server_id, version, tool_name)` triple plus `sub_key = mcp:<tool_name>`;
  `Authorize` routes by the sub_key prefix (`tool:` vs `mcp:`) and
  `AuthorizeCapability` accepts `CapabilityRef{Type: "mcp", ID:
  "<server_id>:<tool_name>", ...}`. Every decision still reads current
  committed facts in one statement; new versions do not inherit grants.
- **Review-state projection.** `ListMCPReleaseReviewStates(ctx)` returns every MCP per-tool release with its derived lifecycle and the derived state of its latest review (`missing`, `rejected`, `mismatched`, `expired`, `malformed`, `approved`), additive to `ListMCPReleases` and flag-gated the same way. Consumers that expose tool metadata require `active` with `approved` latest review and matching digests.
- **Server-version revocation.** `RevokeMCPServerVersion(ctx, actor, cmd)`
  appends one release revocation per tool row of `(server_id, version)` in a
  single transaction (derived ids `<revocation_id>:<tool_name>`, ordered by
  tool name) and refuses non-MCP releases or unknown versions. Replay is
  idempotent; a different revocation id returns `*AlreadyRevokedError` and no
  partial revocation is committed. `ListMCPReleases` returns every per-tool
  row with the lifecycle derived from the append-only revocation facts.

## License

Apache License 2.0 (see `LICENSE`). The Go files and SQL migration carry SPDX
headers.
