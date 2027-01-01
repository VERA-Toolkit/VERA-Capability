# Changelog

All notable changes to `VERA-Capability` are recorded here.

## [Unreleased] — 2026-12-31 — Additive MCP asset type

- **Neutral MCP identity vocabulary.** The MCP sub_key, capability-id and qualified-name constructors, the 64-byte qualified-name bound, the identity-part grammar validator, and the closed lifecycle and MCP review-state sets now delegate to / alias the neutral definitions in `VERA-Core/contracts`. Exported values, error taxonomy, validation results and behavior are unchanged; the acceptance `--- PASS:` count remains 67.

- **MCP release review-state projection.** Add `ListMCPReleaseReviewStates(ctx)` returning every MCP per-tool release with lifecycle and the derived latest-review state (`missing`/`rejected`/`mismatched`/`expired`/`malformed`/`approved`), computed from the highest `review_seq` row with digest/self-review/expiry checks; additive read-only query, flag-gated, existing listing unchanged. Additive `snapshot_digest` projection field aliases the shared per-server release digest for runtime snapshot checks. Acceptance `--- PASS:` count is now 67 (adds real-PG coverage for review supersede ordering and clock-driven review expiry, plus shared canonical digest vectors).

- **Migration 0004 (`mcp_capability_type`).** Additive schema extension of the
  same tables: `capability_type IN ('tool','skill','mcp')` paired with
  `source_kind` (`tool`+`builtin`, `skill`+`department`, `mcp`+`operations` or
  `supplier`); MCP rows use `capability_id = server_id || ':' || tool_name`;
  reviews `source_kind IN ('builtin','department','operations','supplier')`
  plus the `reviews_mcp_snapshot_bound` CHECK requiring a non-blank
  `asset_snapshot_ref` for MCP reviews; grant `sub_key` shape gains
  `mcp:<tool_name>` (the existing `grants_guard_insert` trigger already pins
  `release_type || ':' || tool_name`). Existing tool and skill rows and
  constraints stay valid; `SchemaVersion` is now 4.
- **Default-off feature flag `WithMCPType(bool)`.** Flag off keeps the exact
  tool/skill validation, governance and authorization behavior and rejects
  MCP commands or references fail-closed (`ErrInvalidInput` for commands and
  `capability_input_invalid` decisions for the read-side ports).
- **Server release expansion.** `RegisterMCPServerRelease(ctx, actor, cmd)`
  appends one immutable per-tool release row per declared tool in a single
  transaction, sharing the server `release_digest` and metadata, with derived
  `release_id = <server release_id>:<tool_name>`, `capability_id = server_id ||
  ':' || tool_name`, and bounded qualified identity
  `mcp:<server_id>:<tool_name>` (parts match
  `^[A-Za-z0-9][A-Za-z0-9_.-]*$`, full name ≤ 64 bytes). Identical replay
  returns the original rows; differing fields, partial fact sets and natural
  key collisions are `ErrConflict` with zero new rows. The single-release
  `RegisterRelease` path still refuses `type:mcp` and points at this command.
- **Authorization.** Grants keep the exact `(server_id, version, tool_name)`
  triple with `sub_key = mcp:<tool_name>`; `Authorize` routes by sub_key
  prefix (`tool:` vs `mcp:`) with the same single-statement decision order,
  and `AuthorizeCapability` accepts `CapabilityRef{Type: "mcp", ID:
  "<server_id>:<tool_name>", ...}` behind the flag. New versions never inherit
  grants.
- **Reviews.** `RecordReview` allows the F4 evidence columns for MCP releases
  (requiring a non-blank `asset_snapshot_ref`), while tool and skill reviews
  keep the NULL-only F4 rule and the existing error sentinel.
- **Server-version soft revocation.** `RevokeMCPServerVersion(ctx, actor,
  cmd)` appends one release revocation per tool row of `(server_id, version)`
  in a single transaction (derived ids `<revocation_id>:<tool_name>`, ordered
  by tool name), refuses non-MCP releases or unknown versions, is idempotent
  on identical replay, and returns `*AlreadyRevokedError` for another
  revocation id; no partial revocation is committed.
- **Read-only listing.** `ListMCPReleases(ctx)` returns every MCP per-tool
  release with the lifecycle derived from the append-only revocation facts,
  flag-gated like the other MCP paths.
- **Registration consistency.** Registration locks both the server-release id
  and the `(server_id, version)` natural scope in the transaction and rejects
  any pre-existing partial, disjoint or differing fact set for that server
  version or derived release-id prefix as `ErrConflict` (an exact full-overlap
  replay remains idempotent). This closes a conflict gap where a disjoint tool
  subset could have been registered under the same release id or server
  version with a different snapshot digest.
- **Tests.** New unit and real-PostgreSQL tests cover flag-off parity,
  per-tool expansion, shared snapshot digest, replay/conflict, bounded names,
  F4 review binding, exact-tool authorization (tool and neutral ports), grant
  non-inheritance, server-version revocation/all-tool blocking, idempotent
  replay, already-revoked handling, restart persistence, derived listing and
  raw SQL constraints (type/source pairing, capability id shape, grant sub_key
  trigger and snapshot-bound reviews). Acceptance `--- PASS:` count is now 62.

## [Unreleased] — 2026-12-31 — Additive skill asset type

- **Migration 0003 (`skill_capability_type`).** Additive schema extension to
  the same tables: `capability_type IN ('tool','skill')` paired with
  `source_kind` (`tool`+`builtin`, `skill`+`department`), reviews
  `source_kind IN ('builtin','department')`, grant `sub_key` shape accepting
  `tool:<name>` or `skill:<name>` plus the `grants_guard_insert` trigger
  pinning the prefix to the referenced release's type. Existing tool rows and
  constraints stay valid; `SchemaVersion` is now 3.
- **Neutral asset ports (`asset.go`).** Additive `CapabilityRef`,
  `CapabilityAsset`, `SkillAsset`, `CapabilityDecision` and
  `CapabilityAssetAuthorizer` (`AuthorizeCapability`) alongside the unchanged
  tool-only `contracts.CapabilityToolRef` / `contracts.CapabilityAuthorizer`.
  The legacy `Authorize` query filters `capability_type = 'tool'` so skill
  releases are unreachable from the tool port.
- **Default-off feature flag `WithSkillType(bool)`.** Flag off keeps the exact
  tool-only validation/error messages and refuses skill references as
  `capability_input_invalid`. Flag on accepts skill registration, review,
  grant (`skill:<name>` sub_key), revocation and neutral authorization with
  the same role gates, idempotency and decision order; registration is not
  availability, and revocation takes effect on the next decision.
- **Tests.** Five database-free internal validation/contract tests and three
  real-PostgreSQL tests (flag-off legacy behavior, flag-on lifecycle including
  revoked, rejections and raw-SQL constraint/trigger guards); acceptance
  `--- PASS:` count is now 47.
- **Review flag gate before replay; neutral F4 message; rollback note.**
  `RecordReview` now resolves the target Release and applies the skill-type
  flag before the idempotent replay lookup, so a flag-off binary refuses a
  review ID that was recorded while the flag was on (matching the
  pre-transaction refusal of `RegisterRelease` and `Grant`) instead of
  returning the stored row. The `ErrF4NotApplicable` message no longer says
  `builtin` (it names the review source, which is `department` for skills).
  README documents that migration 0003 has no down migration and that rollback
  is the feature flag on the same additive schema.
- **Read-only skill release listing.** `Store.ListSkillReleases(ctx)` returns
  every skill release as a `SkillAsset` with the lifecycle derived from the
  append-only revocation facts, ordered deterministically, flag-gated
  (`ErrInvalidInput` when `WithSkillType` is off), with one new real-PostgreSQL
  test covering ordering, tool exclusion, active/revoked derivation and the
  flag gate. Acceptance `--- PASS:` count is now 49.
- **Skill restart persistence test.** `TestCapabilityPGSkillRestartPersistence`
  closes every connection pool and reopens fresh authority instances: the
  persisted release, review and grant still authorize the skill after the
  first restart; a soft revocation is durable and a fresh instance refuses the
  release with `release_revoked` while `ListSkillReleases` reports the revoked
  lifecycle. Acceptance `--- PASS:` count is now 50.
- **Skill authorization refusal arms test.**
  `TestCapabilityPGSkillAuthorizationRefusals` covers the real-authority
  refusals for skills: `release_unknown`, `grant_missing` (no grant, wrong
  scope, wrong subject), no grant inheritance by a new version,
  `review_rejected` and the self-review role gate. Acceptance `--- PASS:` count
  is now 51.

## [Unreleased] — 2026-12-16 — CA-2 std re-review R1/R2

- **R1 sequence privileges in `GrantAppRole`.** The ownership/privilege
  closure and post-apply effective-privilege checks now cover every sequence
  (`relkind='S'`) in schema `capability` using `has_sequence_privilege` for
  `USAGE`, `SELECT` and `UPDATE`. A target role (or any role in its
  transitive membership closure) holding any sequence privilege — e.g.
  `USAGE`/`UPDATE` on `reviews_review_seq_seq`, which would allow
  `nextval`/`setval` to manipulate `review_seq` — is rejected with
  `ErrInvalidInput` before any REVOKE/GRANT, and the post-apply verification
  re-checks the same predicate for the target role. Real-PG regressions:
  direct sequence `USAGE`, `SELECT`, `UPDATE` probes are rejected with zero
  partial provisioning and unchanged probe state; a member inheriting
  sequence `USAGE` through a group is rejected; the clean app role holds no
  sequence privilege and direct `setval`/`nextval` through its own
  connection fail with SQLSTATE `42501` while identity INSERT still works.
- **R2 documentation corrections.** README no longer claims only a superuser
  can disable triggers: while triggers are enabled even the owner's direct
  DML is rejected with `42501`, but an owner can `DISABLE`/`DROP` triggers
  (and a schema/relation/routine owner can alter objects or replace guard
  functions), so `GrantAppRole` rejects every capability-schema/relation/
  routine owner and that is the owner boundary. README also aligns "only
  privileges" with the sequence checks, records the closure scope boundary
  (explicit `pg_auth_members`; predefined roles and cluster-level
  capabilities are not enumerated beyond what `has_*` reflects), documents
  the post-apply rollback guarantee and its non-fault-injected coverage, and
  states that the `VERA_TEST_PG_DSN` role must be a superuser on a disposable
  cluster (CREATEDB/CREATEROLE alone are insufficient).
- **Stronger concurrency evidence (optional review item).**
  `TestCapabilityPGReviewAppendSerialization` now first appends a review and
  records the identity sequence state, then while a RecordReview waiter is
  observed blocked on the per-release advisory lock asserts that both the
  committed review count and `(last_value, is_called)` of
  `reviews_review_seq_seq` are unchanged. This catches not only removing the
  lock but also moving lock acquisition after the INSERT/nextval. CI now also
  runs a race-enabled real-PostgreSQL step enforcing the same exact
  PASS/SKIP/FAIL counts.

## [Unreleased] — 2026-12-16 — CA-2 review fixes (spec + std NO-GO items)

- **M1 concurrency idempotency fix (RegisterRelease).** Natural-key and
  capability-version prechecks that observe a row carrying the same
  `ReleaseID` now settle it through the same-request comparison
  (`releaseMatches`: matching replay returns the original receipt, differing
  fields return `ErrConflict`); a hit with a different `ReleaseID` remains
  `ErrConflict`. A race that reaches INSERT is still settled by the
  unique-violation retry. Added real-PG regressions: 24 rounds × 8 concurrent
  identical RegisterRelease requests all succeed with one row/identical
  receipts; 4 rounds × 8 different-ID same-natural-key requests produce
  exactly one winner and `ErrConflict` losers; concurrent identical
  RecordReview/Grant/Revoke calls all return the original receipt with one
  row; distinct revocation IDs racing for one Grant yield one winner and
  `ErrAlreadyRevoked` losers carrying the winner's ID.
- **GrantAppRole security hardening.** Provisioning now runs in one
  transaction: precheck rejects superuser / BYPASSRLS / CREATEDB / CREATEROLE
  / REPLICATION roles, owners of the capability schema, any relation or any
  routine in it, and any target/membership-closure role holding wider
  privileges (schema CREATE; UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER on the
  four fact tables; anything beyond SELECT on the ledger; includes inherited,
  column-level and PUBLIC grants). After REVOKE/GRANT it re-checks the exact
  effective privilege set and the closure, rolling the whole transaction back
  and returning an `ErrInvalidInput`-wrapped error on any wider/missing
  privilege. Real-PG regressions cover a non-superuser schema owner, a
  non-superuser table owner, a member inheriting a column-level UPDATE,
  a direct DELETE grant and a BYPASSRLS role.
- **Contracts errata for invalid Authorize input.** Dependency updated to
  `VERA-Core v0.0.0-20261216071849-6a0e52c57f11` (commit `6a0e52c57f116…`,
  PR #5), which adds `AuthorizationReasonInputInvalid = capability_input_invalid`
  (closed vocabulary of nine values). `Authorize` now returns
  `Allowed=false`, `Reason=capability_input_invalid`, `nil` error with the
  canonical `ObservedAt`, the requested `Ref`/`SubKey` echoed and all matched
  IDs empty for invalid caller/ref/sub_key inputs. Storage failures still
  return the zero decision plus an error. README/tests updated.
- **Schema migration 0002 + startup validation.** Migration
  `0002_builtin_review_f4_null` adds the DB CHECK that builtin reviews keep
  all F4-only metadata columns NULL (direct SQL cannot populate them);
  `SchemaVersion = 2`. `CheckSchema` now verifies the ledger and all four fact
  tables exist and that the ledger rows exactly match the embedded migration
  versions and names (not just max(version)); tests cover renamed ledger
  rows and a missing fact table.
- **Deterministic concurrency evidence for review sequencing.** Added
  `TestCapabilityPGReviewAppendSerialization` (another connection holds the
  same Release advisory xact lock; RecordReview is observed blocked on the
  advisory lock with zero inserted rows until the holder commits, then gets
  the next sequence value and the following append gets a higher one) and
  `TestCapabilityPGReviewEffectiveSeqNotCommitOrder` (low-seq transaction
  commits after the high-seq transaction in both verdict orientations; the
  effective review/Authorship decision follows max `review_seq` and never
  regresses to the late-committed lower seq). The append-serialization test
  fails if the advisory lock is removed (mutation-checked).
- **Acceptance gate.** `scripts/check.sh` now defaults to strict acceptance:
  missing `VERA_TEST_PG_DSN` exits 2, and the run must finish exit 0 with
  FAIL=0, SKIP=0 and exactly `VERA_CAPABILITY_EXPECTED_PASS` (19) `--- PASS:`
  lines. Database-free checks require explicit `--unit` and are labelled
  "UNIT MODE (not acceptance evidence)". Added `.github/workflows/ci.yml`
  with a real `postgres:16-alpine` service that runs the same gate and
  asserts the no-DSN invocation fails closed.
- README records the idempotency check order (role gate + input validation
  before replay/conflict decisions), the updated dependency pin, the C2
  `sub_key` errata still pending the main repository, and the resolved
  invalid-input reason.

## [Unreleased] — 2026-12-16 — CA-2 first slice

- Added the independent Go module `github.com/VERA-Toolkit/VERA-Capability`
  (Go 1.27.4), initially depending on the CA-1 `VERA-Core` contracts
  pseudo-version `v0.0.0-20261216054047-283567fa3ac2` (later advanced to the
  input-invalid errata commit; see the review-fix section above) and `pgx/v5`.
  It imports no agent/router/internal code and does not duplicate the CA-1
  value types.
- Added the PostgreSQL `capability` schema (migration `0001_capability_schema`)
  with append-only `releases`, `reviews`, `grants`, `revocations`, an
  independent `capability.schema_migrations` ledger, an embedded `Migrator`,
  schema version validation on `Open`, and `GrantAppRole` for SELECT/INSERT-only
  runtime roles. UPDATE/DELETE/TRUNCATE are rejected by privileges and triggers
  (SQLSTATE 42501).
- Added the governance command surface: `RegisterRelease`, `RecordReview`,
  `Grant`, `RevokeRelease`, `RevokeGrant` with stable-ID idempotency,
  natural-key conflict detection, role gates, self-review and self-grant
  rejection, digest binding, `supersedes` same-Release checks, `valid_until`,
  and soft revocations with `ErrAlreadyRevoked` carrying the existing ID.
- Added the read-side `Authorize` decision using one SQL statement snapshot,
  the fixed Release → effective Review (latest `review_seq`) → Grant order,
  closed-set refusal reasons with matched-object binding, fail-closed error
  handling and injected clock.
- Added real-PostgreSQL tests covering lifecycle, append-only/immutability,
  review ordering and expiry, role separation/self-grant, idempotency, new
  versions with no inheritance, revocation arms, fail-closed inputs/errors,
  concurrent visibility, migrations and the SELECT/INSERT-only app role.
- Recorded deviations in `README.md` at the time: the invalid `Authorize` input
  reason code was initially left open (typed error + zero decision,
  fail-closed) and is superseded by the review-fix section above which
  implements the frozen `capability_input_invalid` reason; row-locking replaced
  by transaction advisory locks so the app role needs no UPDATE privilege;
  `sub_key = tool:<tool_name>` implemented but not claimed owner-frozen.

Not included in this slice: agent-side builtin adapter, runtime wiring
(CA-3), mode switch, HTTP/CLI governance surface, audit/journal projection,
MCP/Skill multi-tool releases, grant conditions/expiry.
