# Changelog

All notable changes to `VERA-Capability` are recorded here.

## [Unreleased] — 2026-12-19 — Skill governance hardening

- **Non-destructive rollback lock ordering.** `rollback/0003_skill_support_rollback.sql`
  now runs in one explicit transaction and takes `ACCESS EXCLUSIVE` locks on
  the six additive tables before the non-empty checks, holding them through all
  drops and the ledger delete. Concurrent writers are blocked; a fact that
  committed first is seen and refuses rollback (`2BP01`), while a rollback that
  locks first completes and the blocked writer fails rather than losing a
  committed fact. Tests cover both orderings.
- **Real app-role verification and bidirectional concurrency.** Rollback and
  re-upgrade tests use a real LOGIN app role granted through `GrantAppRole`
  (never only the owner) to verify v2/v3 permissions and operations. Added
  concurrent tool↔skill review/grant/revocation conflict tests requiring one
  winner and a specific `ErrConflict` (or already-revoked) loser.
- **Audit denial propagation and legacy CLI guard.** Governance early/role
  denials now emit metadata-only `skill_*_denied` events and join audit errors
  instead of swallowing them; `SkillGrantExists` supports explicit rejection
  of skill grant targets by the legacy tool governance CLI.
- **Documented counts.** `scripts/check.sh` default expected PASS count synced
  to the real verbose manifest count `49` (42 top-level + 7 subtests), and the
  README last-recorded-run block updated; fixed integer, no dynamic
  self-proof.

## [Unreleased] — 2026-12-19 — Skill governance and authorization

- **Unified Authorize entry / visible catalog.** `Store.Authorize` keeps the
  v2 tool decision unchanged for a non-empty `sub_key` and routes the empty
  version-level skill `sub_key` to the exact skill authorization decision when
  a skill release owns the natural key; `AuthorizeSkill` remains a
  compatibility wrapper. `ListVisibleSkills`/`GetVisibleSkill` expose only
  approved, unexpired, unrevoked releases with a current active grant for the
  caller's exact subject/roles and scope; `GetSkillRelease` now requires the
  exact four-field identity including digest.
- **Cross-table identity collision guards.** Additive BEFORE INSERT guards on
  both tool and skill tables reject cross-table `release_id`, natural key,
  `review_id`, `grant_id` and `revocation_id` collisions under shared
  transaction advisory locks (concurrent tool/skill registration has one
  winner). Original v2 tables/constraints/functions/rows and normal old-tool
  behavior are unchanged; the additive guards are removed by rollback.
- **Durable audit intent + unified audit sink.** Skill governance requires a
  `contracts.AuditSink` (`ErrAuditSinkRequired`, zero writes when absent);
  successful facts and metadata-only `skill_audit_outbox` intents commit in one
  transaction, `FlushSkillAudit` idempotently delivers with a deterministic
  event id/created_at and appends `skill_audit_delivered` receipts, and
  immediate delivery failure returns `ErrAuditDeliveryPending` with durable
  pending intent. Denied governance attempts emit metadata-only denial events.
  Skill grant subject/scope are bounded (255/1024 bytes) in validation and DB
  checks.
- **Non-destructive rollback and dynamic GrantAppRole.** The rollback script
  refuses with SQLSTATE `2BP01` when any skill fact/outbox row exists and
  deletes nothing; empty-skill rollback restores the v2 structure and removes
  additive guards. `GrantAppRole` discovers the tables present in the current
  schema, so v2 rollback and v3 re-upgrade both provision/verify exactly.
- **Candidate status.** All above remain candidates pending independent review
  and owner approval; the maintenance CLI skill governance commands reject with
  zero writes when no trusted operator binding is injected.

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
