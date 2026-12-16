# Changelog

All notable changes to `VERA-Capability` are recorded here.

## [Unreleased] — 2026-12-16 — CA-2 first slice

- Added the independent Go module `github.com/VERA-Toolkit/VERA-Capability`
  (Go 1.27.4), depending on the CA-1 `VERA-Core` contracts pseudo-version
  `v0.0.0-20261216054047-283567fa3ac2` and `pgx/v5`. It imports no
  agent/router/internal code and does not duplicate the CA-1 value types.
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
- Recorded open items and deviations in `README.md`: invalid `Authorize` input
  reason code is not frozen (typed error + zero decision used, fail-closed);
  row-locking replaced by transaction advisory locks so the app role needs no
  UPDATE privilege; dependency pin uses the CA-1 commit `283567fa3ac2`;
  `sub_key = tool:<tool_name>` implemented but not claimed owner-frozen.

Not included in this slice: agent-side builtin adapter, runtime wiring
(CA-3), mode switch, HTTP/CLI governance surface, audit/journal projection,
MCP/Skill multi-tool releases, grant conditions/expiry.
