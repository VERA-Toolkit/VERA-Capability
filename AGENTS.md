# Repository Agent Guide (VERA-Capability)

- Go 1.27.4; use gofmt and the standard Go toolchain.
- Run `bash scripts/check.sh` at this repository root for the acceptance gate;
  without `VERA_TEST_PG_DSN` only the opt-in `--unit` mode is available and is
  never acceptance evidence. Real PostgreSQL is the only accepted backend for
  authority behavior.
- Implemented scope: CA-2/CA-3/CA-4 capability authority (v2 tool facts,
  governance commands, `Authorize`, migrations 0001/0002) plus the
  SL2-b skill candidate documented in `README.md` and `CHANGELOG.md`:
  additive `skill_*` tables and guards, outbox audit intents, unified
  `Authorize` empty-sub-key skill branch, filtered visible skill catalog,
  exact-digest `GetSkillRelease`, collision guards and non-destructive
  rollback (single transaction with `ACCESS EXCLUSIVE` locks before the
  non-empty checks; real app-role verification across rollback/re-upgrade;
  tool↔skill concurrent conflict tests). `Authorize` is read-only; only
  governance commands append facts; governance early/role denials emit audited
  denials and propagate audit errors.
- Boundaries: skill candidate remains a candidate pending independent review
  and owner approval; no audit payload whitelist changes; the app role keeps
  SELECT/INSERT-only grants (plus SELECT on the migration ledger); rollback
  must never delete non-empty skill facts.
- Use feature branches; commits, pushes, remote changes and implementation
  scope need active task authorization.
- Never commit credentials, local machine settings, downloaded dependencies or
  build caches.
- Keep README and code comments focused on this module; do not copy private
  architecture documents or development history into a public release.
