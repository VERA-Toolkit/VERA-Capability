// SPDX-License-Identifier: Apache-2.0

// Package capability is the independent capability authority for VERA's first
// slice. It owns the PostgreSQL schema "capability" with four append-only
// fact tables (releases, reviews, grants, revocations), its own migration
// ledger and migrator, the governance commands that append those facts, and
// the single read-side Authorize decision.
//
// The package depends only on the standard library, the neutral contracts
// module and a PostgreSQL driver. It never imports agent/router code, never
// executes tools, never parses tool definitions and never writes audit or
// journal facts. Runtime code is expected to hold only the read-side
// contracts.CapabilityAuthorizer, never Authority.
package capability
