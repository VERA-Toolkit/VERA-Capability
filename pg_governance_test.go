// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func (e *testEnv) factText(table string) string {
	e.t.Helper()
	q := `SELECT COALESCE(string_agg(row_to_json(t)::text, E'\n' ORDER BY row_to_json(t)::text), '') FROM capability.` + table + ` t`
	var s string
	if err := e.ownerPool.QueryRow(e.ctx(), q).Scan(&s); err != nil {
		e.t.Fatalf("snapshot capability.%s: %v", table, err)
	}
	return s
}

func (e *testEnv) factSnapshot() map[string]string {
	e.t.Helper()
	return map[string]string{
		"releases":    e.factText("releases"),
		"reviews":     e.factText("reviews"),
		"grants":      e.factText("grants"),
		"revocations": e.factText("revocations"),
	}
}

func assertFactCounts(t *testing.T, env *testEnv, releases, reviews, grants, revocations int) {
	t.Helper()
	got := [4]int{env.count("releases"), env.count("reviews"), env.count("grants"), env.count("revocations")}
	want := [4]int{releases, reviews, grants, revocations}
	if got != want {
		t.Fatalf("fact counts (releases, reviews, grants, revocations) = %v, want %v", got, want)
	}
}

func TestCapabilityPGAppendOnlyAndImmutability(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	_, _, gr := env.seedAllowed()
	_, err := env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-seed", GrantID: gr.GrantID, Reason: "seed revocation for snapshot",
	})
	requireNoError(t, err, "seed revocation")
	assertFactCounts(t, env, 1, 1, 1, 1)
	before := env.factSnapshot()

	mutations := []struct {
		name string
		sql  string
	}{
		{"update-releases-alias", `UPDATE capability.releases SET display_alias = 'hijacked' WHERE release_id = 'rel-read-v1'`},
		{"update-releases-digest", `UPDATE capability.releases SET release_digest = 'sha256:hijacked' WHERE release_id = 'rel-read-v1'`},
		{"delete-releases", `DELETE FROM capability.releases WHERE release_id = 'rel-read-v1'`},
		{"update-reviews-verdict", `UPDATE capability.reviews SET verdict = 'rejected' WHERE review_id = 'rev-read-1'`},
		{"update-reviews-time", `UPDATE capability.reviews SET reviewed_at = now() WHERE review_id = 'rev-read-1'`},
		{"delete-reviews", `DELETE FROM capability.reviews WHERE review_id = 'rev-read-1'`},
		{"update-grants-scope", `UPDATE capability.grants SET scope = 'scope-hijacked' WHERE grant_id = 'grant-read-1'`},
		{"delete-grants", `DELETE FROM capability.grants WHERE grant_id = 'grant-read-1'`},
		{"update-revocations-reason", `UPDATE capability.revocations SET reason = 'hijacked' WHERE revocation_id = 'rev-seed'`},
		{"delete-revocations", `DELETE FROM capability.revocations WHERE revocation_id = 'rev-seed'`},
		{"truncate-releases", `TRUNCATE capability.releases CASCADE`},
		{"truncate-reviews", `TRUNCATE capability.reviews CASCADE`},
		{"truncate-grants", `TRUNCATE capability.grants CASCADE`},
		{"truncate-revocations", `TRUNCATE capability.revocations CASCADE`},
	}
	for _, m := range mutations {
		_, err := env.ownerPool.Exec(ctx, m.sql)
		if err == nil {
			t.Fatalf("%s: mutation unexpectedly succeeded", m.name)
		}
		requireSQLState(t, err, "42501")
		if after := env.factSnapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: facts changed after rejected mutation", m.name)
		}
	}

	// There is no in-place alias (or any other field) update path. Changing
	// the display alias requires a brand new Release with a new version/digest
	// and its own review/grant; the old alias remains readable on the old row.
	aliasManifest := defaultManifest()
	aliasManifest.Ref.Version = "v1-renamed"
	aliasManifest.Ref.Digest = "sha256:tool-read-v1-renamed"
	aliasManifest.ReleaseDigest = "sha256:release-read-v1-renamed"
	aliasManifest.DisplayAlias = "Read File (renamed)"
	aliasRel, err := env.store.RegisterRelease(ctx, registrarActor, capability.RegisterReleaseCommand{
		ReleaseID: "rel-read-renamed", Manifest: aliasManifest,
	})
	requireNoError(t, err, "register alias-changed release")
	if aliasRel.Manifest.DisplayAlias != "Read File (renamed)" {
		t.Fatalf("new release alias = %q", aliasRel.Manifest.DisplayAlias)
	}
	dec, err := env.authorize(runtimeCaller(), aliasManifest.Ref, capability.ToolSubKey(aliasManifest.Ref.ToolName))
	requireNoError(t, err, "authorize alias-changed release")
	checkDecision(t, dec, false, contracts.AuthorizationReasonReviewMissing, "rel-read-renamed", "", "")
	_, err = env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-read-renamed", aliasRel))
	requireNoError(t, err, "review alias-changed release")
	dec, err = env.authorize(runtimeCaller(), aliasManifest.Ref, capability.ToolSubKey(aliasManifest.Ref.ToolName))
	requireNoError(t, err, "authorize alias-changed release after review")
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-renamed", "rev-read-renamed", "")
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-renamed", aliasRel))
	requireNoError(t, err, "grant alias-changed release")
	dec, err = env.authorize(runtimeCaller(), aliasManifest.Ref, capability.ToolSubKey(aliasManifest.Ref.ToolName))
	requireNoError(t, err, "authorize alias-changed release after grant")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-renamed", "rev-read-renamed", "grant-read-renamed")

	// Old rows are untouched by the new release/review/grant.
	after := env.factSnapshot()
	for _, table := range []string{"releases", "reviews", "grants", "revocations"} {
		if table == "releases" || table == "reviews" || table == "grants" {
			if !containsAllLines(after[table], before[table]) {
				t.Fatalf("old capability.%s rows were rewritten by appending new facts", table)
			}
		} else if after[table] != before[table] {
			t.Fatalf("capability.%s changed unexpectedly", table)
		}
	}

	// Same natural key with different immutable field or different ReleaseID is ErrConflict.
	relBefore := env.count("releases")
	naturals := []struct {
		name string
		cmd  capability.RegisterReleaseCommand
	}{
		{"same-id-different-alias", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.Manifest.DisplayAlias = "Other alias"
			return c
		}()},
		{"same-id-different-digest", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.Manifest.Ref.Digest = "sha256:tool-read-v1-other"
			return c
		}()},
		{"same-id-different-release-digest", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.Manifest.ReleaseDigest = "sha256:release-read-v1-other"
			return c
		}()},
		{"same-id-different-owner", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.Manifest.Owner = "someone-else"
			return c
		}()},
		{"new-id-same-natural-key", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.ReleaseID = "rel-read-v1-copy"
			return c
		}()},
		{"new-id-same-natural-key-different-digest", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.ReleaseID = "rel-read-v1-copy2"
			c.Manifest.Ref.Digest = "sha256:tool-read-v1-other"
			c.Manifest.ReleaseDigest = "sha256:release-read-v1-other"
			return c
		}()},
		{"new-id-same-capability-version-different-server", func() capability.RegisterReleaseCommand {
			c := defaultRegisterCmd()
			c.ReleaseID = "rel-read-v1-other-server"
			c.Manifest.Ref.ServerID = "mcp"
			return c
		}()},
	}
	for _, tc := range naturals {
		_, err := env.store.RegisterRelease(ctx, registrarActor, tc.cmd)
		requireErrorIs(t, err, capability.ErrConflict, tc.name)
		if env.count("releases") != relBefore {
			t.Fatalf("%s: conflicting RegisterRelease appended a row", tc.name)
		}
	}
	// Alias length over the 64-byte contract bound is invalid input.
	tooLong := defaultRegisterCmd()
	tooLong.ReleaseID = "rel-alias-too-long"
	tooLong.Manifest.Ref.Version = "v-too-long"
	tooLong.Manifest.DisplayAlias = "01234567890123456789012345678901234567890123456789012345678901234"
	_, err = env.store.RegisterRelease(ctx, registrarActor, tooLong)
	requireErrorIs(t, err, capability.ErrInvalidInput, "alias over 64 bytes")
}

func containsAllLines(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	if haystack == "" {
		return false
	}
	idx := 0
	for idx < len(needle) {
		end := idx
		for end < len(needle) && needle[end] != '\n' {
			end++
		}
		line := needle[idx:end]
		if !containsLine(haystack, line) {
			return false
		}
		if end >= len(needle) {
			break
		}
		idx = end + 1
	}
	return true
}

func containsLine(haystack, line string) bool {
	for i := 0; i+len(line) <= len(haystack); i++ {
		if haystack[i:i+len(line)] != line {
			continue
		}
		if (i == 0 || haystack[i-1] == '\n') && (i+len(line) == len(haystack) || haystack[i+len(line)] == '\n') {
			return true
		}
	}
	return false
}

func TestCapabilityPGRoleSeparationAndSelfGrant(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel := env.registerDefault()
	ref := rel.Manifest.Ref
	revCmd := defaultReviewCmd("rev-role-1", rel)
	grantCmd := defaultGrantCmd("grant-role-1", rel)
	revokeGrantCmd := capability.RevokeGrantCommand{RevocationID: "rev-grant-role-1", GrantID: grantCmd.GrantID, Reason: "role test"}
	revokeReleaseCmd := capability.RevokeReleaseCommand{RevocationID: "rev-rel-role-1", ReleaseID: rel.ReleaseID, Reason: "role test"}
	noRoles := capability.TrustedActor{Subject: "service:nobody", Roles: []string{}}
	runtimeActor := capability.TrustedActor{Subject: runtimeSubject, Roles: []string{"agent-runtime"}}

	wrongRole := []struct {
		name string
		run  func() error
	}{
		{"registrar-record-review", func() error {
			_, err := env.store.RecordReview(ctx, registrarActor, revCmd)
			return err
		}},
		{"reviewer-register-release", func() error {
			_, err := env.store.RegisterRelease(ctx, reviewerActor, defaultRegisterCmd())
			return err
		}},
		{"reviewer-grant", func() error {
			_, err := env.store.Grant(ctx, reviewerActor, grantCmd)
			return err
		}},
		{"registrar-revoke-release", func() error {
			_, err := env.store.RevokeRelease(ctx, registrarActor, revokeReleaseCmd)
			return err
		}},
		{"reviewer-revoke-grant", func() error {
			_, err := env.store.RevokeGrant(ctx, reviewerActor, revokeGrantCmd)
			return err
		}},
		{"no-roles-register", func() error {
			_, err := env.store.RegisterRelease(ctx, noRoles, defaultRegisterCmd())
			return err
		}},
		{"no-roles-review", func() error {
			_, err := env.store.RecordReview(ctx, noRoles, revCmd)
			return err
		}},
		{"no-roles-grant", func() error {
			_, err := env.store.Grant(ctx, noRoles, grantCmd)
			return err
		}},
		{"no-roles-revoke-release", func() error {
			_, err := env.store.RevokeRelease(ctx, noRoles, revokeReleaseCmd)
			return err
		}},
		{"no-roles-revoke-grant", func() error {
			_, err := env.store.RevokeGrant(ctx, noRoles, revokeGrantCmd)
			return err
		}},
		{"runtime-register", func() error {
			_, err := env.store.RegisterRelease(ctx, runtimeActor, defaultRegisterCmd())
			return err
		}},
		{"runtime-grant", func() error {
			_, err := env.store.Grant(ctx, runtimeActor, grantCmd)
			return err
		}},
		{"runtime-revoke-release", func() error {
			_, err := env.store.RevokeRelease(ctx, runtimeActor, revokeReleaseCmd)
			return err
		}},
	}
	for _, tc := range wrongRole {
		requireErrorIs(t, tc.run(), capability.ErrMissingRole, tc.name)
		assertFactCounts(t, env, 1, 0, 0, 0)
	}

	// Self-review: same subject as the registrant, even when holding the
	// reviewer role (and even holding both roles), is rejected with zero rows.
	registrarAsReviewer := capability.TrustedActor{
		Subject: registrarActor.Subject,
		Roles:   []string{capability.RoleReviewer},
	}
	_, err := env.store.RecordReview(ctx, registrarAsReviewer, revCmd)
	requireErrorIs(t, err, capability.ErrSelfReview, "self-review")
	_, err = env.store.RecordReview(ctx, capability.TrustedActor{
		Subject: registrarActor.Subject,
		Roles:   []string{capability.RoleRegistrar, capability.RoleReviewer},
	}, revCmd)
	requireErrorIs(t, err, capability.ErrSelfReview, "self-review with both roles")
	assertFactCounts(t, env, 1, 0, 0, 0)

	// An independent reviewer succeeds.
	_, err = env.store.RecordReview(ctx, reviewerActor, revCmd)
	requireNoError(t, err, "independent review")
	assertFactCounts(t, env, 1, 1, 0, 0)

	// Self-grant: actor subject == beneficiary actor.
	selfActor := defaultGrantCmd("grant-self-actor", rel)
	selfActor.SubjectKind = capability.SubjectActor
	selfActor.Subject = grantorActor.Subject
	_, err = env.store.Grant(ctx, grantorActor, selfActor)
	requireErrorIs(t, err, capability.ErrSelfGrant, "self-grant to own actor")
	assertFactCounts(t, env, 1, 1, 0, 0)

	// Self-grant: grantor whose Roles include agent-runtime cannot grant the
	// agent-runtime role, nor its own actor.
	grantorWithRuntime := capability.TrustedActor{
		Subject: "service:grantor-with-runtime",
		Roles:   []string{capability.RoleGrantor, "agent-runtime"},
	}
	roleGrant := defaultGrantCmd("grant-role-runtime", rel)
	roleGrant.SubjectKind = capability.SubjectRole
	roleGrant.Subject = "agent-runtime"
	_, err = env.store.Grant(ctx, grantorWithRuntime, roleGrant)
	requireErrorIs(t, err, capability.ErrSelfGrant, "role self-grant via actor roles")
	ownActor := defaultGrantCmd("grant-self-own-actor", rel)
	ownActor.SubjectKind = capability.SubjectActor
	ownActor.Subject = grantorWithRuntime.Subject
	_, err = env.store.Grant(ctx, grantorWithRuntime, ownActor)
	requireErrorIs(t, err, capability.ErrSelfGrant, "self-grant by grantor with runtime role")
	assertFactCounts(t, env, 1, 1, 0, 0)

	// A role grant to agent-runtime is still grant_missing for a caller with a
	// different role; only the runtime role matches.
	_, err = env.store.Grant(ctx, independentGrantor, roleGrant)
	requireNoError(t, err, "independent grantor grants agent-runtime role")
	assertFactCounts(t, env, 1, 1, 1, 0)
	dec, err := env.authorize(runtimeCaller(), ref, capability.ToolSubKey(ref.ToolName))
	requireNoError(t, err, "authorize role grant")
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-role-1", "grant-role-runtime")
	otherCaller := contracts.TrustedCaller{Subject: "service:other", Roles: []string{"agent-runtime-reader"}, Scope: runtimeScope}
	dec, err = env.authorize(otherCaller, ref, capability.ToolSubKey(ref.ToolName))
	requireNoError(t, err, "authorize non-matching role")
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantMissing, "rel-read-v1", "rev-role-1", "")

	// DB CHECK constraints independently reject self-grant rows inserted
	// directly with SQL (bypassing the command layer).
	rawSelfActor := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-self-actor', 'actor', 'service:self', 'scope-alpha', 'builtin', 'v1', 'read_file',
		 'sha256:tool-read-v1', 'tool:read_file', 'service:self', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, rawSelfActor)
	requireSQLState(t, err, "23514")

	rawSelfRole := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-self-role', 'role', 'agent-runtime', 'scope-alpha', 'builtin', 'v1', 'read_file',
		 'sha256:tool-read-v1', 'tool:read_file', 'service:grantor-with-runtime',
		 ARRAY['capability-grantor', 'agent-runtime'], now())`
	_, err = env.ownerPool.Exec(ctx, rawSelfRole)
	requireSQLState(t, err, "23514")

	// Direct SQL also cannot bypass the self-review and digest-binding guard.
	rawSelfReview := `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('raw-self-review', 'rel-read-v1', 'sha256:release-read-v1', 'sha256:tool-read-v1',
		 'builtin', 'vera-agent', 'service:registrar', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-raw', now())`
	_, err = env.ownerPool.Exec(ctx, rawSelfReview)
	requireSQLState(t, err, "23514")

	rawWrongDigest := `INSERT INTO capability.reviews
		(review_id, release_id, release_digest, tool_digest, source_kind, owner, reviewer_actor,
		 reviewer_roles, verdict, rule_version, evidence_digest, reviewed_at)
		VALUES ('raw-wrong-digest', 'rel-read-v1', 'sha256:release-wrong', 'sha256:tool-read-v1',
		 'builtin', 'vera-agent', 'service:someone-else', ARRAY['capability-reviewer'], 'approved',
		 'rule-1', 'sha256:evidence-raw', now())`
	_, err = env.ownerPool.Exec(ctx, rawWrongDigest)
	requireSQLState(t, err, "23514")

	// Direct SQL grants with invalid sub_key / wildcard scope / self-review
	// mismatch are rejected by the table constraints too.
	rawBadSubKey := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-bad-subkey', 'actor', 'service:agent', 'scope-alpha', 'builtin', 'v1', 'read_file',
		 'sha256:tool-read-v1', 'tool:other', 'service:grantor', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, rawBadSubKey)
	requireSQLState(t, err, "23514")
	rawWildcardScope := `INSERT INTO capability.grants
		(grant_id, subject_kind, subject, scope, server_id, version, tool_name, tool_digest, sub_key,
		 granted_by_actor, granted_by_roles, granted_at)
		VALUES ('raw-wildcard', 'actor', 'service:agent', '*', 'builtin', 'v1', 'read_file',
		 'sha256:tool-read-v1', 'tool:read_file', 'service:grantor', ARRAY['capability-grantor'], now())`
	_, err = env.ownerPool.Exec(ctx, rawWildcardScope)
	requireSQLState(t, err, "23514")

	// Command-layer input rules: wildcard scope/subject and bad sub_key are invalid input.
	wildcardScope := defaultGrantCmd("grant-wildcard", rel)
	wildcardScope.Scope = "scope-*"
	_, err = env.store.Grant(ctx, grantorActor, wildcardScope)
	requireErrorIs(t, err, capability.ErrInvalidInput, "wildcard grant scope")
	wildcardSubject := defaultGrantCmd("grant-wildcard-subject", rel)
	wildcardSubject.Subject = "*"
	_, err = env.store.Grant(ctx, grantorActor, wildcardSubject)
	requireErrorIs(t, err, capability.ErrInvalidInput, "wildcard grant subject")
	badSubKey := defaultGrantCmd("grant-bad-subkey", rel)
	badSubKey.SubKey = "tool:write_file"
	_, err = env.store.Grant(ctx, grantorActor, badSubKey)
	requireErrorIs(t, err, capability.ErrInvalidInput, "bad grant sub_key")
	assertFactCounts(t, env, 1, 1, 1, 0)
}

func TestCapabilityPGIdempotentCommands(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()

	rel, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "register")
	rev, err := env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-read-1", rel))
	requireNoError(t, err, "review")
	gr, err := env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-1", rel))
	requireNoError(t, err, "grant")
	assertFactCounts(t, env, 1, 1, 1, 0)

	// Same IDs + same request fields replayed later return the original
	// receipts; generated columns (times/review_seq) do not participate.
	env.clock.Advance(2 * time.Hour)
	againRel, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "replay RegisterRelease")
	if !reflect.DeepEqual(againRel, rel) {
		t.Fatalf("RegisterRelease replay = %+v, want original %+v", againRel, rel)
	}
	againRev, err := env.store.RecordReview(ctx, reviewerActor, defaultReviewCmd("rev-read-1", rel))
	requireNoError(t, err, "replay RecordReview")
	if !reflect.DeepEqual(againRev, rev) {
		t.Fatalf("RecordReview replay = %+v, want original %+v", againRev, rev)
	}
	againGr, err := env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-1", rel))
	requireNoError(t, err, "replay Grant")
	if !reflect.DeepEqual(againGr, gr) {
		t.Fatalf("Grant replay = %+v, want original %+v", againGr, gr)
	}
	assertFactCounts(t, env, 1, 1, 1, 0)

	// Roles are a set: reordered/duplicated roles replay as the same request;
	// an extra role makes it different.
	multiRegistrar := capability.TrustedActor{
		Subject: "service:registrar-multi",
		Roles:   []string{capability.RoleRegistrar, "auditor", "analyst"},
	}
	multiManifest := defaultManifest()
	multiManifest.Ref.ServerID = "builtin"
	multiManifest.Ref.ToolName = "write_file"
	multiManifest.CapabilityID = "write_file"
	multiManifest.Ref.Version = "v-multi"
	multiManifest.Ref.Digest = "sha256:tool-write-v1"
	multiManifest.ReleaseDigest = "sha256:release-write-v1"
	multiManifest.DisplayAlias = "Write File"
	multiCmd := capability.RegisterReleaseCommand{ReleaseID: "rel-write-multi", Manifest: multiManifest}
	multiRel, err := env.store.RegisterRelease(ctx, multiRegistrar, multiCmd)
	requireNoError(t, err, "multi-role register")
	if !reflect.DeepEqual(multiRel.RegisteredByRoles, []string{"analyst", "auditor", capability.RoleRegistrar}) {
		t.Fatalf("stored roles = %v, want canonical sorted unique set", multiRel.RegisteredByRoles)
	}
	reordered := capability.TrustedActor{
		Subject: multiRegistrar.Subject,
		Roles:   []string{"analyst", capability.RoleRegistrar, "auditor", capability.RoleRegistrar},
	}
	againMulti, err := env.store.RegisterRelease(ctx, reordered, multiCmd)
	requireNoError(t, err, "reordered-role replay")
	if !reflect.DeepEqual(againMulti, multiRel) {
		t.Fatalf("reordered-role replay changed the receipt")
	}
	withExtra := capability.TrustedActor{
		Subject: multiRegistrar.Subject,
		Roles:   []string{capability.RoleRegistrar, "auditor", "analyst", "observer"},
	}
	_, err = env.store.RegisterRelease(ctx, withExtra, multiCmd)
	requireErrorIs(t, err, capability.ErrConflict, "replay with an extra role")
	assertFactCounts(t, env, 2, 1, 1, 0)

	otherRegistrar := capability.TrustedActor{Subject: "service:registrar-other", Roles: []string{capability.RoleRegistrar}}
	otherReviewer := capability.TrustedActor{Subject: "service:reviewer-other", Roles: []string{capability.RoleReviewer}}
	otherGrantor := capability.TrustedActor{Subject: "service:grantor-other", Roles: []string{capability.RoleGrantor}}
	otherRevoker := capability.TrustedActor{Subject: "service:revoker-other", Roles: []string{capability.RoleRevoker}}
	extraRoleRegistrar := capability.TrustedActor{Subject: registrarActor.Subject, Roles: []string{capability.RoleRegistrar, "auditor"}}
	extraRoleReviewer := capability.TrustedActor{Subject: reviewerActor.Subject, Roles: []string{capability.RoleReviewer, "auditor"}}
	extraRoleGrantor := capability.TrustedActor{Subject: grantorActor.Subject, Roles: []string{capability.RoleGrantor, "auditor"}}
	extraRoleRevoker := capability.TrustedActor{Subject: revokerActor.Subject, Roles: []string{capability.RoleRevoker, "auditor"}}

	// RegisterRelease: same ID with any differing request field/actor -> ErrConflict.
	regConflicts := []struct {
		name  string
		actor capability.TrustedActor
		mut   func(*capability.RegisterReleaseCommand)
	}{
		{"alias", registrarActor, func(c *capability.RegisterReleaseCommand) { c.Manifest.DisplayAlias = "Other" }},
		{"digest", registrarActor, func(c *capability.RegisterReleaseCommand) { c.Manifest.Ref.Digest = "sha256:other" }},
		{"release-digest", registrarActor, func(c *capability.RegisterReleaseCommand) { c.Manifest.ReleaseDigest = "sha256:other" }},
		{"owner", registrarActor, func(c *capability.RegisterReleaseCommand) { c.Manifest.Owner = "other-owner" }},
		{"actor", otherRegistrar, func(c *capability.RegisterReleaseCommand) {}},
		{"roles", extraRoleRegistrar, func(c *capability.RegisterReleaseCommand) {}},
	}
	for _, tc := range regConflicts {
		cmd := defaultRegisterCmd()
		tc.mut(&cmd)
		_, err := env.store.RegisterRelease(ctx, tc.actor, cmd)
		requireErrorIs(t, err, capability.ErrConflict, "register conflict "+tc.name)
		assertFactCounts(t, env, 2, 1, 1, 0)
	}

	// RecordReview: same ID with changed verdict / evidence / valid_until /
	// actor / roles -> ErrConflict, no new row.
	future := testBaseTime.Add(24 * time.Hour)
	supersedesOther := contracts.ReviewID("rev-nonexistent")
	revConflicts := []struct {
		name  string
		actor capability.TrustedActor
		mut   func(*capability.RecordReviewCommand)
	}{
		{"verdict", reviewerActor, func(c *capability.RecordReviewCommand) { c.Verdict = capability.VerdictRejected }},
		{"rule-version", reviewerActor, func(c *capability.RecordReviewCommand) { c.RuleVersion = "rule-2" }},
		{"evidence", reviewerActor, func(c *capability.RecordReviewCommand) { c.EvidenceDigest = "sha256:evidence-2" }},
		{"valid-until", reviewerActor, func(c *capability.RecordReviewCommand) { c.ValidUntil = &future }},
		{"supersedes", reviewerActor, func(c *capability.RecordReviewCommand) { c.SupersedesReviewID = &supersedesOther }},
		{"release-digest", reviewerActor, func(c *capability.RecordReviewCommand) { c.ReleaseDigest = "sha256:release-other" }},
		{"tool-digest", reviewerActor, func(c *capability.RecordReviewCommand) { c.ToolDigest = "sha256:tool-other" }},
		{"actor", otherReviewer, func(c *capability.RecordReviewCommand) {}},
		{"roles", extraRoleReviewer, func(c *capability.RecordReviewCommand) {}},
	}
	for _, tc := range revConflicts {
		cmd := defaultReviewCmd("rev-read-1", rel)
		tc.mut(&cmd)
		_, err := env.store.RecordReview(ctx, tc.actor, cmd)
		requireErrorIs(t, err, capability.ErrConflict, "review conflict "+tc.name)
		assertFactCounts(t, env, 2, 1, 1, 0)
	}

	// Grant: same ID with changed subject/scope/ref/sub_key/actor/roles -> ErrConflict.
	grantConflicts := []struct {
		name  string
		actor capability.TrustedActor
		mut   func(*capability.GrantCommand)
	}{
		{"subject", grantorActor, func(c *capability.GrantCommand) { c.Subject = "service:other" }},
		{"subject-kind", grantorActor, func(c *capability.GrantCommand) { c.SubjectKind = capability.SubjectRole; c.Subject = "agent-runtime" }},
		{"scope", grantorActor, func(c *capability.GrantCommand) { c.Scope = "scope-beta" }},
		{"ref-version", grantorActor, func(c *capability.GrantCommand) { c.Ref.Version = "v2" }},
		{"ref-digest", grantorActor, func(c *capability.GrantCommand) { c.Ref.Digest = "sha256:tool-other" }},
		{"ref-tool-and-subkey", grantorActor, func(c *capability.GrantCommand) {
			c.Ref.ToolName = "write_file"
			c.SubKey = capability.ToolSubKey("write_file")
		}},
		{"actor", otherGrantor, func(c *capability.GrantCommand) {}},
		{"roles", extraRoleGrantor, func(c *capability.GrantCommand) {}},
	}
	for _, tc := range grantConflicts {
		cmd := defaultGrantCmd("grant-read-1", rel)
		tc.mut(&cmd)
		_, err := env.store.Grant(ctx, tc.actor, cmd)
		requireErrorIs(t, err, capability.ErrConflict, "grant conflict "+tc.name)
		assertFactCounts(t, env, 2, 1, 1, 0)
	}

	// Revocations: seed one grant revocation and one release revocation.
	revGrantCmd := capability.RevokeGrantCommand{
		RevocationID: "rev-grant-1", GrantID: gr.GrantID, Reason: "grant revoked for idempotency test",
	}
	rvGrant, err := env.store.RevokeGrant(ctx, revokerActor, revGrantCmd)
	requireNoError(t, err, "revoke grant")
	env.clock.Advance(30 * time.Minute)
	againRv, err := env.store.RevokeGrant(ctx, revokerActor, revGrantCmd)
	requireNoError(t, err, "replay RevokeGrant")
	if !reflect.DeepEqual(againRv, rvGrant) {
		t.Fatalf("RevokeGrant replay = %+v, want original %+v", againRv, rvGrant)
	}
	assertFactCounts(t, env, 2, 1, 1, 1)

	revGrantConflicts := []struct {
		name  string
		actor capability.TrustedActor
		mut   func(*capability.RevokeGrantCommand)
	}{
		{"reason", revokerActor, func(c *capability.RevokeGrantCommand) { c.Reason = "another reason" }},
		{"target", revokerActor, func(c *capability.RevokeGrantCommand) { c.GrantID = "grant-other" }},
		{"actor", otherRevoker, func(c *capability.RevokeGrantCommand) {}},
		{"roles", extraRoleRevoker, func(c *capability.RevokeGrantCommand) {}},
	}
	for _, tc := range revGrantConflicts {
		cmd := revGrantCmd
		tc.mut(&cmd)
		_, err := env.store.RevokeGrant(ctx, tc.actor, cmd)
		requireErrorIs(t, err, capability.ErrConflict, "revoke-grant conflict "+tc.name)
		assertFactCounts(t, env, 2, 1, 1, 1)
	}
	// Reusing a grant revocation ID for a release revocation is also a conflict.
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: revGrantCmd.RevocationID, ReleaseID: multiRel.ReleaseID, Reason: "different target kind",
	})
	requireErrorIs(t, err, capability.ErrConflict, "revocation id reused across target kinds")
	assertFactCounts(t, env, 2, 1, 1, 1)

	// A different revocation ID for the already revoked grant returns the
	// existing revocation identity and appends zero rows.
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-grant-dup", GrantID: gr.GrantID, Reason: "second revocation attempt",
	})
	requireErrorIs(t, err, capability.ErrAlreadyRevoked, "duplicate grant revocation")
	var already *capability.AlreadyRevokedError
	if !errors.As(err, &already) {
		t.Fatalf("duplicate revocation error is not *AlreadyRevokedError: %v", err)
	}
	if already.RevocationID != "rev-grant-1" || already.TargetKind != capability.RevokeTargetGrant || already.TargetID != "grant-read-1" {
		t.Fatalf("AlreadyRevokedError = %+v", already)
	}
	assertFactCounts(t, env, 2, 1, 1, 1)

	// RevokeRelease idempotency, conflict and duplicate-target behaviour.
	revRelCmd := capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-multi", ReleaseID: multiRel.ReleaseID, Reason: "release withdrawn",
	}
	rvRel, err := env.store.RevokeRelease(ctx, revokerActor, revRelCmd)
	requireNoError(t, err, "revoke release")
	env.clock.Advance(time.Hour)
	againRvRel, err := env.store.RevokeRelease(ctx, revokerActor, revRelCmd)
	requireNoError(t, err, "replay RevokeRelease")
	if !reflect.DeepEqual(againRvRel, rvRel) {
		t.Fatalf("RevokeRelease replay = %+v, want original %+v", againRvRel, rvRel)
	}
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: revRelCmd.RevocationID, ReleaseID: multiRel.ReleaseID, Reason: "changed reason",
	})
	requireErrorIs(t, err, capability.ErrConflict, "revoke-release changed reason")
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-multi-dup", ReleaseID: multiRel.ReleaseID, Reason: "duplicate release revocation",
	})
	requireErrorIs(t, err, capability.ErrAlreadyRevoked, "duplicate release revocation")
	if !errors.As(err, &already) || already.RevocationID != "rev-rel-multi" || already.TargetKind != capability.RevokeTargetRelease {
		t.Fatalf("duplicate release revocation error = %v", err)
	}
	// RevokeGrant with the release revocation ID is a conflict too.
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: revRelCmd.RevocationID, GrantID: gr.GrantID, Reason: "same id, other kind",
	})
	requireErrorIs(t, err, capability.ErrConflict, "release revocation id reused for grant")
	assertFactCounts(t, env, 2, 1, 1, 2)
}

func TestCapabilityPGRevokeArms(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.ctx()
	rel, rev, grantInitial := env.seedAllowed()
	_ = rev
	// t0: grant-read-1 is the only grant.
	dec := env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")

	// A later grant wins even though its ID sorts lower (granted_at DESC first).
	env.clock.Advance(5 * time.Minute)
	grantLater := env.grantDefault("grant-read-0", rel)
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-0")

	// Revoke only the later grant: the other Grant row keeps working.
	rv0, err := env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-g-0", GrantID: grantLater.GrantID, Reason: "revoke the later grant",
	})
	requireNoError(t, err, "revoke later grant")
	if rv0.TargetKind != capability.RevokeTargetGrant || rv0.TargetID != "grant-read-0" || rv0.Actor != revokerActor.Subject {
		t.Fatalf("revocation receipt = %+v", rv0)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-1")

	// Revoking the remaining grant: deny with the top matching (revoked) grant
	// bound, plus the already determined Release and Review.
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-g-1", GrantID: grantInitial.GrantID, Reason: "revoke the initial grant",
	})
	requireNoError(t, err, "revoke initial grant")
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonGrantRevoked, "rel-read-v1", "rev-read-1", "grant-read-0")

	// New Grant rows on the same Release can restore access even though old
	// rows stay revoked. Same timestamp: grant_id DESC is the tie-breaker.
	env.clock.Advance(5 * time.Minute)
	env.grantDefault("grant-read-3", rel)
	env.grantDefault("grant-read-4", rel)
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-4")
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-g-4", GrantID: "grant-read-4", Reason: "revoke top tie-break grant",
	})
	requireNoError(t, err, "revoke tied grant")
	dec = env.authorizeDefault()
	checkDecision(t, dec, true, contracts.AuthorizationReasonAllowed, "rel-read-v1", "rev-read-1", "grant-read-3")

	// Duplicate revocations: same ID+fields replays; a different ID reports
	// the existing revocation and adds nothing.
	env.clock.Advance(20 * time.Minute)
	rv0Again, err := env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-g-0", GrantID: "grant-read-0", Reason: "revoke the later grant",
	})
	requireNoError(t, err, "replay revoke")
	if !reflect.DeepEqual(rv0Again, rv0) {
		t.Fatalf("revocation replay changed receipt: got %+v want %+v", rv0Again, rv0)
	}
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-g-0-other", GrantID: "grant-read-0", Reason: "different revocation id",
	})
	requireErrorIs(t, err, capability.ErrAlreadyRevoked, "different revocation id")
	var already *capability.AlreadyRevokedError
	if !errors.As(err, &already) || already.RevocationID != "rev-g-0" || already.TargetKind != capability.RevokeTargetGrant || already.TargetID != "grant-read-0" {
		t.Fatalf("already revoked error = %v", err)
	}
	assertFactCounts(t, env, 1, 1, 4, 3)

	// Revoke the Release: every Grant under it is blocked (including a newly
	// appended one); the deny is release_revoked with only ReleaseID bound.
	env.clock.Advance(time.Minute)
	relRv, err := env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-1", ReleaseID: rel.ReleaseID, Reason: "release withdrawn",
	})
	requireNoError(t, err, "revoke release")
	if relRv.TargetKind != capability.RevokeTargetRelease || relRv.TargetID != "rel-read-v1" || relRv.Reason != "release withdrawn" {
		t.Fatalf("release revocation receipt = %+v", relRv)
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, "rel-read-v1", "", "")

	// New Grant rows are still appendable facts, but cannot override release revocation.
	_, err = env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-5", rel))
	requireNoError(t, err, "grant after release revocation")
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, "rel-read-v1", "", "")
	assertFactCounts(t, env, 1, 1, 5, 4)

	// Reopen: revocation is durable. Re-running the registration/Grant seeds
	// is idempotent and never revives the release.
	env.store.Close()
	reopened, err := capability.Open(ctx, env.dsn, capability.WithClock(env.clock.Now))
	requireNoError(t, err, "reopen store")
	t.Cleanup(reopened.Close)
	env.store = reopened
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, "rel-read-v1", "", "")
	againRel, err := env.store.RegisterRelease(ctx, registrarActor, defaultRegisterCmd())
	requireNoError(t, err, "re-seed registration after revoke")
	if !reflect.DeepEqual(againRel, rel) {
		t.Fatalf("re-seeded registration changed original row")
	}
	againGrant, err := env.store.Grant(ctx, grantorActor, defaultGrantCmd("grant-read-1", rel))
	requireNoError(t, err, "replay original grant after revoke")
	if !reflect.DeepEqual(againGrant, grantInitial) {
		t.Fatalf("replayed original grant changed receipt")
	}
	dec = env.authorizeDefault()
	checkDecision(t, dec, false, contracts.AuthorizationReasonReleaseRevoked, "rel-read-v1", "", "")
	assertFactCounts(t, env, 1, 1, 5, 4)

	// Duplicate release revocation under a new ID points at the existing one.
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-1-dup", ReleaseID: rel.ReleaseID, Reason: "duplicate",
	})
	requireErrorIs(t, err, capability.ErrAlreadyRevoked, "duplicate release revocation")
	if !errors.As(err, &already) || already.RevocationID != "rev-rel-1" || already.TargetKind != capability.RevokeTargetRelease {
		t.Fatalf("already revoked error = %v", err)
	}
	// Same release revocation ID + same fields replays the original receipt.
	rvAgain, err := env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-rel-1", ReleaseID: rel.ReleaseID, Reason: "release withdrawn",
	})
	requireNoError(t, err, "replay release revocation")
	if !reflect.DeepEqual(rvAgain, relRv) {
		t.Fatalf("release revocation replay = %+v, want %+v", rvAgain, relRv)
	}
	assertFactCounts(t, env, 1, 1, 5, 4)

	// Revoking a non-existent target is a typed not-found error, zero rows.
	_, err = env.store.RevokeRelease(ctx, revokerActor, capability.RevokeReleaseCommand{
		RevocationID: "rev-missing-rel", ReleaseID: "rel-missing", Reason: "missing",
	})
	requireErrorIs(t, err, capability.ErrReleaseNotFound, "revoke missing release")
	_, err = env.store.RevokeGrant(ctx, revokerActor, capability.RevokeGrantCommand{
		RevocationID: "rev-missing-grant", GrantID: "grant-missing", Reason: "missing",
	})
	requireErrorIs(t, err, capability.ErrGrantNotFound, "revoke missing grant")
	assertFactCounts(t, env, 1, 1, 5, 4)
}
