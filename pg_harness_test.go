// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This file is the real-PostgreSQL harness. Every test gets its own temporary
// database (created from template0, migrated by the real migrator, dropped at
// cleanup) so append-only facts never leak between tests or parallel runs.
// The admin DSN is read only from VERA_TEST_PG_DSN; no credentials live here.

const (
	testBaseTimeText = "2026-12-16T09:00:00Z"
	runtimeSubject   = "service:agent"
	runtimeScope     = "scope-alpha"
)

var testBaseTime = mustParseTime(testBaseTimeText)

func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

var (
	registrarActor = capability.TrustedActor{Subject: "service:registrar", Roles: []string{capability.RoleRegistrar}}
	reviewerActor  = capability.TrustedActor{Subject: "service:reviewer", Roles: []string{capability.RoleReviewer}}
	grantorActor   = capability.TrustedActor{Subject: "service:grantor", Roles: []string{capability.RoleGrantor}}
	revokerActor   = capability.TrustedActor{Subject: "service:revoker", Roles: []string{capability.RoleRevoker}}

	// independentGrantor has no agent-runtime role and may grant that role.
	independentGrantor = capability.TrustedActor{Subject: "service:grantor-two", Roles: []string{capability.RoleGrantor}}
)

func runtimeCaller() contracts.TrustedCaller {
	return contracts.TrustedCaller{
		Subject: runtimeSubject,
		Roles:   []string{"agent-runtime"},
		Scope:   runtimeScope,
	}
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{now: t} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testDatabase struct {
	t         *testing.T
	adminPool *pgxpool.Pool
	ownerPool *pgxpool.Pool
	dsn       string
	dbName    string
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// dsnWithDatabase / dsnWithUserPassword require VERA_TEST_PG_DSN to be a
// postgres:// URL, the convention used by this module's documentation.
func dsnWithDatabase(t *testing.T, dsn, dbName string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" || u.Host == "" {
		t.Fatalf("VERA_TEST_PG_DSN must be a postgres:// URL, got %q", dsn)
	}
	u.Path = "/" + dbName
	return u.String()
}

func dsnWithUserPassword(t *testing.T, dsn, user, password string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" || u.Host == "" {
		t.Fatalf("VERA_TEST_PG_DSN must be a postgres:// URL, got %q", dsn)
	}
	u.User = url.UserPassword(user, password)
	return u.String()
}

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// newTestDatabase creates an empty, uniquely named database using the admin
// DSN from VERA_TEST_PG_DSN. The DSN role needs CREATEDB (CREATEROLE for the
// app-role tests).
func newTestDatabase(t *testing.T) *testDatabase {
	t.Helper()
	baseDSN := os.Getenv("VERA_TEST_PG_DSN")
	if baseDSN == "" {
		t.Skip("VERA_TEST_PG_DSN is not set; real PostgreSQL tests are skipped")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	pingCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := adminPool.Ping(pingCtx); err != nil {
		t.Fatalf("ping PostgreSQL (VERA_TEST_PG_DSN): %v", err)
	}
	dbName := "cap_test_" + randomHex(8)
	quoted := pgx.Identifier{dbName}.Sanitize()
	if _, err := adminPool.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		t.Fatalf("create temporary database: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer dropCancel()
		if _, err := adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+quoted+" WITH (FORCE)"); err != nil {
			t.Logf("drop temporary database %s: %v", dbName, err)
		}
	})
	dsn := dsnWithDatabase(t, baseDSN, dbName)
	ownerPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open owner pool for temporary database: %v", err)
	}
	t.Cleanup(ownerPool.Close)
	return &testDatabase{t: t, adminPool: adminPool, ownerPool: ownerPool, dsn: dsn, dbName: dbName}
}

type testEnv struct {
	*testDatabase
	t        *testing.T
	clock    *testClock
	store    *capability.Store
	migrator *capability.Migrator
	audit    *recordingAudit
}

// recordingAudit is an in-memory contracts.AuditSink for capability tests. It
// records metadata events only and can be switched to fail for fault tests.
type recordingAudit struct {
	mu     sync.Mutex
	events []capability.AuditEvent
	fail   error
}

func (a *recordingAudit) Emit(_ context.Context, event capability.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	a.events = append(a.events, event)
	return nil
}

func (a *recordingAudit) Events() []capability.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]capability.AuditEvent(nil), a.events...)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db := newTestDatabase(t)
	ctx := context.Background()
	res, err := capability.Migrate(ctx, db.dsn)
	if err != nil {
		t.Fatalf("migrate temporary database: %v", err)
	}
	migs, err := capability.Migrations()
	if err != nil {
		t.Fatalf("list embedded migrations: %v", err)
	}
	if res.Version != capability.SchemaVersion || res.PreviousVersion != 0 || len(res.Applied) != len(migs) {
		t.Fatalf("first migration result = %+v, want version %d from 0 with %d applied", res, capability.SchemaVersion, len(migs))
	}
	clock := newTestClock(testBaseTime)
	audit := &recordingAudit{}
	store, err := capability.Open(ctx, db.dsn, capability.WithClock(clock.Now), capability.WithAuditSink(audit))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(store.Close)
	migrator, err := capability.NewMigrator(db.dsn)
	if err != nil {
		t.Fatalf("new migrator: %v", err)
	}
	return &testEnv{testDatabase: db, t: t, clock: clock, store: store, migrator: migrator, audit: audit}
}

func (e *testEnv) ctx() context.Context { return context.Background() }

func (e *testEnv) count(table string) int {
	e.t.Helper()
	var n int
	if err := e.ownerPool.QueryRow(e.ctx(), "SELECT count(*) FROM capability."+table).Scan(&n); err != nil {
		e.t.Fatalf("count capability.%s: %v", table, err)
	}
	return n
}

func defaultManifest() capability.ReleaseManifest {
	return capability.ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "sha256:tool-read-v1",
		},
		ReleaseDigest:  "sha256:release-read-v1",
		CapabilityType: capability.CapabilityTypeTool,
		CapabilityID:   "read_file",
		SourceKind:     capability.SourceKindBuiltin,
		Owner:          "vera-agent",
		DisplayAlias:   "Read File",
	}
}

func defaultRegisterCmd() capability.RegisterReleaseCommand {
	return capability.RegisterReleaseCommand{ReleaseID: "rel-read-v1", Manifest: defaultManifest()}
}

func defaultReviewCmd(id string, rel capability.Release) capability.RecordReviewCommand {
	return capability.RecordReviewCommand{
		ReviewID:       contracts.ReviewID(id),
		ReleaseID:      rel.ReleaseID,
		ReleaseDigest:  rel.Manifest.ReleaseDigest,
		ToolDigest:     rel.Manifest.Ref.Digest,
		Verdict:        capability.VerdictApproved,
		RuleVersion:    "rule-1",
		EvidenceDigest: "sha256:evidence-1",
	}
}

func defaultGrantCmd(id string, rel capability.Release) capability.GrantCommand {
	ref := rel.Manifest.Ref
	return capability.GrantCommand{
		GrantID:     contracts.GrantID(id),
		SubjectKind: capability.SubjectActor,
		Subject:     runtimeSubject,
		Scope:       runtimeScope,
		Ref:         ref,
		SubKey:      capability.ToolSubKey(ref.ToolName),
	}
}

func (e *testEnv) registerDefault() capability.Release {
	e.t.Helper()
	rel, err := e.store.RegisterRelease(e.ctx(), registrarActor, defaultRegisterCmd())
	if err != nil {
		e.t.Fatalf("register default release: %v", err)
	}
	return rel
}

func (e *testEnv) recordReview(cmd capability.RecordReviewCommand) capability.ReviewRecord {
	e.t.Helper()
	rec, err := e.store.RecordReview(e.ctx(), reviewerActor, cmd)
	if err != nil {
		e.t.Fatalf("record review %s: %v", cmd.ReviewID, err)
	}
	return rec
}

func (e *testEnv) grantDefault(id string, rel capability.Release) capability.Grant {
	e.t.Helper()
	g, err := e.store.Grant(e.ctx(), grantorActor, defaultGrantCmd(id, rel))
	if err != nil {
		e.t.Fatalf("grant default %s: %v", id, err)
	}
	return g
}

// seedAllowed registers the default release, approves it and grants the
// runtime subject. It returns the three receipts.
func (e *testEnv) seedAllowed() (capability.Release, capability.ReviewRecord, capability.Grant) {
	e.t.Helper()
	rel := e.registerDefault()
	rev := e.recordReview(defaultReviewCmd("rev-read-1", rel))
	gr := e.grantDefault("grant-read-1", rel)
	return rel, rev, gr
}

func (e *testEnv) authorize(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	return e.store.Authorize(e.ctx(), caller, ref, subKey)
}

func (e *testEnv) mustAuthorize(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) contracts.AuthorizationDecision {
	e.t.Helper()
	dec, err := e.authorize(caller, ref, subKey)
	if err != nil {
		e.t.Fatalf("Authorize returned error: %v", err)
	}
	return dec
}

func (e *testEnv) authorizeDefault() contracts.AuthorizationDecision {
	e.t.Helper()
	return e.mustAuthorize(runtimeCaller(), defaultManifest().Ref, capability.ToolSubKey("read_file"))
}

func (e *testEnv) createAppRole() (roleName, password string) {
	e.t.Helper()
	roleName = "cap_test_app_" + randomHex(6)
	password = randomHex(18)
	quoted := pgx.Identifier{roleName}.Sanitize()
	stmt := "CREATE ROLE " + quoted + " LOGIN PASSWORD " + quoteLiteral(password)
	if _, err := e.adminPool.Exec(e.ctx(), stmt); err != nil {
		e.t.Fatalf("create temporary login role (VERA_TEST_PG_DSN role needs CREATEROLE): %v", err)
	}
	e.t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// Revoke privileges and drop objects owned by the temporary role in
		// this database before dropping the cluster-wide role.
		if _, err := e.ownerPool.Exec(dropCtx, "DROP OWNED BY "+quoted); err != nil {
			e.t.Logf("drop owned by temporary role %s: %v", roleName, err)
		}
		if _, err := e.adminPool.Exec(dropCtx, "DROP ROLE IF EXISTS "+quoted); err != nil {
			e.t.Logf("drop temporary role %s: %v", roleName, err)
		}
	})
	return roleName, password
}

// checkDecision asserts every field of a decision against the expected
// reason and the objects the protocol allows to be bound at that step.
func checkDecision(t *testing.T, dec contracts.AuthorizationDecision, allowed bool, reason contracts.AuthorizationReason,
	wantRelease, wantReview, wantGrant string) {
	t.Helper()
	if dec.Allowed != allowed {
		t.Fatalf("decision.Allowed = %v, want %v (decision %+v)", dec.Allowed, allowed, dec)
	}
	if dec.Reason != reason {
		t.Fatalf("decision.Reason = %q, want %q (decision %+v)", dec.Reason, reason, dec)
	}
	if !dec.Reason.Valid() {
		t.Fatalf("decision.Reason %q is not in the closed vocabulary", dec.Reason)
	}
	if string(dec.ReleaseID) != wantRelease {
		t.Fatalf("decision.ReleaseID = %q, want %q", dec.ReleaseID, wantRelease)
	}
	if string(dec.ReviewID) != wantReview {
		t.Fatalf("decision.ReviewID = %q, want %q", dec.ReviewID, wantReview)
	}
	if string(dec.GrantID) != wantGrant {
		t.Fatalf("decision.GrantID = %q, want %q", dec.GrantID, wantGrant)
	}
	if dec.ObservedAt.IsZero() {
		t.Fatalf("decision.ObservedAt is zero")
	}
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func requireSQLState(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected SQLSTATE %s, got nil error", want)
	}
	if got := sqlState(err); got != want {
		t.Fatalf("SQLSTATE = %q, want %s (error: %v)", got, want, err)
	}
}

func requireErrorIs(t *testing.T, err, target error, context string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected %v, got nil", context, target)
	}
	if !errors.Is(err, target) {
		t.Fatalf("%s: error %v does not match %v", context, err, target)
	}
}

func requireNoError(t *testing.T, err error, context string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", context, err)
	}
}
