package pgxstore_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/store/pgxstore"
	admintest "github.com/kartaladev/scrty/test/admin"
	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// guardWorld is one write-guard case's database: holderWorld's raw-SQL
// seeding, plus a group and organization, the store under test and the
// records it logged.
//
// The default seed:
//   - roles ops and sec (super), OPS and help (not super);
//   - root, holding ops as his only, primary grant: the only super-role
//     holder;
//   - alice and carol, each holding help as a primary grant;
//   - group g1 with organization o1, and g2 and o2 that nothing names.
type guardWorld struct {
	*holderWorld

	store *pgxstore.IdentityStore
	logs  *syncBuffer

	groups map[string]string // name -> id
	orgs   map[string]string // name -> id
}

// guardOptions shape a guardWorld.
type guardOptions struct {
	// unguarded builds the store without WithWriteGuards.
	unguarded bool
	// bare skips the default seed's users, leaving the roles, groups and
	// organizations, so a case seeds the users itself.
	bare bool
	// seed runs after the default seed.
	seed func(w *guardWorld)
	// opts are added to the store's options.
	opts []pgxstore.Option
}

func newGuardWorld(t *testing.T, o guardOptions) *guardWorld {
	t.Helper()

	conn := migratedIdentity(t)
	w := &guardWorld{
		holderWorld: &holderWorld{t: t, db: conn.DB, pool: conn.Pool, users: map[string]string{}, grants: map[string]string{}},
		logs:        &syncBuffer{},
		groups:      map[string]string{},
		orgs:        map[string]string{},
	}
	w.role("ops", true)
	w.role("sec", true)
	w.role("OPS", false)
	w.role("help", false)
	if !o.bare {
		w.superHolder("root", "ops")
		w.holder("alice", "help")
		w.holder("carol", "help")
	}
	w.group("g1")
	w.group("g2")
	w.organization("o1", "g1")
	w.organization("o2", "")
	if o.seed != nil {
		o.seed(w)
	}

	w.clock = clockwork.NewFakeClockAt(lastHolderAt)
	opts := []pgxstore.Option{
		pgxstore.WithClock(w.clock),
		pgxstore.WithLogger(slog.New(slog.NewTextHandler(w.logs, nil))),
	}
	if !o.unguarded {
		opts = append(opts, pgxstore.WithWriteGuards())
	}
	opts = append(opts, o.opts...)
	w.store = newIdentityStore(t, conn.Pool, opts...)

	return w
}

// superHolder stores user, active and live, whose only grant is a primary
// grant of the super role role, the grant's copy of the flag set as the
// store keeps it.
func (w *guardWorld) superHolder(user, role string) {
	w.t.Helper()
	w.user(user, true, false)
	w.grant(user, role, 0, true, true, time.Time{}, time.Time{})
}

func (w *guardWorld) group(name string) {
	w.t.Helper()
	gid := freshID(w.t)
	w.exec(`INSERT INTO scrty_groups (id, name, internal, version, created_at, updated_at)
VALUES ($1, $2, false, 1, $3, $3)`, gid, name, lastHolderAt)
	w.groups[name] = gid
}

func (w *guardWorld) organization(name, group string) {
	w.t.Helper()
	oid := freshID(w.t)
	var gid any
	if group != "" {
		gid = w.groups[group]
	}
	w.exec(`INSERT INTO scrty_organizations (id, name, group_id, version, created_at, updated_at)
VALUES ($1, $2, $3, 1, $4, $4)`, oid, name, gid, lastHolderAt)
	w.orgs[name] = oid
}

// as is a context whose principal is user with the active role role. The
// principal claims the role is super whatever it is: the guards must read
// the stored flag, never trust the principal's.
func (w *guardWorld) as(ctx context.Context, user, role string) context.Context {
	return identity.WithPrincipal(ctx, &identity.Principal{
		ID:         w.ref(user),
		Username:   user,
		ActiveRole: &identity.AssignedRole{Name: role, Primary: true, SuperRole: true},
	})
}

// fingerprint digests every identity table, so a case can tell that a
// refused write changed nothing at all.
func (w *guardWorld) fingerprint() string {
	w.t.Helper()
	var b strings.Builder
	for _, table := range []string{
		"scrty_groups", "scrty_organizations", "scrty_roles", "scrty_users", "scrty_assigned_roles",
		"scrty_resource_privileges", "scrty_user_attributes", "scrty_password_history",
		"scrty_username_reservations",
	} {
		var digest string
		require.NoError(w.t, w.db.QueryRowContext(w.t.Context(),
			`SELECT coalesce(md5(string_agg(t::text, ',' ORDER BY t::text)), '') FROM `+table+` t`).Scan(&digest))
		b.WriteString(table + "=" + digest + ";")
	}

	return b.String()
}

// roleIsSuper reads the stored super flag of role.
func (w *guardWorld) roleIsSuper(role string) bool {
	w.t.Helper()
	var super bool
	require.NoError(w.t, w.db.QueryRowContext(w.t.Context(),
		`SELECT super_role FROM scrty_roles WHERE name = $1`, role).Scan(&super))

	return super
}

func freshID(t *testing.T) string {
	t.Helper()
	v, err := id.NewV7Generator().NewID()
	require.NoError(t, err)

	return v.String()
}

// requireEscalation asserts err is the escalation refusal naming rule, and
// nothing else.
func requireEscalation(t *testing.T, err error, rule admin.EscalationRule) {
	t.Helper()
	require.ErrorIs(t, err, admin.ErrEscalation)
	var esc admin.EscalationError
	require.ErrorAs(t, err, &esc)
	require.Equal(t, rule, esc.Rule)
	for _, other := range []error{admin.ErrNotFound, admin.ErrStaleUpdate, admin.ErrLastHolder, admin.ErrNoActor,
		admin.ErrInvalidInput, admin.ErrAlreadyExists, admin.ErrStillAssigned} {
		require.NotErrorIs(t, err, other)
	}
}

// requireLastSuper asserts err is the last-super refusal: ErrLastHolder with
// the fixed text, naming no role and no user.
func requireLastSuper(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, admin.ErrLastHolder)
	require.Contains(t, err.Error(), admin.LastSuperHolderError().Error())
	for _, name := range []string{"root", "ann", "ben", "ops", "sec"} {
		require.NotContains(t, err.Error(), name)
	}
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes of a logger.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// roleReadFault is a caller's transaction whose read of the actor's role,
// locked or not, fails in PostgreSQL itself (division by zero, SQLSTATE 22012), standing in
// for a storage failure at exactly that statement. Every other statement runs
// as given. The store takes it as any pgx.Tx attached with pgxstore.WithTx.
type roleReadFault struct {
	pgx.Tx
}

func (h roleReadFault) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if query == pgschema.ActorRoleSuper(pgschema.LockShare) || query == pgschema.ActorRoleSuper(pgschema.LockUpdate) ||
		query == pgschema.ActorRoleSuperUnlocked() {
		query = `SELECT (1/0)::int::boolean WHERE $1::text IS NOT NULL`
	}

	return h.Tx.QueryRow(ctx, query, args...)
}

// raceWait bounds how long a case waits for a write to queue or return.
const raceWait = 30 * time.Second

// awaitWaiting waits until n sessions queue behind hold, directly or behind
// another waiter, and fails the case after raceWait.
func (w *guardWorld) awaitWaiting(hold admintest.ProtectionHold, n int) {
	w.t.Helper()

	require.EventuallyWithT(w.t, func(c *assert.CollectT) {
		waiting, err := hold.Waiting(w.t.Context())
		if !assert.NoError(c, err, "counting the writes queued behind the hold") {
			return
		}
		assert.GreaterOrEqual(c, waiting, n, "%d of %d writes waited", waiting, n)
	}, raceWait, 5*time.Millisecond)
}

// roleFaults is the set of role names whose actor-role read
// (pgschema.ActorRoleSuper, either mode) fails on a pool openRoleFaultPool
// opened. It is safe for concurrent use.
//
// adminfix.RoleFaults serves only a database/sql handle: its membership test
// lives behind the driver connection OpenRoleFaultDB wraps, which a
// pgxpool.Pool never goes through. The pgx store's own transactions offer no
// handle to wrap either, so the fault is installed in the pool's query tracer.
type roleFaults struct {
	mu    sync.Mutex
	names map[string]int
}

func (r *roleFaults) add(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.names == nil {
		r.names = map[string]int{}
	}
	r.names[name]++
}

func (r *roleFaults) remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.names[name] <= 1 {
		delete(r.names, name)

		return
	}
	r.names[name]--
}

// hit reports whether query, with args, is the actor-role read of a faulted
// role.
func (r *roleFaults) hit(query string, args []any) bool {
	if query != pgschema.ActorRoleSuper(pgschema.LockShare) && query != pgschema.ActorRoleSuper(pgschema.LockUpdate) {
		return false
	}
	if len(args) == 0 {
		return false
	}
	name, ok := args[0].(string)
	if !ok {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.names[name] > 0
}

// roleFaultStatement fails in PostgreSQL with division by zero (SQLSTATE
// 22012), aborting the transaction it runs in.
const roleFaultStatement = `SELECT 1/0`

// roleFaultSQLState is the SQLSTATE of roleFaultStatement's failure.
const roleFaultSQLState = "22012"

// roleFaultTracer is a pgx.QueryTracer that makes a faulted actor-role read
// fail in PostgreSQL itself: just before the read is sent it runs
// roleFaultStatement on the same connection, which aborts the write's
// transaction, so the read then fails with SQLSTATE 25P02 (in failed SQL
// transaction), a storage failure at exactly that statement. A guarded write
// always reads the actor's role inside a transaction. Every other statement
// is traced as nothing.
type roleFaultTracer struct {
	faults *roleFaults
}

// TraceQueryStart aborts the transaction of a faulted actor-role read.
func (tr roleFaultTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if tr.faults.hit(data.SQL, data.Args) {
		// The statement is meant to fail: its error is the fault itself, and
		// the read that follows reports it (the write's caller sees that
		// read's error, never this one). Were it ever to succeed, the read
		// would too, and the suite's case fails on the write going through.
		// A tracer has no way to return an error, so one that is not the
		// intended division by zero is logged instead of dropped.
		_, err := conn.Exec(ctx, roleFaultStatement)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != roleFaultSQLState {
			slog.Default().Error("role fault tracer: injected statement did not fail as intended",
				"want_sqlstate", roleFaultSQLState, "error", err)
		}
	}

	return ctx
}

// TraceQueryEnd records nothing.
func (roleFaultTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// openRoleFaultPool opens a second pool on the database at dsn whose
// connections fail the actor-role read of every role in the returned set and
// run every other statement as given. It opens at most maxConns connections,
// never connects eagerly, and is closed when t ends.
func openRoleFaultPool(t *testing.T, dsn string, maxConns int32) (*pgxpool.Pool, *roleFaults) {
	t.Helper()

	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns = maxConns
	faults := &roleFaults{}
	cfg.ConnConfig.Tracer = roleFaultTracer{faults: faults}

	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeBounded(t, pool) })

	return pool, faults
}

// guardFixture is adminfix.Fixture whose FailActorRoleRead installs the fault
// in a roleFaults set, for a guarded store built over openRoleFaultPool's
// pool. Every other hook is adminfix.Fixture's.
type guardFixture struct {
	adminfix.Fixture

	faults *roleFaults
}

var (
	_ admintest.GuardFixture    = guardFixture{}
	_ admintest.GuardedFixture  = guardFixture{}
	_ admintest.GroupFixture    = guardFixture{}
	_ admintest.RoleReadFaulter = guardFixture{}
)

// WithGuards returns adminfix.Fixture's guarded fixture, keeping the fault
// set.
func (f guardFixture) WithGuards() (admintest.Fixture, error) {
	got, err := f.Fixture.WithGuards()
	if err != nil {
		return nil, err
	}
	inner, ok := got.(adminfix.Fixture)
	if !ok {
		return nil, fmt.Errorf("guard fixture: adminfix returned a %T, not an adminfix.Fixture", got)
	}

	return guardFixture{Fixture: inner, faults: f.faults}, nil
}

// FailActorRoleRead makes every later read of the actor's role named role by
// the guarded store fail in PostgreSQL itself, until T ends.
func (f guardFixture) FailActorRoleRead(_ context.Context, role string) error {
	if f.faults == nil {
		return admintest.ErrHookUnsupported
	}
	if f.T == nil {
		return errors.New("guard fixture: fail actor role read: the fixture has no test to remove the fault in")
	}

	f.faults.add(role)
	f.T.Cleanup(func() { f.faults.remove(role) })

	return nil
}
