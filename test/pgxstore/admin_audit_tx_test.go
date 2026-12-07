package pgxstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/pgxstore"
)

// TestIdentityStore_InAuditedTx checks the transaction InAuditedTx gives its
// function: one transaction every store call joins, committed when the
// function succeeds and undone when it fails or panics, joined rather than
// doubled inside a caller's transaction, and refused rather than run outside
// a transaction under a resolver that reports none.
func TestIdentityStore_InAuditedTx(t *testing.T) {
	t.Parallel()

	conn := migratedIdentity(t)
	plain := newIdentityStore(t, conn.Pool)
	resolved := newIdentityStore(t, conn.Pool, faultResolver())
	failCommitFor(t, conn.DB, commitFailPrefix)

	errFn := errors.New("the audit delivery failed")

	type env struct {
		store *pgxstore.IdentityStore
		role  string
		calls int
	}

	create := func(ctx context.Context, e *env) error {
		_, err := e.store.CreateRole(ctx, admin.Role{Name: e.role, DisplayName: "Audited"})

		return err
	}

	// held reports whether the role is stored, read outside any transaction.
	held := func(t *testing.T, e *env) bool {
		t.Helper()

		_, err := plain.GetRole(t.Context(), e.role)
		if errors.Is(err, admin.ErrNotFound) {
			return false
		}

		require.NoError(t, err)

		return true
	}

	// inCallerTx runs fn with a caller's transaction attached by attach, rolls
	// it back at the end, and hands fn the transaction too.
	inCallerTx := func(t *testing.T, attach func(context.Context, pgx.Tx) context.Context, fn func(ctx context.Context, tx pgx.Tx)) {
		t.Helper()

		tx, err := conn.Pool.Begin(t.Context())
		require.NoError(t, err)

		defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()

		fn(attach(t.Context(), tx), tx)
	}

	withTx := func(ctx context.Context, tx pgx.Tx) context.Context { return pgxstore.WithTx(ctx, tx) }
	resolve := func(ctx context.Context, tx pgx.Tx) context.Context { return withFaultTx(ctx, tx) }

	type testCase struct {
		name string
		run  func(t *testing.T, e *env) error
		// assert gets the error InAuditedTx returned, or the value it panicked with.
		assert func(t *testing.T, e *env, err error, recovered any)
	}

	cases := []testCase{
		{
			name: "commits the function's writes when it succeeds",
			run: func(t *testing.T, e *env) error {
				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					e.calls++
					if err := create(ctx, e); err != nil {
						return err
					}
					// The write is the transaction's own until the commit.
					assert.False(t, held(t, e), "an uncommitted write must not be visible outside the transaction")

					return nil
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.NoError(t, err)
				assert.Equal(t, 1, e.calls)
				assert.True(t, held(t, e), "the committed write must be stored")
			},
		},
		{
			name: "rolls back and returns the function's own error",
			run: func(t *testing.T, e *env) error {
				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					e.calls++
					if err := create(ctx, e); err != nil {
						return err
					}

					return errFn
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorIs(t, err, errFn, "the function's error must be returned, matchable with errors.Is")
				assert.False(t, held(t, e), "the write must be rolled back")
				requireRoleNameReleased(t, plain, e.role)
			},
		},
		{
			name: "rolls back and re-panics when the function panics",
			run: func(t *testing.T, e *env) error {
				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					require.NoError(t, create(ctx, e))
					panic("the function blew up")
				})
			},
			assert: func(t *testing.T, e *env, err error, recovered any) {
				require.NoError(t, err)
				assert.Equal(t, "the function blew up", recovered, "the panic must go on unchanged")
				assert.False(t, held(t, e), "the write must be rolled back")
				requireRoleNameReleased(t, plain, e.role)
			},
		},
		{
			name: "a call with a cancelled context fails and writes nothing",
			run: func(t *testing.T, e *env) error {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()

				return e.store.InAuditedTx(ctx, func(ctx context.Context) error {
					e.calls++

					return create(ctx, e)
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorIs(t, err, context.Canceled, "the store's error must keep the cancellation matchable")
				assert.Equal(t, 0, e.calls, "the function must not run without a transaction")
				assert.False(t, held(t, e))
			},
		},
		{
			name: "refuses a nil function",
			run: func(t *testing.T, e *env) error {
				return e.store.InAuditedTx(t.Context(), nil)
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorContains(t, err, "pgxstore: InAuditedTx: the function to run is nil")
				assert.False(t, held(t, e))
			},
		},
		{
			name: "a commit that fails returns the failure and persists nothing",
			run: func(t *testing.T, e *env) error {
				e.role = commitFailPrefix + rand.Text()[:10]

				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					e.calls++

					return create(ctx, e)
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.Error(t, err, "the failed commit must be returned, not swallowed")
				assert.ErrorContains(t, err, "pgxstore: InAuditedTx: database failure")
				assert.Equal(t, 1, e.calls, "the function ran, and its write was undone by the failed commit")
				assert.False(t, held(t, e), "a write whose commit failed must not be stored")
			},
		},
		{
			name: "joins a caller's transaction and leaves the commit to the caller",
			run: func(t *testing.T, e *env) (err error) {
				inCallerTx(t, withTx, func(ctx context.Context, _ pgx.Tx) {
					err = e.store.InAuditedTx(ctx, func(ctx context.Context) error {
						e.calls++

						return create(ctx, e)
					})
					require.NoError(t, err)
					assert.False(t, held(t, e), "the store must not commit the caller's transaction")
				})

				return err
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.NoError(t, err)
				assert.Equal(t, 1, e.calls)
				assert.False(t, held(t, e), "the caller rolled back, so the write is gone")
			},
		},
		{
			name: "inside a caller's transaction an error undoes the function's writes only",
			run: func(t *testing.T, e *env) (err error) {
				inCallerTx(t, withTx, func(ctx context.Context, _ pgx.Tx) {
					earlier := &env{store: e.store, role: e.role + "-earlier"}
					require.NoError(t, create(ctx, earlier))

					err = e.store.InAuditedTx(ctx, func(ctx context.Context) error {
						require.NoError(t, create(ctx, e))

						return errFn
					})

					// The caller's transaction is usable and still holds its earlier work.
					_, getErr := e.store.GetRole(ctx, earlier.role)
					require.NoError(t, getErr, "the caller's earlier write must survive")
					_, getErr = e.store.GetRole(ctx, e.role)
					assert.ErrorIs(t, getErr, admin.ErrNotFound, "the function's write must be undone")
				})

				return err
			},
			assert: func(t *testing.T, _ *env, err error, _ any) {
				require.ErrorIs(t, err, errFn)
			},
		},
		{
			name: "inside a caller's transaction a panic undoes the function's writes, keeps the caller's, and propagates",
			run: func(t *testing.T, e *env) error {
				inCallerTx(t, withTx, func(ctx context.Context, _ pgx.Tx) {
					earlier := &env{store: e.store, role: e.role + "-earlier"}
					require.NoError(t, create(ctx, earlier))

					var recovered any

					func() {
						defer func() { recovered = recover() }()

						_ = e.store.InAuditedTx(ctx, func(ctx context.Context) error {
							require.NoError(t, create(ctx, e))
							panic("the function blew up")
						})
					}()

					assert.Equal(t, "the function blew up", recovered, "the panic must go on unchanged")

					_, getErr := e.store.GetRole(ctx, earlier.role)
					require.NoError(t, getErr, "the caller's earlier write must survive the panic")
					_, getErr = e.store.GetRole(ctx, e.role)
					assert.ErrorIs(t, getErr, admin.ErrNotFound, "the function's write must be undone")

					// The caller's transaction is not aborted: it takes a further write.
					later := &env{store: e.store, role: e.role + "-later"}
					assert.NoError(t, create(ctx, later), "the savepoint rollback must leave the caller's transaction usable")
				})

				return nil
			},
			assert: func(t *testing.T, e *env, err error, recovered any) {
				require.NoError(t, err)
				assert.Nil(t, recovered, "the panic was recovered inside the case")
				assert.False(t, held(t, e), "the caller rolled back, so nothing is stored")
			},
		},
		{
			// The outer write is uncommitted, so a second transaction could not
			// see it: the inner call finding it proves the two share one
			// transaction, and the inner failure undoing only its own write
			// proves the join is a savepoint.
			name: "a nested call joins the outer transaction under a savepoint",
			run: func(t *testing.T, e *env) error {
				inner := &env{store: e.store, role: e.role + "-inner"}

				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					require.NoError(t, create(ctx, e))

					innerErr := e.store.InAuditedTx(ctx, func(ctx context.Context) error {
						e.calls++

						_, getErr := e.store.GetRole(ctx, e.role)
						require.NoError(t, getErr, "the inner call must see the outer's uncommitted write: it runs in the same transaction")
						require.NoError(t, create(ctx, inner))

						return errFn
					})
					require.ErrorIs(t, innerErr, errFn)

					// The inner failure undid only its own write; the outer commits.
					_, getErr := e.store.GetRole(ctx, inner.role)
					assert.ErrorIs(t, getErr, admin.ErrNotFound, "the inner write must be undone")
					_, getErr = e.store.GetRole(ctx, e.role)
					assert.NoError(t, getErr, "the outer write must survive the inner failure")

					return nil
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.NoError(t, err)
				assert.Equal(t, 1, e.calls)
				assert.True(t, held(t, e), "the outer commit must store the outer write")
				assert.False(t, held(t, &env{role: e.role + "-inner"}), "the undone inner write must not be stored")
			},
		},
		{
			name: "under a resolver that reports no transaction it refuses and runs nothing",
			run: func(t *testing.T, e *env) error {
				e.store = resolved

				return e.store.InAuditedTx(t.Context(), func(ctx context.Context) error {
					e.calls++

					return create(ctx, e)
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorIs(t, err, pgxstore.ErrNoAuditTransaction)
				assert.Equal(t, 0, e.calls, "the function must not run outside a transaction")
				assert.False(t, held(t, e))
			},
		},
		{
			name: "under a resolver that reports a transaction it joins it",
			run: func(t *testing.T, e *env) (err error) {
				e.store = resolved

				inCallerTx(t, resolve, func(ctx context.Context, _ pgx.Tx) {
					err = e.store.InAuditedTx(ctx, func(ctx context.Context) error {
						e.calls++
						require.NoError(t, create(ctx, e))

						return errFn
					})

					_, getErr := e.store.GetRole(ctx, e.role)
					assert.ErrorIs(t, getErr, admin.ErrNotFound, "the function's write must be undone")
				})

				return err
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorIs(t, err, errFn)
				assert.Equal(t, 1, e.calls)
			},
		},
		{
			name: "under a resolver that reports a nil handle it refuses",
			run: func(t *testing.T, e *env) error {
				e.store = resolved

				// A resolver that reports a transaction and hands back a nil one.
				var nilTx pgx.Tx
				nilHandle := newIdentityStore(t, conn.Pool, pgxstore.WithTxResolver(func(context.Context) (pgx.Tx, bool) { return nilTx, true }))

				return nilHandle.InAuditedTx(t.Context(), func(context.Context) error {
					e.calls++

					return nil
				})
			},
			assert: func(t *testing.T, e *env, err error, _ any) {
				require.ErrorIs(t, err, pgxstore.ErrNilTransaction)
				assert.Equal(t, 0, e.calls)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &env{store: plain, role: "r-audit-tx-" + rand.Text()[:10]}

			var (
				err       error
				recovered any
			)

			func() {
				defer func() { recovered = recover() }()

				err = tc.run(t, e)
			}()

			tc.assert(t, e, err, recovered)
		})
	}
}

// requireRoleNameReleased checks that no transaction still holds an
// uncommitted insert of the role: a second insert of the name, made on a
// connection of its own, would wait for such a transaction on the unique
// index, so with a bound of a few seconds it fails fast instead of passing for
// want of anyone reading the role. A call that left its transaction open, and
// so its connection checked out, is found this way. The probe stores the role.
func requireRoleNameReleased(t *testing.T, store *pgxstore.IdentityStore, name string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	_, err := store.CreateRole(ctx, admin.Role{Name: name, DisplayName: "Probe"})
	require.NoError(t, err, "the role's name must be free: a transaction the call left open still holds its uncommitted insert")
}

// commitFailPrefix names the roles whose commit failCommitFor refuses.
const commitFailPrefix = "r-audit-commit-fail-"

// failCommitFor makes the commit of any transaction that inserted a role
// named with prefix fail in PostgreSQL itself: a deferred constraint trigger
// raises at COMMIT, after every statement of the transaction has succeeded.
func failCommitFor(t *testing.T, db *sql.DB, prefix string) {
	t.Helper()

	for _, stmt := range []string{
		`CREATE FUNCTION scrty_test_refuse_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.name LIKE '` + prefix + `%' THEN
    RAISE EXCEPTION 'the test refuses this commit';
  END IF;
  RETURN NULL;
END $$`,
		`CREATE CONSTRAINT TRIGGER scrty_test_refuse_commit AFTER INSERT ON scrty_roles
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION scrty_test_refuse_commit()`,
	} {
		_, err := db.ExecContext(t.Context(), stmt)
		require.NoError(t, err, "the test could not install its commit fault")
	}
}

// advisoryLocks counts the advisory locks held in the current database, seen
// from a connection of the caller's. It returns the failure instead of
// asserting, so a goroutine other than the test's may call it.
func advisoryLocks(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks
WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n)

	return n, err
}

// requireAdvisoryLocks is advisoryLocks on the test goroutine.
func requireAdvisoryLocks(t *testing.T, db *sql.DB) int {
	t.Helper()

	n, err := advisoryLocks(t.Context(), db)
	require.NoError(t, err)

	return n
}

// TestIdentityStore_AuditedGuardedWriteReleasesItsLocks checks that a guarded
// write the audit sink fails takes its advisory lock inside the audited
// transaction and gives it up with the rollback: the lock is held while the
// sink runs, and no advisory lock is left once the write has failed.
func TestIdentityStore_AuditedGuardedWriteReleasesItsLocks(t *testing.T) {
	t.Parallel()

	conn := migratedIdentity(t)
	plain := newIdentityStore(t, conn.Pool)
	guarded := newIdentityStore(t, conn.Pool, pgxstore.WithWriteGuards())
	ctx := admin.WithSystemActor(t.Context(), "audit-lock-test")

	created, err := plain.CreateUser(ctx, admin.NewUser{ID: identity.UserID(freshID(t)), Username: "audit-lock-" + rand.Text()[:10], Name: "Ada"})
	require.NoError(t, err)

	require.Zero(t, requireAdvisoryLocks(t, conn.DB), "the database must start with no advisory lock held")

	// The sink runs on a goroutine of the service's: it records what it saw,
	// and the test goroutine asserts it after the write returned.
	var (
		heldInSink  atomic.Int64
		sinkReadErr atomic.Pointer[error]
	)

	sink := func(ctx context.Context, _ admin.Change) error {
		n, err := advisoryLocks(context.WithoutCancel(ctx), conn.DB)
		heldInSink.Store(int64(n))
		sinkReadErr.Store(&err)

		return errors.New("the audit store is down")
	}

	users, err := admin.NewUsers(guarded, admin.WithAudit(sink), admin.WithAuditRequired())
	require.NoError(t, err)

	_, err = users.Deactivate(ctx, created.ID, created.Version)

	require.ErrorIs(t, err, admin.ErrAuditFailed)
	require.NotNil(t, sinkReadErr.Load(), "the sink must have counted the locks")
	require.NoError(t, *sinkReadErr.Load(), "the sink's lock count must not fail")
	assert.Positive(t, heldInSink.Load(), "the guarded write must hold its last-super lock while the sink runs")
	assert.Zero(t, requireAdvisoryLocks(t, conn.DB), "a failed audited write must leave no advisory lock behind")

	after, err := plain.GetUser(ctx, created.ID)
	require.NoError(t, err)
	assert.True(t, after.Active, "the failed audited write must leave the user active")
	assert.Equal(t, created.Version, after.Version)
}

// TestIdentityStore_AbandonedAuditSink checks what the audit timeout's hard
// bound leaves behind: the call returns at the timeout and the store rolls the
// write back while the sink's goroutine lives on, and the sink then (or
// meanwhile) reads through the store with the transaction its context carries.
// The sink reads with that context's values but not its deadline, which has
// passed: a read made with the expired context would fail on the deadline
// before it touched the transaction, and prove nothing about it. Under -race:
// no data race, no panic, a read through the finished transaction fails with
// the store's done-transaction error (pgx.ErrTxClosed) rather than with the
// deadline, an absent role or success, the write gone, and the connection back
// in the pool once the sink returns.
//
// Nothing depends on a sleep: the first case's sink blocks until the test
// releases it after the call returned, which is after the store rolled back
// (InAuditedTx undoes the write synchronously before it returns), and the
// second reads until the first failure.
func TestIdentityStore_AbandonedAuditSink(t *testing.T) {
	t.Parallel()

	// outcome is what the abandoned sink's reads returned.
	type outcome struct {
		first, last error
		reads       int
		// firstLate is whether the audit deadline had already passed when the
		// first read began, so that read may have met the rolled-back
		// transaction and says nothing about the write being visible.
		firstLate bool
		// panicked is what the sink's reads panicked with, nil when they did not.
		panicked any
	}

	type testCase struct {
		name string
		// sink reads role through store. live is the sink's context as given,
		// deadline included, and read the context its reads must use: the
		// transaction stays, the passed deadline goes. release is closed once
		// the admin call returned.
		sink   func(live, read context.Context, store *pgxstore.IdentityStore, role string, release <-chan struct{}) outcome
		assert func(t *testing.T, o outcome)
	}

	// ceiling bounds how long a sink keeps reading for a failure.
	const ceiling = 10 * time.Second

	// boundCeiling is how long a sink that blocks until released waits for the
	// call to return before the test releases it itself, having found the
	// audit timeout's hard bound broken.
	const boundCeiling = 30 * time.Second

	// requireTxDone requires err to be the store's answer for a read through a
	// finished transaction: pgx.ErrTxClosed, neither the audit deadline nor a
	// cancellation, and no absent role.
	requireTxDone := func(t *testing.T, err error) {
		t.Helper()

		require.Error(t, err, "the rolled-back transaction must not answer a read")
		assert.NotErrorIs(t, err, context.DeadlineExceeded, "the read must reach the transaction, not fail on the passed deadline")
		assert.NotErrorIs(t, err, context.Canceled)
		assert.NotErrorIs(t, err, admin.ErrNotFound, "a done transaction is a failure, not an absent role")
		assert.ErrorIs(t, err, pgx.ErrTxClosed, "the failure must be the store's done-transaction error")
	}

	cases := []testCase{
		{
			name: "a read made after the timeout and the rollback fails and does not panic",
			sink: func(_, read context.Context, store *pgxstore.IdentityStore, role string, release <-chan struct{}) outcome {
				<-release

				_, err := store.GetRole(read, role)

				return outcome{first: err, last: err, reads: 1}
			},
			assert: func(t *testing.T, o outcome) {
				assert.Nil(t, o.panicked, "a read through a finished transaction must not panic")
				requireTxDone(t, o.first)
			},
		},
		{
			name: "reads in flight while the timeout fires and the write rolls back",
			sink: func(live, read context.Context, store *pgxstore.IdentityStore, role string, _ <-chan struct{}) outcome {
				var o outcome

				for deadline := time.Now().Add(ceiling); time.Now().Before(deadline); {
					late := live.Err() != nil

					_, err := store.GetRole(read, role)
					if o.reads == 0 {
						o.first, o.firstLate = err, late
					}

					o.last, o.reads = err, o.reads+1
					// In a caller's transaction the write is undone, with the
					// transaction still open, a moment before the store stops
					// admitting the sink's statements: a read in between finds
					// no role, truthfully, and the next one is refused.
					if err != nil && !errors.Is(err, admin.ErrNotFound) {
						break
					}
				}

				return o
			},
			assert: func(t *testing.T, o outcome) {
				assert.Nil(t, o.panicked, "reads racing the rollback must not panic")

				if o.firstLate {
					t.Logf("inconclusive: the first read began after the audit timeout (error: %v)", o.first)
				} else {
					require.NoError(t, o.first, "the sink's first read runs inside the transaction and sees the write")
				}

				requireTxDone(t, o.last)
			},
		},
	}

	// callerTx is whether the audited write runs inside a transaction of the
	// caller's, attached with WithTx, so that the store joins it under a
	// savepoint instead of beginning one of its own.
	for _, callerTx := range []bool{false, true} {
		mode := "the store's own transaction"
		if callerTx {
			mode = "a caller's transaction"
		}

		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				conn := migratedIdentity(t)
				store := newIdentityStore(t, conn.Pool)
				role := "r-abandoned-" + rand.Text()[:10]
				ctx := admin.WithSystemActor(t.Context(), "abandoned-sink-test")

				// endCaller ends the caller's transaction, when there is one.
				endCaller := func() {}
				if callerTx {
					tx, err := conn.Pool.Begin(t.Context())
					require.NoError(t, err)

					endCaller = func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }
					t.Cleanup(endCaller)

					ctx = pgxstore.WithTx(ctx, tx)
				}

				// release lets a blocked sink go on. It is closed once the call
				// returned, and on every exit of the test, so no sink stays blocked.
				released := make(chan struct{})
				release := sync.OnceFunc(func() { close(released) })
				t.Cleanup(release)

				finished := make(chan outcome, 1)
				sink := func(live context.Context, _ admin.Change) error {
					var o outcome

					func() {
						defer func() { o.panicked = recover() }()

						o = tc.sink(live, context.WithoutCancel(live), store, role, released)
					}()

					finished <- o

					return nil
				}

				roles, err := admin.NewRoles(store,
					admin.WithAudit(sink), admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second))
				require.NoError(t, err)

				// If the audit timeout's hard bound did not hold, the call would wait for a
				// sink that blocks until released, and the test would hang until go test's
				// own timeout. The fallback releases the sink after a generous ceiling, so
				// the test fails fast and says why.
				var boundBroken atomic.Bool

				fallback := time.AfterFunc(boundCeiling, func() {
					boundBroken.Store(true)
					release()
				})

				_, err = roles.Create(ctx, admin.Role{Name: role, DisplayName: "Abandoned"})

				fallback.Stop()

				// The call has returned, so the store has rolled the write back.
				release()

				require.False(t, boundBroken.Load(),
					"the audit timeout's hard bound did not hold: the call waited for its sink until the %s fallback released it", boundCeiling)

				require.ErrorIs(t, err, admin.ErrAuditFailed)
				require.ErrorIs(t, err, context.DeadlineExceeded, "the timeout's error stays matchable")

				_, getErr := store.GetRole(ctx, role)
				assert.ErrorIs(t, getErr, admin.ErrNotFound, "the write must be gone the moment the call returned")

				select {
				case o := <-finished:
					tc.assert(t, o)
				case <-time.After(2 * ceiling):
					t.Fatal("the abandoned sink never finished")
				}

				_, getErr = store.GetRole(ctx, role)
				assert.ErrorIs(t, getErr, admin.ErrNotFound, "the write must stay gone after the sink returned")

				// The caller's transaction was never the store's to end: it is
				// still open, and its connection goes back with the caller's end.
				endCaller()

				require.Eventually(t, func() bool { return conn.Pool.Stat().AcquiredConns() == 0 }, 5*time.Second, 20*time.Millisecond,
					"the transaction's connection must go back to the pool; in use: %d", conn.Pool.Stat().AcquiredConns())
			})
		}
	}
}

// TestIdentityStore_AbandonedAuditSinkBlockedStatement checks that a sink the
// audit timeout abandoned in the middle of a statement that waits for a lock
// does not keep the audited transaction, and the locks it holds, alive: the
// call returns at the timeout with the write undone, although the sink's
// statement is still waiting on a row another transaction holds, and that
// statement is then told the transaction ended. The sink writes a role whose
// name an open transaction of the test has already inserted, so its insert
// waits on the unique index until that transaction ends, which the test lets
// happen only after the call returned.
func TestIdentityStore_AbandonedAuditSinkBlockedStatement(t *testing.T) {
	t.Parallel()

	conn := migratedIdentity(t)
	store := newIdentityStore(t, conn.Pool)
	ctx := admin.WithSystemActor(t.Context(), "abandoned-blocked-test")

	audited := "r-audited-" + rand.Text()[:10]
	contended := "r-contended-" + rand.Text()[:10]

	// The competing transaction holds the contended name's uncommitted insert.
	competitor, err := conn.Pool.Begin(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() { _ = competitor.Rollback(context.WithoutCancel(t.Context())) })

	_, err = store.CreateRole(pgxstore.WithTx(ctx, competitor), admin.Role{Name: contended, DisplayName: "Held"})
	require.NoError(t, err)

	started := make(chan struct{})
	answer := make(chan error, 1)

	sink := func(live context.Context, _ admin.Change) error {
		close(started)

		// The sink's own context has ended by the time the transaction does; it
		// keeps the transaction's values and drops that deadline, so the
		// statement is stopped by the store and by nothing else.
		_, err := store.CreateRole(context.WithoutCancel(live), admin.Role{Name: contended, DisplayName: "Blocked"})
		answer <- err

		return nil
	}

	roles, err := admin.NewRoles(store,
		admin.WithAudit(sink), admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second))
	require.NoError(t, err)

	began := time.Now()
	_, err = roles.Create(ctx, admin.Role{Name: audited, DisplayName: "Audited"})
	elapsed := time.Since(began)

	require.ErrorIs(t, err, admin.ErrAuditFailed)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, elapsed, 5*time.Second, "the call must return at the timeout, not wait for the sink's blocked statement")

	select {
	case <-started:
	default:
		t.Fatal("the sink never ran")
	}

	_, getErr := store.GetRole(ctx, audited)
	assert.ErrorIs(t, getErr, admin.ErrNotFound, "the write must be undone while the sink's statement still waits")

	select {
	case sinkErr := <-answer:
		require.ErrorIs(t, sinkErr, pgx.ErrTxClosed, "the blocked statement must be told the transaction ended")
		assert.NotErrorIs(t, sinkErr, context.Canceled)
	case <-time.After(10 * time.Second):
		t.Fatal("the sink's statement is still blocked after the call returned")
	}

	require.NoError(t, competitor.Rollback(context.WithoutCancel(t.Context())))
	require.Eventually(t, func() bool { return conn.Pool.Stat().AcquiredConns() == 0 }, 5*time.Second, 20*time.Millisecond,
		"every connection must go back to the pool; in use: %d", conn.Pool.Stat().AcquiredConns())
}

// TestIdentityStore_AbandonedAuditSinkBlockedStatementInCallerTx checks the
// accepted limit of the same abandonment inside a caller's transaction: the
// store does not cancel a statement of the caller's connection, so the call
// does not return at the audit timeout but waits for the sink's blocked
// statement to end, then fails with admin.ErrAuditFailed, and the savepoint it
// ran under is rolled back, so nothing the call or the sink wrote survives the
// caller's rollback. It stands apart from the test of the store's own
// transaction because its setup differs: the caller's transaction, the
// release of the competitor mid-call and the wait the call is held to.
func TestIdentityStore_AbandonedAuditSinkBlockedStatementInCallerTx(t *testing.T) {
	t.Parallel()

	const auditTimeout = time.Second

	conn := migratedIdentity(t)
	store := newIdentityStore(t, conn.Pool)
	ctx := admin.WithSystemActor(t.Context(), "abandoned-blocked-caller-test")

	audited := "r-audited-" + rand.Text()[:10]
	contended := "r-contended-" + rand.Text()[:10]

	// The competing transaction holds the contended name's uncommitted insert.
	competitor, err := conn.Pool.Begin(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() { _ = competitor.Rollback(context.WithoutCancel(t.Context())) })

	_, err = store.CreateRole(pgxstore.WithTx(ctx, competitor), admin.Role{Name: contended, DisplayName: "Held"})
	require.NoError(t, err)

	// The caller's own transaction, which the admin call joins.
	caller, err := conn.Pool.Begin(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() { _ = caller.Rollback(context.WithoutCancel(t.Context())) })

	callerCtx := pgxstore.WithTx(ctx, caller)

	started := make(chan struct{})
	answer := make(chan error, 1)

	sink := func(live context.Context, _ admin.Change) error {
		close(started)

		// Detached from the audit deadline, the statement is stopped by
		// nothing but the lock it waits for.
		_, err := store.CreateRole(context.WithoutCancel(live), admin.Role{Name: contended, DisplayName: "Blocked"})
		answer <- err

		return nil
	}

	roles, err := admin.NewRoles(store,
		admin.WithAudit(sink), admin.WithAuditRequired(), admin.WithAuditTimeout(auditTimeout))
	require.NoError(t, err)

	done := make(chan error, 1)

	go func() {
		_, err := roles.Create(callerCtx, admin.Role{Name: audited, DisplayName: "Audited"})
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the sink never ran")
	}

	// The audit timeout passes; the call must still wait, since the sink's
	// statement runs on the caller's connection.
	select {
	case err := <-done:
		t.Fatalf("the call returned (%v) while the sink's statement was still blocked on the caller's connection", err)
	case <-time.After(auditTimeout + time.Second):
	}

	// The lock is released; the blocked statement can end, and the call with it.
	require.NoError(t, competitor.Rollback(context.WithoutCancel(t.Context())))

	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not return after the sink's statement ended")
	}

	require.ErrorIs(t, err, admin.ErrAuditFailed)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	select {
	case sinkErr := <-answer:
		// The blocked statement ended with the lock; the statement the store
		// issues after it (releasing its savepoint) meets the retired guard.
		assert.ErrorIs(t, sinkErr, pgx.ErrTxClosed, "the sink's next statement must be told the transaction ended")
	case <-time.After(10 * time.Second):
		t.Fatal("the sink's statement never reported")
	}

	// The savepoint is rolled back: the caller's transaction is usable, and
	// neither the audited write nor the sink's own shows in it.
	_, getErr := store.GetRole(callerCtx, audited)
	assert.ErrorIs(t, getErr, admin.ErrNotFound, "the audited write must be undone inside the caller's transaction")

	_, getErr = store.GetRole(callerCtx, contended)
	assert.ErrorIs(t, getErr, admin.ErrNotFound, "the sink's write must be undone with the savepoint")

	require.NoError(t, caller.Rollback(context.WithoutCancel(t.Context())))

	for _, name := range []string{audited, contended} {
		_, getErr = store.GetRole(ctx, name)
		assert.ErrorIs(t, getErr, admin.ErrNotFound, "nothing may survive the caller's rollback: %s", name)
	}

	require.Eventually(t, func() bool { return conn.Pool.Stat().AcquiredConns() == 0 }, 5*time.Second, 20*time.Millisecond,
		"every connection must go back to the pool; in use: %d", conn.Pool.Stat().AcquiredConns())
}
