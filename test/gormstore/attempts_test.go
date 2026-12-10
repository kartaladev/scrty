package gormstore_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/internal/idgen"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
	"github.com/kartaladev/scrty/test/storetest"
)

// The durable login-attempt store carries the reaper as well as the store.
var _ interface {
	policy.AttemptStore
	lockout.AttemptReaper
} = (*gormstore.AttemptStore)(nil)

// newAttemptStore builds the login-attempt store over db, failing t on a
// refusal.
func newAttemptStore(t *testing.T, db *gormdb.DB, opts ...gormstore.Option) *gormstore.AttemptStore {
	t.Helper()

	s, err := gormstore.NewAttemptStore(db, opts...)
	require.NoError(t, err)

	return s
}

func TestAttemptStore(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)

	t.Run("gorm", func(t *testing.T) {
		storetest.RunAttemptStoreSuite(t, func(t *testing.T) policy.AttemptStore {
			return newAttemptStore(t, emptied(t, d, "scrty_login_attempts"))
		}, storetest.RequireReaper())
	})
}

// The durable login-attempt store keeps consecutive-failure streaks too.
var _ lockout.Store = (*gormstore.AttemptStore)(nil)

// TestAttemptStoreChargeRace races the lockout's charge for identifiers whose
// wait has just lapsed through two store instances on one database, each with
// its own connection pool: exactly one charge of each identifier is admitted.
func TestAttemptStoreChargeRace(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)

	t.Run("gorm", func(t *testing.T) {
		storetest.RunAttemptChargeRace(t, durableHarness(d,
			func(t *testing.T, db *gormdb.DB, opts ...gormstore.Option) lockout.Store {
				return newAttemptStore(t, db, opts...)
			}))
	})
}

// TestAttemptStore_ChargeCancelled pins that a charge whose context ends
// rolls back: nothing it would have written is counted, and the error is the
// context's. The admitted row cancels inside Admit, after the per-key lock is
// held and the window was read, so the insert or the commit meets the ended
// context.
func TestAttemptStore_ChargeCancelled(t *testing.T) {
	t.Parallel()

	s := newAttemptStore(t, migratedDB(t).db)
	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

	type testCase struct {
		name string
		ctx  func(ctx context.Context) context.Context
		// admit builds the rule's Admit from the cancel of the charge's context.
		admit  func(cancel context.CancelFunc) func(int, time.Time) bool
		assert func(t *testing.T, c lockout.Charge, err error)
	}

	cases := []testCase{
		{
			name: "a context ended before the charge writes nothing",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				return cctx
			},
			admit: func(context.CancelFunc) func(int, time.Time) bool {
				return func(int, time.Time) bool { return true }
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.False(t, c.Admitted)
			},
		},
		{
			name: "a context ended after the charge was admitted rolls it back",
			admit: func(cancel context.CancelFunc) func(int, time.Time) bool {
				return func(int, time.Time) bool { cancel(); return true }
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.False(t, c.Admitted)
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			key := "name:charge-cancelled-" + strconv.Itoa(i)

			c, err := s.ChargeFailures(ctx, key, key, at, lockout.ChargeRule{
				Since: at.Add(-time.Hour), RetainUntil: at.Add(time.Hour), Admit: tc.admit(cancel),
			})
			tc.assert(t, c, err)

			n, err := s.FailureCount(t.Context(), key, at.Add(-time.Hour))
			require.NoError(t, err)
			assert.Zero(t, n, "a cancelled charge left a failure counted")
		})
	}
}

// TestAttemptStoreStreaks runs the streak conformance suite and its race
// against the store, each case on emptied attempt and streak tables.
func TestAttemptStoreStreaks(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)
	newStore := func(t *testing.T) lockout.Store {
		emptied(t, d, "scrty_login_attempts")
		return newAttemptStore(t, emptied(t, d, "scrty_login_failure_streaks"))
	}

	t.Run("gorm", func(t *testing.T) {
		storetest.RunFailureStreakSuite(t, newStore)
		storetest.RunFailureStreakRace(t, newStore)
	})
}

func TestAttemptStore_IDs(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)
	raw := d.conn.DB
	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	errGenerator := errors.New("generator exhausted")

	type testCase struct {
		name     string
		username string
		opts     []gormstore.Option
		assert   func(t *testing.T, err error, username string)
	}

	cases := []testCase{
		{
			name:     "with no generator configured the id is a version 7 uuid",
			username: "default-generator",
			assert: func(t *testing.T, err error, username string) {
				require.NoError(t, err)
				ids := storefix.AttemptIDs(t.Context(), t, raw, username)
				require.Len(t, ids, 1)
				assert.Equal(t, byte('7'), ids[0][14], "id %s is not version 7", ids[0])
			},
		},
		{
			name:     "a consumer generator's id is the one stored",
			username: "consumer-generator",
			opts: []gormstore.Option{gormstore.WithIDGenerator(storefix.GeneratorFunc(func() (id.ID, error) {
				return id.MustParse("00000000-0000-4000-8000-000000000001"), nil
			}))},
			assert: func(t *testing.T, err error, username string) {
				require.NoError(t, err)
				assert.Equal(t, []string{"00000000-0000-4000-8000-000000000001"}, storefix.AttemptIDs(t.Context(), t, raw, username))
			},
		},
		{
			name:     "a generator failure is returned wrapped, and nothing is written",
			username: "failing-generator",
			opts: []gormstore.Option{gormstore.WithIDGenerator(storefix.GeneratorFunc(func() (id.ID, error) {
				return id.Nil, errGenerator
			}))},
			assert: func(t *testing.T, err error, username string) {
				require.ErrorIs(t, err, errGenerator)
				assert.Empty(t, storefix.AttemptIDs(t.Context(), t, raw, username))
			},
		},
		{
			name:     "a username holding a NUL byte is refused without echoing it, never truncated",
			username: "a\x00b-canary-41",
			assert: func(t *testing.T, err error, _ string) {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "canary-41")
				assert.Empty(t, storefix.AttemptIDs(t.Context(), t, raw, "a"), "the username was truncated at the NUL byte")
			},
		},
		{
			name:     "a username holding invalid UTF-8 is refused without echoing it, never altered",
			username: "caf\xe9-canary-42",
			assert: func(t *testing.T, err error, _ string) {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "canary-42")
				assert.Empty(t, storefix.AttemptIDs(t.Context(), t, raw, "caf�-canary-42"), "the username was altered")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := newAttemptStore(t, d.db, tc.opts...).RecordFailure(t.Context(), tc.username, at)
			tc.assert(t, err, tc.username)
		})
	}
}

// TestAttemptStore_PairIDs pins that RecordFailures mints an identifier for
// each row it writes, and that a generator failing on either of them, or
// answering the nil identifier, leaves neither row written.
func TestAttemptStore_PairIDs(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)
	raw := d.conn.DB
	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	errGenerator := errors.New("generator exhausted")

	type testCase struct {
		name   string
		key    string
		typed  string
		ids    func() id.Generator
		assert func(t *testing.T, err error, key, typed string)
	}

	// failingAfter answers good identifiers n times, then err (the nil
	// identifier with no error when err is nil).
	failingAfter := func(n int, err error) func() id.Generator {
		return func() id.Generator {
			var calls int
			v7 := id.NewV7Generator()

			return storefix.GeneratorFunc(func() (id.ID, error) {
				calls++
				if calls > n {
					return id.Nil, err
				}

				return v7.NewID()
			})
		}
	}

	nothingWritten := func(t *testing.T, key, typed string) {
		t.Helper()

		assert.Empty(t, storefix.AttemptIDs(t.Context(), t, raw, key), "the key's row was written")
		assert.Empty(t, storefix.AttemptIDs(t.Context(), t, raw, typed), "the typed identifier's row was written")
	}

	cases := []testCase{
		{
			name:  "each row has an identifier of its own",
			key:   "user:pair-ids",
			typed: "name:pair-ids",
			assert: func(t *testing.T, err error, key, typed string) {
				require.NoError(t, err)
				keyIDs := storefix.AttemptIDs(t.Context(), t, raw, key)
				typedIDs := storefix.AttemptIDs(t.Context(), t, raw, typed)
				require.Len(t, keyIDs, 1)
				require.Len(t, typedIDs, 1)
				assert.NotEqual(t, keyIDs[0], typedIDs[0])
			},
		},
		{
			name:  "a generator failing on the first identifier writes nothing",
			key:   "user:pair-fail-first",
			typed: "name:pair-fail-first",
			ids:   failingAfter(0, errGenerator),
			assert: func(t *testing.T, err error, key, typed string) {
				require.ErrorIs(t, err, errGenerator)
				nothingWritten(t, key, typed)
			},
		},
		{
			name:  "a generator failing on the second identifier writes nothing",
			key:   "user:pair-fail-second",
			typed: "name:pair-fail-second",
			ids:   failingAfter(1, errGenerator),
			assert: func(t *testing.T, err error, key, typed string) {
				require.ErrorIs(t, err, errGenerator)
				nothingWritten(t, key, typed)
			},
		},
		{
			name:  "a generator answering the nil id on the first identifier writes nothing",
			key:   "user:pair-nil-first",
			typed: "name:pair-nil-first",
			ids:   failingAfter(0, nil),
			assert: func(t *testing.T, err error, key, typed string) {
				require.ErrorIs(t, err, idgen.ErrNil)
				nothingWritten(t, key, typed)
			},
		},
		{
			name:  "a generator answering the nil id on the second identifier writes nothing",
			key:   "user:pair-nil-second",
			typed: "name:pair-nil-second",
			ids:   failingAfter(1, nil),
			assert: func(t *testing.T, err error, key, typed string) {
				require.ErrorIs(t, err, idgen.ErrNil)
				nothingWritten(t, key, typed)
			},
		},
		{
			// A typed identifier PostgreSQL cannot hold is dropped before its
			// row's identifier is minted: the key's row alone is written.
			name:  "a typed identifier the database cannot hold mints one identifier and writes the key alone",
			key:   "user:pair-typed-unstorable",
			typed: "name:caf\xe9",
			ids:   failingAfter(1, errGenerator),
			assert: func(t *testing.T, err error, key, _ string) {
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				require.NotErrorIs(t, err, errGenerator)
				assert.Len(t, storefix.AttemptIDs(t.Context(), t, raw, key), 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var opts []gormstore.Option
			if tc.ids != nil {
				opts = append(opts, gormstore.WithIDGenerator(tc.ids()))
			}
			err := newAttemptStore(t, d.db, opts...).RecordFailures(t.Context(), tc.key, tc.typed, at)
			tc.assert(t, err, tc.key, tc.typed)
		})
	}
}

// TestAttemptStore_Refusals pins what the reaper refuses and how a failure is
// reported, on a store over one database.
func TestAttemptStore_Refusals(t *testing.T) {
	t.Parallel()

	d := migratedDB(t)
	s := newAttemptStore(t, d.db)

	type testCase struct {
		name   string
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, ctx context.Context)
	}

	cases := []testCase{
		{
			name: "a zero now is refused",
			assert: func(t *testing.T, ctx context.Context) {
				n, err := s.DeleteExpiredAttempts(ctx, time.Time{})
				require.ErrorIs(t, err, lockout.ErrRetainSinceRequired)
				assert.Zero(t, n)
			},
		},
		{
			name: "a username PostgreSQL cannot hold is refused without aborting the caller's transaction",
			assert: func(t *testing.T, ctx context.Context) {
				tx := d.db.WithContext(ctx).Begin()
				require.NoError(t, tx.Error)
				t.Cleanup(func() { _ = tx.Rollback() })
				txCtx := gormstore.WithTx(ctx, tx)
				at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

				require.Error(t, s.RecordFailure(txCtx, "nul\x00canary", at))
				require.Error(t, s.RecordFailure(txCtx, "caf\xe9canary", at))
				require.NoError(t, s.RecordFailure(txCtx, "after-refusal", at),
					"the refusal aborted the caller's transaction")
				require.NoError(t, tx.Commit().Error)
				assert.Len(t, storefix.AttemptIDs(ctx, t, d.conn.DB, "after-refusal"), 1)
			},
		},
		{
			name: "a pair whose key PostgreSQL cannot hold is refused, and one whose typed identifier it cannot hold keeps the key, without aborting the caller's transaction",
			assert: func(t *testing.T, ctx context.Context) {
				tx := d.db.WithContext(ctx).Begin()
				require.NoError(t, tx.Error)
				t.Cleanup(func() { _ = tx.Rollback() })
				txCtx := gormstore.WithTx(ctx, tx)
				at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

				require.Error(t, s.RecordFailures(txCtx, "caf\xe9pair", "typed-pair", at))
				require.ErrorIs(t, s.RecordFailures(txCtx, "key-pair", "caf\xe9pair", at), lockout.ErrTypedRecordNotStored)
				require.ErrorIs(t, s.RecordFailures(txCtx, "key-pair", "nul\x00pair", at), lockout.ErrTypedRecordNotStored)
				require.Error(t, s.RecordFailures(txCtx, "nul\x00pair", "typed-pair", at))
				require.NoError(t, s.RecordFailures(txCtx, "after-pair-refusal", "after-pair-typed", at),
					"the refusal aborted the caller's transaction")
				require.NoError(t, tx.Commit().Error)
				assert.Len(t, storefix.AttemptIDs(ctx, t, d.conn.DB, "after-pair-refusal"), 1)
				assert.Len(t, storefix.AttemptIDs(ctx, t, d.conn.DB, "after-pair-typed"), 1)
				assert.Empty(t, storefix.AttemptIDs(ctx, t, d.conn.DB, "typed-pair"), "a refused pair wrote one of its rows")
				assert.Len(t, storefix.AttemptIDs(ctx, t, d.conn.DB, "key-pair"), 2, "the key of a pair whose typed identifier was dropped")
			},
		},
		{
			name: "a count under a cancelled context fails with the cancellation, never as zero",
			ctx:  storefix.Cancelled,
			assert: func(t *testing.T, ctx context.Context) {
				_, err := s.FailureCount(ctx, "alice", time.Time{})
				require.ErrorIs(t, err, context.Canceled)
				assert.ErrorContains(t, err, "gormstore: count login failures")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			tc.assert(t, ctx)
		})
	}
}

func TestNewAttemptStore(t *testing.T) {
	t.Parallel()

	db := unreachableDB(t)

	type testCase struct {
		name   string
		db     *gormdb.DB
		opts   []gormstore.Option
		assert func(t *testing.T, s *gormstore.AttemptStore, err error)
	}

	refused := refusedConfig[*gormstore.AttemptStore]
	accepted := storefix.AcceptedConfig[*gormstore.AttemptStore]

	cases := []testCase{
		{name: "a handle is all it needs", db: db, assert: accepted},
		{
			name:   "it honours an id generator",
			db:     db,
			opts:   []gormstore.Option{gormstore.WithIDGenerator(id.NewV7Generator())},
			assert: accepted,
		},
		{name: "a missing handle is refused", assert: refused("the database handle is nil")},
		{
			name:   "a clock does not apply to attempts, whose instants come from the caller",
			db:     db,
			opts:   []gormstore.Option{gormstore.WithClock(clock.System())},
			assert: refused("WithClock does not apply to this store"),
		},
		{
			name:   "re-sealing does not apply to attempts",
			db:     db,
			opts:   []gormstore.Option{gormstore.WithResealOnRead(false)},
			assert: refused("WithResealOnRead does not apply to this store"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := gormstore.NewAttemptStore(tc.db, tc.opts...)
			tc.assert(t, s, err)
		})
	}
}
