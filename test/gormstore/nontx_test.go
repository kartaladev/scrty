package gormstore_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// TestInsertWithin_RefusesAHandleThatIsNoTransaction: a bounded one-time
// insert whose ambient handle is not a transaction is refused with
// ErrNotATransaction and writes nothing, because on a pool the subject's lock
// is released with its statement and racers would all pass the bound. A real
// transaction per racer keeps the bound.
func TestInsertWithin_RefusesAHandleThatIsNoTransaction(t *testing.T) {
	t.Parallel()

	const racers = 8

	type testCase struct {
		name string
		// store builds the store, and attach the context, for one racer.
		store  func(t *testing.T, db *gormdb.DB) (*gormstore.OneTimeStore, func(ctx context.Context) (context.Context, func()))
		assert func(t *testing.T, errs []error, rows int)
	}

	refused := func(t *testing.T, errs []error, rows int) {
		t.Helper()
		for _, err := range errs {
			require.ErrorIs(t, err, gormstore.ErrNotATransaction)
		}
		assert.Zero(t, rows, "a refused insert stored a record")
	}
	kept := func(t *testing.T, errs []error, rows int) {
		t.Helper()
		for _, err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, 1, rows)
	}

	cases := []testCase{
		{
			name: "a pool attached with WithTx is refused",
			store: func(t *testing.T, db *gormdb.DB) (*gormstore.OneTimeStore, func(context.Context) (context.Context, func())) {
				return newOneTimeStore(t, db), func(ctx context.Context) (context.Context, func()) {
					return gormstore.WithTx(ctx, db), func() {}
				}
			},
			assert: refused,
		},
		{
			name: "a pool the resolver returns is refused",
			store: func(t *testing.T, db *gormdb.DB) (*gormstore.OneTimeStore, func(context.Context) (context.Context, func())) {
				s := newOneTimeStore(t, db, gormstore.WithTxResolver(func(context.Context) (*gormdb.DB, bool) {
					return db, true
				}))
				return s, func(ctx context.Context) (context.Context, func()) { return ctx, func() {} }
			},
			assert: refused,
		},
		{
			name: "a real transaction per racer keeps the bound",
			store: func(t *testing.T, db *gormdb.DB) (*gormstore.OneTimeStore, func(context.Context) (context.Context, func())) {
				return newOneTimeStore(t, db), func(ctx context.Context) (context.Context, func()) {
					tx := db.WithContext(ctx).Begin()
					require.NoError(t, tx.Error)
					return gormstore.WithTx(ctx, tx), func() { require.NoError(t, tx.Commit().Error) }
				}
			},
			assert: kept,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := migratedDB(t)
			s, attach := tc.store(t, d.db)

			errs := make([]error, racers)
			var wg sync.WaitGroup
			for i := range racers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, done := attach(t.Context())
					defer done()

					tok := storefix.RaceToken(i)
					tok.Subject = "one-subject"
					_, errs[i] = s.InsertWithin(ctx, tok, tok.IssuedAt.Add(-time.Hour), 1)
				}()
			}
			wg.Wait()

			var rows int
			require.NoError(t, d.conn.DB.QueryRowContext(t.Context(),
				`SELECT count(*) FROM scrty_one_time_tokens WHERE subject = 'one-subject'`).Scan(&rows))
			tc.assert(t, errs, rows)
		})
	}
}
