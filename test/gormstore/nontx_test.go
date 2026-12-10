package gormstore_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// boundedInsert is one store's bounded insert: built on db with options, it
// inserts record i for the one shared subject with a bound of one, through ctx.
type boundedInsert struct {
	name  string
	rows  string
	build func(t *testing.T, db *gormdb.DB, opts ...gormstore.Option) func(ctx context.Context, i int) error
}

// TestInsertWithin_RefusesAHandleThatIsNoTransaction: a bounded insert (a
// one-time token, a passkey credential) whose ambient handle is not a
// transaction is refused with ErrNotATransaction and writes nothing, because
// on a pool the subject's lock is released with its statement and racers
// would all pass the bound. A real transaction per racer keeps the bound.
func TestInsertWithin_RefusesAHandleThatIsNoTransaction(t *testing.T) {
	t.Parallel()

	const racers = 16

	type testCase struct {
		name string
		// options are the store's options; attach returns the context for one
		// racer and the call that ends its handle. Both run before the racers.
		options func(db *gormdb.DB) []gormstore.Option
		attach  func(t *testing.T, ctx context.Context, db *gormdb.DB) (context.Context, func() error)
		assert  func(t *testing.T, errs []error, rows int)
	}

	refused := func(t *testing.T, errs []error, rows int) {
		t.Helper()
		for _, err := range errs {
			require.ErrorIs(t, err, gormstore.ErrNotATransaction)
		}
		assert.Zero(t, rows, "a refused insert stored a record")
	}
	noEnd := func() error { return nil }

	cases := []testCase{
		{
			name: "a pool attached with WithTx is refused",
			attach: func(_ *testing.T, ctx context.Context, db *gormdb.DB) (context.Context, func() error) {
				return gormstore.WithTx(ctx, db), noEnd
			},
			assert: refused,
		},
		{
			name: "a pool the resolver returns is refused",
			options: func(db *gormdb.DB) []gormstore.Option {
				return []gormstore.Option{gormstore.WithTxResolver(func(context.Context) (*gormdb.DB, bool) { return db, true })}
			},
			attach: func(_ *testing.T, ctx context.Context, _ *gormdb.DB) (context.Context, func() error) {
				return ctx, noEnd
			},
			assert: refused,
		},
		{
			name: "a real transaction per racer keeps the bound",
			attach: func(t *testing.T, ctx context.Context, db *gormdb.DB) (context.Context, func() error) {
				tx := db.WithContext(ctx).Begin()
				require.NoError(t, tx.Error)
				return gormstore.WithTx(ctx, tx), func() error { return tx.Commit().Error }
			},
			assert: func(t *testing.T, errs []error, rows int) {
				for _, err := range errs {
					require.NoError(t, err)
				}
				assert.Equal(t, 1, rows)
			},
		},
	}

	stores := []boundedInsert{
		{
			name: "one-time tokens",
			rows: `SELECT count(*) FROM scrty_one_time_tokens WHERE subject = 'one-subject'`,
			build: func(t *testing.T, db *gormdb.DB, opts ...gormstore.Option) func(context.Context, int) error {
				s := newOneTimeStore(t, db, opts...)
				return func(ctx context.Context, i int) error {
					tok := storefix.RaceToken(i)
					tok.Subject = "one-subject"
					_, err := s.InsertWithin(ctx, tok, tok.IssuedAt.Add(-time.Hour), 1)
					return err
				}
			},
		},
		{
			name: "passkey credentials",
			rows: `SELECT count(*) FROM scrty_passkey_credentials WHERE user_id = 'one-user'`,
			build: func(t *testing.T, db *gormdb.DB, opts ...gormstore.Option) func(context.Context, int) error {
				s := newPasskeyCredentialStore(t, db, storefix.TestCipher(t), opts...)
				return func(ctx context.Context, i int) error {
					c := storefix.PasskeyCredential(id.MustParse(fmt.Sprintf("01926a4e-0000-7000-8000-%012x", 0x300000+i)),
						"one-user", fmt.Sprintf("nontx-cred-%d", i))
					_, err := s.InsertWithin(ctx, c, 1)
					return err
				}
			},
		},
	}

	for _, st := range stores {
		for _, tc := range cases {
			t.Run(st.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				d := migratedDB(t)
				var opts []gormstore.Option
				if tc.options != nil {
					opts = tc.options(d.db)
				}
				insert := st.build(t, d.db, opts...)

				// The handles are made here, not in the racers: a failed
				// require must not run on a goroutine the test did not start.
				ctxs := make([]context.Context, racers)
				ends := make([]func() error, racers)
				for i := range racers {
					ctxs[i], ends[i] = tc.attach(t, t.Context(), d.db)
				}

				errs := make([]error, racers)
				endErrs := make([]error, racers)
				var wg sync.WaitGroup
				for i := range racers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						errs[i] = insert(ctxs[i], i)
						endErrs[i] = ends[i]()
					}()
				}
				wg.Wait()

				for _, err := range endErrs {
					require.NoError(t, err)
				}
				var rows int
				require.NoError(t, d.conn.DB.QueryRowContext(t.Context(), st.rows).Scan(&rows))
				tc.assert(t, errs, rows)
			})
		}
	}
}
