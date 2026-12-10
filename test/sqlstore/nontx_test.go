package sqlstore_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// opaqueDBTX hides the concrete type of the handle it wraps, as a consumer's
// own wrapper does: only the DBTX methods show.
type opaqueDBTX struct{ inner sqlstore.DBTX }

func (o opaqueDBTX) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return o.inner.ExecContext(ctx, q, a...)
}

func (o opaqueDBTX) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return o.inner.QueryContext(ctx, q, a...)
}

func (o opaqueDBTX) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return o.inner.QueryRowContext(ctx, q, a...)
}

// TestInsertWithin_RefusesAHandleThatIsNoTransaction: a bounded one-time
// insert whose resolved handle is not a transaction is refused with
// ErrNotATransaction and writes nothing, because on a pool the subject's lock
// is released with its statement and racers would all pass the bound. A real
// transaction per racer keeps the bound.
func TestInsertWithin_RefusesAHandleThatIsNoTransaction(t *testing.T) {
	t.Parallel()

	const racers = 8

	type testCase struct {
		name string
		// handle is what the resolver reports for one racer.
		handle func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func())
		assert func(t *testing.T, errs []error, rows int)
	}

	refused := func(t *testing.T, errs []error, rows int) {
		t.Helper()
		for _, err := range errs {
			require.ErrorIs(t, err, sqlstore.ErrNotATransaction)
		}
		assert.Zero(t, rows, "a refused insert stored a record")
	}

	cases := []testCase{
		{
			name: "a pool the resolver returns is refused",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				return db, func() {}
			},
			assert: refused,
		},
		{
			name: "a pooled connection the resolver returns is refused",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				conn, err := db.Conn(ctx)
				require.NoError(t, err)
				return conn, func() { _ = conn.Close() }
			},
			assert: refused,
		},
		{
			name: "an opaque wrapper over a pool is refused",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				return opaqueDBTX{inner: db}, func() {}
			},
			assert: refused,
		},
		{
			name: "an opaque wrapper over a real transaction keeps the bound",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				return opaqueDBTX{inner: tx}, func() { require.NoError(t, tx.Commit()) }
			},
			assert: func(t *testing.T, errs []error, rows int) {
				for _, err := range errs {
					require.NoError(t, err)
				}
				assert.Equal(t, 1, rows)
			},
		},
		{
			name: "an opaque wrapper over an aborted transaction surfaces the probe's failure, not a refusal",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				_, err = tx.ExecContext(ctx, "SELECT 1/0")
				require.Error(t, err)
				return opaqueDBTX{inner: tx}, func() { _ = tx.Rollback() }
			},
			assert: func(t *testing.T, errs []error, rows int) {
				for _, err := range errs {
					require.Error(t, err)
					require.NotErrorIs(t, err, sqlstore.ErrNotATransaction)
				}
				assert.Zero(t, rows)
			},
		},
		{
			name: "a real transaction per racer keeps the bound",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func()) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				return tx, func() { require.NoError(t, tx.Commit()) }
			},
			assert: func(t *testing.T, errs []error, rows int) {
				for _, err := range errs {
					require.NoError(t, err)
				}
				assert.Equal(t, 1, rows)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conn := migratedDB(t)
			type handleKey struct{}
			s, err := sqlstore.NewOneTimeStore(conn.DB, sqlstore.WithTxResolver(
				func(ctx context.Context) (sqlstore.DBTX, bool) {
					h, ok := ctx.Value(handleKey{}).(sqlstore.DBTX)
					return h, ok
				}))
			require.NoError(t, err)

			errs := make([]error, racers)
			var wg sync.WaitGroup
			for i := range racers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					h, done := tc.handle(t, t.Context(), conn.DB)
					defer done()

					tok := storefix.RaceToken(i)
					tok.Subject = "one-subject"
					_, errs[i] = s.InsertWithin(context.WithValue(t.Context(), handleKey{}, h),
						tok, tok.IssuedAt.Add(-time.Hour), 1)
				}()
			}
			wg.Wait()

			var rows int
			require.NoError(t, conn.DB.QueryRowContext(t.Context(),
				`SELECT count(*) FROM scrty_one_time_tokens WHERE subject = 'one-subject'`).Scan(&rows))
			tc.assert(t, errs, rows)
		})
	}
}
