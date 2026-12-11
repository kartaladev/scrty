package sqlstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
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

// boundedInsert is one store's bounded insert, for the racers of
// TestInsertWithin_RefusesAHandleThatIsNoTransaction: the store's own, built
// on db with the resolver, and the count of what it stored for the one subject.
type boundedInsert struct {
	name string
	// insert makes racer i insert one record for the shared subject, with a
	// bound of one, through ctx.
	build func(t *testing.T, db *sql.DB, opts ...sqlstore.Option) func(ctx context.Context, i int) error
	rows  string
}

// TestInsertWithin_RefusesAHandleThatIsNoTransaction: a bounded insert (a
// one-time token, a passkey credential) whose resolved handle is not a
// transaction is refused with ErrNotATransaction and writes nothing, because
// on a pool the subject's lock is released with its statement and racers
// would all pass the bound. A real transaction per racer keeps the bound.
func TestInsertWithin_RefusesAHandleThatIsNoTransaction(t *testing.T) {
	t.Parallel()

	const racers = 16

	type testCase struct {
		name string
		// handle is what the resolver reports for one racer, and the call that
		// ends it.
		handle func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func() error)
		assert func(t *testing.T, errs []error, rows int)
	}

	refused := func(t *testing.T, errs []error, rows int) {
		t.Helper()
		for _, err := range errs {
			require.ErrorIs(t, err, sqlstore.ErrNotATransaction)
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
	noEnd := func() error { return nil }

	cases := []testCase{
		{
			name: "a pool the resolver returns is refused",
			handle: func(_ *testing.T, _ context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				return db, noEnd
			},
			assert: refused,
		},
		{
			name: "a pooled connection the resolver returns is refused",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				conn, err := db.Conn(ctx)
				require.NoError(t, err)
				return conn, conn.Close
			},
			assert: refused,
		},
		{
			name: "an opaque wrapper over a pool is refused",
			handle: func(_ *testing.T, _ context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				return opaqueDBTX{inner: db}, noEnd
			},
			assert: refused,
		},
		{
			name: "an opaque wrapper over a real transaction keeps the bound",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				return opaqueDBTX{inner: tx}, tx.Commit
			},
			assert: kept,
		},
		{
			name: "an opaque wrapper over an aborted transaction surfaces the probe's failure, not a refusal",
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				_, err = tx.ExecContext(ctx, "SELECT 1/0")
				require.Error(t, err)
				return opaqueDBTX{inner: tx}, tx.Rollback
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
			handle: func(t *testing.T, ctx context.Context, db *sql.DB) (sqlstore.DBTX, func() error) {
				tx, err := db.BeginTx(ctx, nil)
				require.NoError(t, err)
				return tx, tx.Commit
			},
			assert: kept,
		},
	}

	stores := []boundedInsert{
		{
			name: "one-time tokens",
			rows: `SELECT count(*) FROM scrty_one_time_tokens WHERE subject = 'one-subject'`,
			build: func(t *testing.T, db *sql.DB, opts ...sqlstore.Option) func(context.Context, int) error {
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
			build: func(t *testing.T, db *sql.DB, opts ...sqlstore.Option) func(context.Context, int) error {
				s := newPasskeyCredentialStore(t, db, storefix.TestCipher(t), opts...)
				return func(ctx context.Context, i int) error {
					name := fmt.Sprintf("nontx-cred-%d", i)
					c := storefix.PasskeyCredential(id.MustParse(fmt.Sprintf("01926a4e-0000-7000-8000-%012x", 0x300000+i)),
						"one-user", name)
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

				conn := migratedDB(t)
				type handleKey struct{}
				insert := st.build(t, conn.DB, sqlstore.WithTxResolver(
					func(ctx context.Context) (sqlstore.DBTX, bool) {
						h, ok := ctx.Value(handleKey{}).(sqlstore.DBTX)
						return h, ok
					}))

				// The handles are made here, not in the racers: a failed
				// require must not run on a goroutine the test did not start.
				handles := make([]sqlstore.DBTX, racers)
				ends := make([]func() error, racers)
				for i := range racers {
					handles[i], ends[i] = tc.handle(t, t.Context(), conn.DB)
				}

				errs := make([]error, racers)
				endErrs := make([]error, racers)
				var wg sync.WaitGroup
				for i := range racers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						errs[i] = insert(context.WithValue(t.Context(), handleKey{}, handles[i]), i)
						endErrs[i] = ends[i]()
					}()
				}
				wg.Wait()

				for _, err := range endErrs {
					require.NoError(t, err)
				}
				var rows int
				require.NoError(t, conn.DB.QueryRowContext(t.Context(), st.rows).Scan(&rows))
				tc.assert(t, errs, rows)
			})
		}
	}
}

// TestSavepointOperations_RefuseAHandleThatIsNoTransaction: the operations
// that run under a savepoint inside a caller's transaction map PostgreSQL's
// "no transaction block" (SQLSTATE 25P01) to ErrNotATransaction, whichever
// wrapper hides the pool. Where the operation would leave a row, the row is
// asserted absent.
func TestSavepointOperations_RefuseAHandleThatIsNoTransaction(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		run  func(t *testing.T, db *sql.DB, opt sqlstore.Option) error
		// held is a count query and the rows it must find after the refusal.
		held string
		want int
	}

	cases := []testCase{
		{
			name: "identity: retire password",
			run: func(t *testing.T, db *sql.DB, opt sqlstore.Option) error {
				s := newIdentityStore(t, db, opt)
				return s.RetirePassword(t.Context(), "01926a4e-0000-7000-8000-000000000001", nil, 0)
			},
		},
		{
			name: "recovery codes: replace set",
			run: func(t *testing.T, db *sql.DB, opt sqlstore.Option) error {
				s := newRecoveryCodeStore(t, db, opt)
				return s.ReplaceSet(t.Context(), "nontx-user", [][]byte{[]byte("0123456789abcdef0123456789abcdef")}, time.Now())
			},
			held: `SELECT count(*) FROM scrty_recovery_codes`,
		},
		{
			name: "sessions: supersede",
			run: func(t *testing.T, db *sql.DB, opt sqlstore.Option) error {
				now := time.Now()
				c := storefix.TestCipher(t)
				old := storefix.DurableSession("nontx-old", now)
				require.NoError(t, newSessionStore(t, db, c).Create(t.Context(), old))

				successor := storefix.DurableSession("nontx-new", now)
				successor.UserID, successor.FamilyID, successor.FamilyCreatedAt = old.UserID, old.FamilyID, old.FamilyCreatedAt
				return newSessionStore(t, db, c, opt).Supersede(t.Context(), session.Supersession{
					Old: old.ID, AcceptUntil: now.Add(30 * time.Second), RetainUntil: now.Add(time.Minute),
					Successor: successor, Now: now,
				})
			},
			held: `SELECT count(*) FROM scrty_sessions`,
			want: 1, // the old session alone
		},
		{
			name: "OIDC device authorizations: create",
			run: func(t *testing.T, db *sql.DB, opt sqlstore.Option) error {
				return newDeviceStore(t, db, opt).Create(t.Context(), opDevice(1), opTime)
			},
			held: `SELECT count(*) FROM scrty_op_device_authorizations`,
		},
		{
			name: "OIDC grants: revoke by user",
			run: func(t *testing.T, db *sql.DB, opt sqlstore.Option) error {
				grants := newGrantStore(t, db, opt)
				require.NoError(t, grants.UseCodes(must.Must(oidcprovider.NewMemoryCodeStore())))
				_, err := grants.RevokeByUser(t.Context(), "u-1", oidcprovider.CauseRecovery, opTime)
				return err
			},
			held: `SELECT count(*) FROM scrty_op_grants`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conn := migratedIdentityDB(t)
			wrapper := sqlstore.WithTxResolver(func(context.Context) (sqlstore.DBTX, bool) {
				return opaqueDBTX{inner: conn.DB}, true
			})

			err := tc.run(t, conn.DB, wrapper)

			require.ErrorIs(t, err, sqlstore.ErrNotATransaction)
			if tc.held != "" {
				var rows int
				require.NoError(t, conn.DB.QueryRowContext(t.Context(), tc.held).Scan(&rows))
				assert.Equal(t, tc.want, rows, "the refused operation left rows behind")
			}
		})
	}
}
